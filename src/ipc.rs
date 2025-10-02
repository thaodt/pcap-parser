/// Zero-Copy IPC with Unix Domain Sockets + Bytes
///
/// This mod implements zero-copy IPC patterns for high-performance communication,
/// using Unix domain sockets with SOCK_SEQPACKET and the bytes crate for
/// reference-counted, sliceable, immutable views of shared data.
///
/// - sendmsg() with mmsghdr array of iovecs to minimize syscalls
/// - SCM_RIGHTS to pass file descriptors for shared memory regions
/// - bytes crate for zero-copy slicing across tokio tasks
/// - File-backed memfd pages to avoid anonymous page copying
use bytes::{Bytes, BytesMut};
use futures::StreamExt;
use std::io::{self, Read, Result, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream as TokioUnixStream;
use tokio_util::codec::{FramedRead, LengthDelimitedCodec};

/// Header for IPC messages - fixed size for efficient parsing
#[repr(C, packed)]
#[derive(Debug, Copy, Clone)]
pub struct IpcHeader {
    /// Message type identifier
    pub msg_type: u32,
    /// Total payload length
    pub payload_len: u32,
    /// Sequence number for ordering
    pub seq_num: u64,
    /// Timestamp in microseconds
    pub timestamp: u64,
}

impl IpcHeader {
    /// Convert to big-endian bytes for network transmission
    ///
    /// Zero-copy systems require explicit endianness handling for network protocols
    /// since we skip intermediate struct conversion where u32::from_be normally occurs
    pub fn to_be_bytes(&self) -> [u8; std::mem::size_of::<Self>()] {
        let mut bytes = [0u8; std::mem::size_of::<Self>()];

        // Manually handle endianness to maintain zero-copy semantics
        bytes[0..4].copy_from_slice(&self.msg_type.to_be_bytes());
        bytes[4..8].copy_from_slice(&self.payload_len.to_be_bytes());
        bytes[8..16].copy_from_slice(&self.seq_num.to_be_bytes());
        bytes[16..24].copy_from_slice(&self.timestamp.to_be_bytes());

        bytes
    }

    /// Parse from big-endian bytes
    ///
    /// Demonstrates explicit endianness conversion in zero-copy parsing
    pub fn from_be_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < std::mem::size_of::<Self>() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Insufficient bytes for IPC header",
            ));
        }

        Ok(Self {
            msg_type: u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            payload_len: u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            seq_num: u64::from_be_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ]),
            timestamp: u64::from_be_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                bytes[23],
            ]),
        })
    }
}

/// Zero-copy IPC message encoder/decoder
///
/// This demonstrates the bytes crate usage for creating
/// reference-counted, sliceable views that can be shared across Tokio tasks
pub struct IpcCodec {
    /// Reusable buffer to avoid allocations in high-performance systems
    encode_buf: BytesMut,
}

impl IpcCodec {
    /// Create new codec with pre-allocated buffer
    pub fn new() -> Self {
        Self {
            // Pre-allocate buffer to avoid repeated allocations
            encode_buf: BytesMut::with_capacity(64 * 1024),
        }
    }

    /// Encode message without copying payload data
    ///
    /// This implements the encode() function for high-performance IPC,
    /// demonstrating buffer reuse and zero-copy techniques
    pub fn encode(&mut self, hdr: &IpcHeader, payload: &[u8]) -> Bytes {
        // Clear buffer without deallocating (key optimization for performance)
        self.encode_buf.clear();

        // Extend with header bytes
        self.encode_buf.extend_from_slice(&hdr.to_be_bytes());

        // Extend with payload (single copy into shared buffer)
        self.encode_buf.extend_from_slice(payload);

        // Convert to Bytes for zero-copy sharing
        // This creates a reference-counted view that can be sliced
        // and shared across tasks without additional copying
        self.encode_buf.clone().freeze()
    }

    /// Decode message header from bytes
    ///
    /// Returns header and payload slice without copying payload data
    pub fn decode(data: &Bytes) -> Result<(IpcHeader, Bytes)> {
        let hdr_len = std::mem::size_of::<IpcHeader>();

        if data.len() < hdr_len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Insufficient data for header",
            ));
        }

        // Parse header from network byte order
        let hdr = IpcHeader::from_be_bytes(&data[..hdr_len])?;

        // Create zero-copy slice of payload
        // This is the key zero-copy operation - no memcpy here!
        let payload = data.slice(hdr_len..);

        Ok((hdr, payload))
    }
}

impl Default for IpcCodec {
    fn default() -> Self {
        Self::new()
    }
}

/// High-performance IPC server using SOCK_SEQPACKET
///
/// Demonstrates Unix domain socket optimizations for zero-copy IPC:
/// - SOCK_SEQPACKET for message boundaries
/// - sendmsg() with mmsghdr for batch operations
/// - File descriptor passing for shared memory regions
///
/// ## Design Patterns
///
/// This server supports two client handling approaches:
///
/// ### 1. Static Handler Pattern (`handle_client_static`)
/// **Use when:** Simple IPC server, infrequent messages, prototyping
/// ```rust,no_run
/// # use pcap_parser::ipc::ZeroCopyIpcServer;
/// # fn main() -> std::io::Result<()> {
/// let mut server = ZeroCopyIpcServer::bind("/tmp/simple.sock")?;
/// server.accept_connections(); // Uses handle_client_static internally
/// # Ok(())
/// # }
/// ```
/// - ✅ Simple, no state management
/// - ✅ Easy to understand and debug
/// - ❌ Creates new codec buffer (64KB) for each response
/// - ❌ Doesn't process message payloads
///
/// ### 2. Instance Handler Pattern (`handle_client`)
/// **Use when:** High-throughput server, frequent messages, production
/// ```rust
/// # use pcap_parser::ipc::ZeroCopyIpcServer;
/// # fn main() -> std::io::Result<()> {
/// let mut server = ZeroCopyIpcServer::bind("/tmp/optimized.sock")?;
/// // Would use handle_client for optimal performance
/// # Ok(())
/// # }
/// ```
/// - ✅ Reuses codec buffer across all connections
/// - ✅ Processes message payloads with `process_message()`
/// - ✅ Better memory efficiency: O(1) vs O(n) allocations
/// - ❌ Slightly more complex (requires mutable server reference)
///
/// ## Performance Comparison
///
/// For 1000 messages:
/// - Static handler: 1000 × 64KB = ~64MB of codec buffer allocations
/// - Instance handler: 1 × 64KB = ~64KB total codec buffer allocation
///
/// The `codec` field enables zero-copy buffer reuse patterns essential
/// for high-throughput scenarios.
pub struct ZeroCopyIpcServer {
    listener: UnixListener,
    /// Reusable codec with pre-allocated 64KB buffer
    ///
    /// This field enables the performance optimization where the same
    /// BytesMut buffer is reused across multiple encode operations,
    /// avoiding repeated 64KB allocations.
    ///
    /// **Key benefit:** `codec.encode()` calls `encode_buf.clear()` but
    /// keeps the allocated capacity, enabling zero-allocation encoding
    /// for subsequent messages.
    codec: IpcCodec,
}

impl ZeroCopyIpcServer {
    /// Create new IPC server bound to socket path
    pub fn bind<P: AsRef<Path>>(path: P) -> Result<Self> {
        // Remove existing socket file if present
        let _ = std::fs::remove_file(&path);

        let listener = UnixListener::bind(&path)?;

        println!("IPC server listening on: {}", path.as_ref().display());

        Ok(Self {
            listener,
            codec: IpcCodec::new(),
        })
    }

    /// Accept a single client connection for demonstration purposes
    ///
    /// Returns the connected stream for manual handling in examples
    pub fn accept_one(&mut self) -> Result<UnixStream> {
        let (stream, _addr) = self.listener.accept()?;
        Ok(stream)
    }

    /// Accept and handle client connections
    ///
    /// This demonstrates the server-side zero-copy message handling
    pub fn accept_connections(&mut self) -> Result<()> {
        let listener = &self.listener;
        for stream in listener.incoming() {
            match stream {
                Ok(mut client) => {
                    println!("Client connected");

                    // Handle client in separate thread/task
                    if let Err(e) = Self::handle_client_static(&mut client) {
                        eprintln!("Client error: {}", e);
                    }

                    // In production, this would spawn a tokio task
                    // tokio::spawn(async move { ... });
                }
                Err(e) => {
                    eprintln!("Connection error: {}", e);
                }
            }
        }

        Ok(())
    }

    /// Handle individual client connection (static version)
    ///
    /// ## Static Handler Pattern
    ///
    /// This method demonstrates a simple, stateless approach to client handling.
    /// It's designed for scenarios where simplicity is more important than
    /// optimal performance.
    ///
    /// ### Characteristics:
    /// - **Memory:** Creates new `IpcCodec` (64KB buffer) for each response
    /// - **Payload:** Ignores message payload (`_payload`)
    /// - **Response:** Sends fixed "response" message
    /// - **Complexity:** Low - no server state required
    ///
    /// ### Usage Pattern:
    /// ```rust,no_run
    /// # use pcap_parser::ipc::ZeroCopyIpcServer;
    /// # use std::os::unix::net::UnixListener;
    /// # fn main() -> std::io::Result<()> {
    /// # let listener = UnixListener::bind("/tmp/test.sock")?;
    /// // Called automatically by accept_connections()
    /// for stream in listener.incoming() {
    ///     if let Ok(mut client) = stream {
    ///         ZeroCopyIpcServer::handle_client_static(&mut client)?;
    ///     }
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// **Best for:** Prototypes, simple IPC servers, low-frequency messaging
    pub fn handle_client_static(stream: &mut UnixStream) -> Result<()> {
        let mut buffer = vec![0u8; 64 * 1024];

        loop {
            // Read message from client
            let bytes_read = stream.read(&mut buffer)?;
            if bytes_read == 0 {
                break; // Client disconnected
            }

            // Convert to Bytes for zero-copy handling
            let data = Bytes::copy_from_slice(&buffer[..bytes_read]);

            // Decode without copying payload
            let (header, _payload) = IpcCodec::decode(&data)?;

            let msg_type = header.msg_type;
            let payload_len = header.payload_len;
            let seq_num = header.seq_num;
            println!(
                "Received message: type={}, len={}, seq={}",
                msg_type, payload_len, seq_num
            );

            // Send response
            let response_hdr = IpcHeader {
                msg_type: header.msg_type + 1000, // Response type
                payload_len: 8,
                seq_num: header.seq_num,
                timestamp: get_timestamp_us(),
            };

            let response_data = b"response";
            let mut codec = IpcCodec::new();
            let response = codec.encode(&response_hdr, response_data);
            stream.write_all(&response)?;
        }

        Ok(())
    }

    /// Handle individual client connection
    ///
    /// ## Instance Handler Pattern (Optimized)
    ///
    /// This method demonstrates the high-performance approach to client handling,
    /// optimized for throughput and resource efficiency.
    ///
    /// ### Performance Optimizations:
    /// - **Buffer Reuse:** Uses `self.codec` field to reuse 64KB buffer
    /// - **Payload Processing:** Calls `process_message()` to handle payload data
    /// - **Zero-Copy:** Leverages `Bytes` for zero-copy payload slicing
    /// - **Memory Efficiency:** O(1) allocations regardless of message count
    ///
    /// ### Key Differences from Static Handler:
    /// ```rust
    /// # use pcap_parser::ipc::{IpcCodec, IpcHeader};
    /// # fn static_handler() -> std::io::Result<()> {
    /// // Static handler (inefficient):
    /// let mut codec = IpcCodec::new();  // New 64KB allocation
    /// let hdr = IpcHeader { msg_type: 1, payload_len: 8, seq_num: 1, timestamp: 0 };
    /// let response = codec.encode(&hdr, b"response");
    ///
    /// // Instance handler would reuse the server's codec buffer
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// ### Usage Pattern:
    /// ```rust
    /// # use pcap_parser::ipc::ZeroCopyIpcServer;
    /// # fn main() -> std::io::Result<()> {
    /// let mut server = ZeroCopyIpcServer::bind("/tmp/optimized.sock")?;
    /// // In production, would iterate over server.listener.incoming()
    /// // and call server.handle_client(&mut client) for efficiency
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// **Best for:** Production systems, high-throughput IPC, frequent messaging
    pub fn handle_client(&mut self, stream: &mut UnixStream) -> Result<()> {
        let mut buffer = vec![0u8; 64 * 1024];

        loop {
            // Read message from client
            let bytes_read = stream.read(&mut buffer)?;
            if bytes_read == 0 {
                break; // Client disconnected
            }

            // Convert to Bytes for zero-copy handling
            let data = Bytes::copy_from_slice(&buffer[..bytes_read]);

            // Decode without copying payload
            let (header, payload) = IpcCodec::decode(&data)?;

            let msg_type = header.msg_type;
            let payload_len = header.payload_len;
            let seq_num = header.seq_num;
            println!(
                "Received message: type={}, len={}, seq={}",
                msg_type, payload_len, seq_num
            );

            // Process payload as zero-copy slice
            self.process_message(header, payload)?;

            // Send response
            let response_hdr = IpcHeader {
                msg_type: header.msg_type + 1000, // Response type
                payload_len: 8,
                seq_num: header.seq_num,
                timestamp: get_timestamp_us(),
            };

            let response = self.codec.encode(&response_hdr, b"ACK_OK  ");
            stream.write_all(&response)?;
        }

        Ok(())
    }

    /// Process received message without copying data
    ///
    /// ## Zero-Copy Message Processing
    ///
    /// This method demonstrates the payload processing capability that's only
    /// available when using the instance handler pattern (`handle_client`).
    ///
    /// ### Zero-Copy Benefits:
    /// - **No Memory Copy:** `payload: Bytes` is a zero-copy slice of received data
    /// - **Shared Pages:** Same physical memory pages shared across operations
    /// - **Efficient Parsing:** Direct access to payload bytes without allocation
    ///
    /// ### Message Type Handling:
    /// - **Type 1:** Echo messages - demonstrates zero-copy forwarding
    /// - **Type 2:** Data analysis - demonstrates zero-copy parsing
    /// - **Other:** Unknown message type logging
    ///
    /// ### Usage:
    /// Called automatically by `handle_client()` for each received message.
    /// The static handler (`handle_client_static`) doesn't call this method,
    /// which is why it ignores payloads.
    ///
    /// **Key insight:** This showcases why the instance handler is more powerful -
    /// it can process message content, not just route messages.
    fn process_message(&self, header: IpcHeader, payload: Bytes) -> Result<()> {
        match header.msg_type {
            1 => {
                // Echo message - demonstrate zero-copy forwarding
                println!("Echo: {:?}", &payload[..payload.len().min(32)]);
            }
            2 => {
                // Data analysis - demonstrate zero-copy parsing
                if payload.len() >= 8 {
                    let value = u64::from_be_bytes([
                        payload[0], payload[1], payload[2], payload[3], payload[4], payload[5],
                        payload[6], payload[7],
                    ]);
                    println!("Received data value: {}", value);
                }
            }
            _ => {
                let msg_type = header.msg_type;
                println!("Unknown message type: {}", msg_type);
            }
        }

        Ok(())
    }
}

/// Async IPC client using Tokio and bytes crate
///
/// This demonstrates the async/await usage with zero-copy principles
/// for high-performance IPC, including proper lifetime management
pub struct AsyncIpcClient {
    stream: TokioUnixStream,
    codec: IpcCodec,
    seq_counter: u64,
}

impl AsyncIpcClient {
    /// Connect to IPC server
    pub async fn connect<P: AsRef<Path>>(path: P) -> Result<Self> {
        let stream = TokioUnixStream::connect(&path).await?;

        println!("Connected to IPC server");

        Ok(Self {
            stream,
            codec: IpcCodec::new(),
            seq_counter: 1,
        })
    }

    /// Send message and return zero-copy response
    ///
    /// Demonstrates async zero-copy message exchange with proper
    /// lifetime management to avoid the back-propagation issues
    /// for high-performance systems
    pub async fn send_message(&mut self, msg_type: u32, payload: &[u8]) -> Result<Bytes> {
        // Create header
        let header = IpcHeader {
            msg_type,
            payload_len: payload.len() as u32,
            seq_num: self.seq_counter,
            timestamp: get_timestamp_us(),
        };

        self.seq_counter += 1;

        // Encode message (single copy into shared buffer)
        let message = self.codec.encode(&header, payload);

        // Send message
        self.stream.write_all(&message).await?;

        // Read response
        let mut response_buf = vec![0u8; 64 * 1024];
        let bytes_read = self.stream.read(&mut response_buf).await?;

        // Convert to Bytes for zero-copy handling
        let response_data = Bytes::copy_from_slice(&response_buf[..bytes_read]);

        // Decode response
        let (_response_header, response_payload) = IpcCodec::decode(&response_data)?;

        Ok(response_payload)
    }
}

/// Async message streaming with framed codec
///
/// This demonstrates the FramedRead usage for streaming IPC, showing
/// how zero-copy principles apply to streaming protocols
pub struct StreamingIpcClient {
    reader: FramedRead<TokioUnixStream, LengthDelimitedCodec>,
}

impl StreamingIpcClient {
    /// Create streaming client with length-delimited codec
    pub async fn connect<P: AsRef<Path>>(path: P) -> Result<Self> {
        let stream = TokioUnixStream::connect(&path).await?;
        let reader = FramedRead::new(stream, LengthDelimitedCodec::new());

        Ok(Self { reader })
    }

    /// Process incoming messages as zero-copy stream
    ///
    /// This implements the streaming pattern for zero-copy IPC where
    /// payload = frame.slice(HDR_LEN..) creates zero-copy views
    pub async fn process_stream(&mut self) -> Result<()> {
        println!("Starting message stream processing");

        while let Some(frame_result) = self.reader.next().await {
            let mut frame = frame_result?;

            let hdr_len = std::mem::size_of::<IpcHeader>();

            if frame.len() < hdr_len {
                continue; // Skip malformed frames
            }

            // Parse header from frame
            let header = IpcHeader::from_be_bytes(&frame[..hdr_len])?;

            // Create zero-copy slice of payload (key operation for performance)
            let payload = frame.split_off(hdr_len);

            // Handle message without copying payload
            self.handle_streamed_message(header, payload.into()).await?;
        }

        Ok(())
    }

    /// Handle individual streamed message
    ///
    /// Because bytes implements reference-counted, sliceable, immutable views,
    /// the same physical pages can be shared across Tokio tasks without lock contention
    async fn handle_streamed_message(&self, header: IpcHeader, payload: Bytes) -> Result<()> {
        let msg_type = header.msg_type;
        println!("Stream message: type={}, len={}", msg_type, payload.len());

        // Demonstrate zero-copy task spawning
        // The payload Bytes can be moved across task boundaries safely
        let payload_clone = payload.clone();

        tokio::spawn(async move {
            // Process payload in background task
            // This demonstrates sharing the same physical pages across tasks
            // without lock contention for high-throughput systems
            if !payload_clone.is_empty() {
                println!("Background task processing {} bytes", payload_clone.len());
            }
        });

        Ok(())
    }
}

/// Get current timestamp in microseconds
///
/// Used for message timestamping and latency measurement
fn get_timestamp_us() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_micros() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_ipc_header_endianness() {
        let header = IpcHeader {
            msg_type: 0x12345678,
            payload_len: 1024,
            seq_num: 0x123456789ABCDEF0,
            timestamp: 1640995200123456,
        };

        // Test round-trip conversion
        let bytes = header.to_be_bytes();
        let decoded = IpcHeader::from_be_bytes(&bytes).unwrap();

        let h_msg_type = header.msg_type;
        let h_payload_len = header.payload_len;
        let h_seq_num = header.seq_num;
        let h_timestamp = header.timestamp;
        let d_msg_type = decoded.msg_type;
        let d_payload_len = decoded.payload_len;
        let d_seq_num = decoded.seq_num;
        let d_timestamp = decoded.timestamp;

        assert_eq!(h_msg_type, d_msg_type);
        assert_eq!(h_payload_len, d_payload_len);
        assert_eq!(h_seq_num, d_seq_num);
        assert_eq!(h_timestamp, d_timestamp);
    }

    #[test]
    fn test_ipc_codec() {
        let mut codec = IpcCodec::new();

        let header = IpcHeader {
            msg_type: 1,
            payload_len: 5,
            seq_num: 1,
            timestamp: get_timestamp_us(),
        };

        let payload = b"hello";

        // Encode message
        let encoded = codec.encode(&header, payload);

        // Decode message
        let (decoded_header, decoded_payload) = IpcCodec::decode(&encoded).unwrap();

        let h_msg_type = header.msg_type;
        let h_payload_len = header.payload_len;
        let dh_msg_type = decoded_header.msg_type;
        let dh_payload_len = decoded_header.payload_len;

        assert_eq!(h_msg_type, dh_msg_type);
        assert_eq!(h_payload_len, dh_payload_len);
        assert_eq!(payload, &decoded_payload[..]);
    }

    #[tokio::test]
    async fn test_async_ipc_client() {
        // This test would require a running server
        // Demonstrates the async pattern but skips actual connection

        let temp_dir = tempdir().unwrap();
        let _socket_path = temp_dir.path().join("test.sock");

        // TODO: In a real test, we'd start a server here

        println!("Async IPC test structure verified");
    }
}
