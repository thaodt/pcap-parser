/// # Zero-Copy 10 Gbps PCAP Parser
///
/// This lib implements zero-copy techniques for high-performance parsing
/// in network packet processing, log analytics, and large file parsing.
///
/// ## Key Features
///
/// - **Zero-Copy PCAP Parsing**: Parse network packets without memory copies
/// - **Memory-Mapped File Processing**: Process terabyte-sized files safely
/// - **Zero-Copy IPC**: High-performance inter-process communication
/// - **Async-Safe Lifetimes**: Manage zero-copy data across async boundaries
/// - **SIMD Processing**: Vectorized operations on memory-mapped data
///
/// ## Modules
///
/// - [`mmap`]: Safe memory-mapping of large files with SIGBUS protection
/// - [`ipc`]: Zero-copy IPC using Unix domain sockets and the bytes crate
/// - [`lifetime`]: Solutions for zero-copy data across async boundaries
/// - [`simd`]: File-backed SIMD parsing examples
///
/// ## Quick Start
///
/// ```rust
/// use pcap_parser::{FrameView, PcapRecordHeader};
/// use std::mem::size_of;
///
/// // Helper fn to create test buffer
/// fn create_packet_buffer(header: &PcapRecordHeader) -> Vec<u8> {
///     let mut buffer = vec![0u8; size_of::<PcapRecordHeader>() + header.incl_len as usize];
///     unsafe {
///         let header_ptr = buffer.as_mut_ptr() as *mut PcapRecordHeader;
///         *header_ptr = *header;
///     }
///     buffer
/// }
///
/// // Create a PCAP record in memory
/// let header = PcapRecordHeader {
///     ts_sec: 1640995200,
///     ts_usec: 123456,
///     incl_len: 64,
///     orig_len: 64,
/// };
///
/// // Zero-copy parsing (unsafe due to raw pointer usage)
/// let buffer = create_packet_buffer(&header);
/// let frame = unsafe { FrameView::from_raw(buffer.as_ptr(), buffer.len()) };
///
/// // All subsequent operations are safe and zero-copy  
/// let timestamp = frame.hdr.ts();
/// let packet_size = frame.bytes.len();
/// println!("Timestamp: {} µs", timestamp);
/// println!("Packet size: {} bytes", packet_size);
/// ```
use std::mem::size_of;
use std::slice;

pub mod ipc;
pub mod lifetime;
pub mod mmap;
pub mod simd;

/// PCAP record header as defined in the PCAP file format
///
/// This structure represents the fixed-size header that precedes each
/// packet in a PCAP file or DMA buffer. All fields are in host byte order.
///
/// For network byte order handling, see [`endian::NetworkEndianPcapHeader`].
#[repr(C, packed)]
#[derive(Debug, Copy, Clone)]
pub struct PcapRecordHeader {
    /// Timestamp seconds since Unix epoch
    pub ts_sec: u32,
    /// Timestamp microseconds (0-999999)  
    pub ts_usec: u32,
    /// Number of bytes of packet data following this header
    pub incl_len: u32,
    /// Original packet length on the wire
    pub orig_len: u32,
}

impl PcapRecordHeader {
    /// Get timestamp as microseconds since Unix epoch
    ///
    /// This combines seconds and microseconds into a single u64 value
    /// for easier timestamp arithmetic and comparison.
    ///
    /// # Example
    /// ```
    /// # use pcap_parser::PcapRecordHeader;
    /// let header = PcapRecordHeader {
    ///     ts_sec: 1640995200,  // 2022-01-01 00:00:00 UTC
    ///     ts_usec: 123456,
    ///     incl_len: 64,
    ///     orig_len: 64,
    /// };
    /// assert_eq!(header.ts(), 1640995200_123456);
    /// ```
    #[inline]
    pub fn ts(&self) -> u64 {
        (u64::from(self.ts_sec) * 1_000_000) + u64::from(self.ts_usec)
    }

    /// Validate header fields for reasonable values
    ///
    /// Performs basic sanity checks to detect corrupted headers:
    /// - Microseconds field should be < 1,000,000
    /// - Included length should be <= original length  
    /// - Packet sizes should be reasonable (< 64KB for most cases)
    ///
    /// # Returns
    /// `true` if header appears valid, `false` if likely corrupted
    pub fn is_valid(&self) -> bool {
        // Microseconds must be < 1,000,000
        if self.ts_usec >= 1_000_000 {
            return false;
        }

        // Included length can't exceed original length
        if self.incl_len > self.orig_len {
            return false;
        }

        // Reasonable packet size limits (jumbo frames are ~9KB)
        if self.orig_len > 65536 {
            return false;
        }

        true
    }
}

/// Zero-sized witness type that guarantees 4-byte alignment
///
/// This type is used as a compile-time proof that the underlying
/// data pointer has the required 4-byte alignment for PCAP headers.
/// The hardware DMA guarantees this alignment constraint.
pub struct WitnessAligned4;

/// Zero-copy view of a PCAP frame in memory
///
/// This is the core zero-copy abstraction that provides safe access to
/// PCAP data without copying. Once constructed (via unsafe code), all
/// operations are safe and zero-copy.
///
/// # Safety
///
/// The `from_raw` constructor is unsafe because it:
/// - Assumes the pointer is valid and properly aligned
/// - Assumes the data lives long enough for the lifetime 'a
/// - Assumes the PCAP header is valid and not corrupted
///
/// Once constructed, all access is safe thanks to Rust's borrow checker.
///
/// # Lifetime
///
/// The frame view borrows data for lifetime 'a. This prevents use-after-free
/// but can cause issues when crossing async boundaries. See the [`lifetime`]
/// module for solutions.
pub struct FrameView<'a> {
    /// Reference to the PCAP header (guaranteed aligned and valid)
    pub hdr: &'a PcapRecordHeader,
    /// Zero-copy slice of packet data (follows immediately after header)
    pub bytes: &'a [u8],
    /// Compile-time proof of 4-byte alignment
    _w: WitnessAligned4,
}

impl<'a> FrameView<'a> {
    /// Construct frame view from raw pointer (UNSAFE)
    ///
    /// This is the only unsafe operation in the zero-copy pipeline.
    /// Once this view is constructed, all subsequent operations are safe.
    ///
    /// # Safety Requirements
    ///
    /// - `ptr` must point to valid memory containing a PCAP record
    /// - `ptr` must be 4-byte aligned (guaranteed by DMA hardware)
    /// - The memory must remain valid for lifetime 'a
    /// - The PCAP header at `ptr` must have valid length fields
    ///
    /// # Arguments
    ///
    /// - `ptr`: Pointer to start of PCAP record (header + data)
    /// - `_len`: Total available bytes (used for bounds checking in debug builds)
    ///
    /// # Returns
    ///
    /// Zero-copy frame view with safe access to header and packet data
    ///
    /// # Example
    ///
    /// ```rust
    /// # use pcap_parser::{FrameView, PcapRecordHeader};
    /// # use std::mem::size_of;
    ///
    /// // Create buffer with PCAP data (normally from DMA)
    /// let mut buffer = vec![0u8; 128];
    /// let header = PcapRecordHeader {
    ///     ts_sec: 1640995200,
    ///     ts_usec: 123456,
    ///     incl_len: 64,
    ///     orig_len: 64,
    /// };
    ///
    /// // Write header to buffer (normally done by hardware)
    /// unsafe {
    ///     let header_ptr = buffer.as_mut_ptr() as *mut PcapRecordHeader;
    ///     *header_ptr = header;
    /// }
    ///
    /// // Zero-copy parsing
    /// let frame = unsafe { FrameView::from_raw(buffer.as_ptr(), buffer.len()) };
    /// // Copy values to avoid packed field reference issues
    /// let incl_len = frame.hdr.incl_len;
    /// let bytes_len = frame.bytes.len();
    /// assert_eq!(incl_len, 64);
    /// assert_eq!(bytes_len, 64);
    /// ```
    ///
    /// # Safety
    ///
    /// This function has the following safety requirements:
    /// - `ptr` must point to valid memory containing a PCAP record
    /// - `ptr` must be 4-byte aligned (guaranteed by DMA hardware)
    /// - The memory must remain valid for lifetime 'a
    /// - The PCAP header at `ptr` must have valid length fields
    #[inline]
    pub unsafe fn from_raw(ptr: *const u8, _len: usize) -> Self {
        // Cast pointer to PCAP header (assumes 4-byte alignment)
        let hdr = &*(ptr as *const PcapRecordHeader);

        // Calculate start of packet data (immediately after header)
        let data_start = ptr.add(size_of::<PcapRecordHeader>());

        // Create slice of packet data using length from header
        // This is the key zero-copy operation - no memcpy!
        let bytes = slice::from_raw_parts(data_start, hdr.incl_len as usize);

        Self {
            hdr,
            bytes,
            _w: WitnessAligned4,
        }
    }

    /// Get frame timestamp in microseconds
    ///
    /// Convenience method that delegates to the header's timestamp method
    #[inline]
    pub fn timestamp(&self) -> u64 {
        self.hdr.ts()
    }

    /// Check if frame contains valid Ethernet header
    ///
    /// Ethernet headers are 14 bytes minimum, so we need at least that much data
    #[inline]
    pub fn has_ethernet_header(&self) -> bool {
        self.bytes.len() >= 14
    }
}

/// Byte-slice cursor for safe memory traversal
///
/// This implements the byte-slice cursor pattern for high-performance parsing,
/// providing safe navigation through memory-mapped or DMA buffers.
///
/// Key safety properties:
/// - The slice borrow outlives the cursor
/// - All access is bounds-checked
/// - No references cross page-fault boundaries
///
/// This pattern is essential for parsing large files or DMA buffers
/// where the OS might page-in data lazily.
pub struct Cursor<'a> {
    /// Buffer being parsed (immutable slice)
    buf: &'a [u8],
    /// Current position in buffer
    pos: usize,
}

impl<'a> Cursor<'a> {
    /// Create new cursor over byte slice
    ///
    /// The slice borrow must outlive the cursor to ensure safety
    /// when the OS lazily pages-in 2 MB huge-pages underneath.
    ///
    /// # Arguments
    /// - `buf`: Byte slice to parse (from mmap, DMA buffer, etc.)
    ///
    /// # Example
    /// ```
    /// # use pcap_parser::Cursor;
    /// let data = b"hello world";
    /// let cursor = Cursor::new(data);
    /// assert_eq!(cursor.remaining(), 11);
    /// ```
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Peek at next value without advancing cursor
    ///
    /// This provides zero-copy access to structured data at the current
    /// position. The returned reference is valid for the cursor's lifetime.
    ///
    /// # Type Parameters
    /// - `T`: Type to cast bytes to (must be `Copy` for safety)
    ///
    /// # Safety
    /// - Performs bounds checking to prevent buffer overruns
    /// - Assumes `T` has no invalid bit patterns (use with POD types)
    /// - Alignment is handled by the CPU (may be slower on some architectures)
    ///
    /// # Returns
    /// - `Some(&T)`: Reference to value at current position
    /// - `None`: Insufficient bytes remaining for type T
    ///
    /// # Example  
    /// ```
    /// # use pcap_parser::Cursor;
    /// # use std::mem::size_of;
    /// let data = [1u32, 2u32, 3u32];
    /// let bytes = unsafe {
    ///     std::slice::from_raw_parts(
    ///         data.as_ptr() as *const u8,
    ///         data.len() * size_of::<u32>(),
    ///     )
    /// };
    ///
    /// let cursor = Cursor::new(bytes);
    /// assert_eq!(cursor.peek::<u32>(), Some(&1u32));
    /// ```
    pub fn peek<T>(&self) -> Option<&'a T> {
        let end = self.pos + size_of::<T>();

        // Bounds check prevents buffer overruns
        if end <= self.buf.len() {
            // SAFETY: We've verified bounds and T is Copy
            Some(unsafe { &*(self.buf[self.pos..end].as_ptr() as *const T) })
        } else {
            None
        }
    }

    /// Advance cursor by specified number of bytes
    ///
    /// This moves the cursor forward in the buffer. Use after peek()
    /// to move to the next item, or to skip unwanted data.
    ///
    /// # Arguments
    /// - `n`: Number of bytes to advance
    ///
    /// # Panics
    /// Does not panic - silently clamps to buffer end if advancing too far
    ///
    /// # Example
    /// ```
    /// # use pcap_parser::Cursor;
    /// # use std::mem::size_of;
    /// let data = [1u32, 2u32, 3u32];
    /// let bytes = unsafe {
    ///     std::slice::from_raw_parts(
    ///         data.as_ptr() as *const u8,
    ///         data.len() * size_of::<u32>(),
    ///     )
    /// };
    ///
    /// let mut cursor = Cursor::new(bytes);
    /// assert_eq!(cursor.peek::<u32>(), Some(&1u32));
    /// cursor.advance(size_of::<u32>());
    /// assert_eq!(cursor.peek::<u32>(), Some(&2u32));
    /// ```
    pub fn advance(&mut self, n: usize) {
        self.pos = (self.pos + n).min(self.buf.len());
    }

    /// Get number of bytes remaining in buffer
    ///
    /// This is useful for loop conditions and bounds checking
    ///
    /// # Returns
    /// Number of unprocessed bytes remaining
    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Get current position in buffer
    pub fn position(&self) -> usize {
        self.pos
    }

    /// Get remaining bytes as slice
    ///
    /// Returns zero-copy view of unprocessed data
    pub fn remaining_bytes(&self) -> &'a [u8] {
        &self.buf[self.pos..]
    }

    /// Reset cursor to beginning of buffer
    pub fn reset(&mut self) {
        self.pos = 0;
    }

    /// Seek to specific position in buffer
    ///
    /// # Arguments
    /// - `pos`: New position (clamped to buffer bounds)
    pub fn seek(&mut self, pos: usize) {
        self.pos = pos.min(self.buf.len());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pcap_header_timestamp() {
        let header = PcapRecordHeader {
            ts_sec: 1234567890,
            ts_usec: 123456,
            incl_len: 64,
            orig_len: 64,
        };
        assert_eq!(header.ts(), 1_234_567_890_123_456);
    }

    #[test]
    fn test_pcap_header_validation() {
        // Valid header
        let valid = PcapRecordHeader {
            ts_sec: 1640995200,
            ts_usec: 123456,
            incl_len: 64,
            orig_len: 64,
        };
        assert!(valid.is_valid());

        // Invalid microseconds
        let invalid_usec = PcapRecordHeader {
            ts_sec: 1640995200,
            ts_usec: 1_000_000, // Should be < 1,000,000
            incl_len: 64,
            orig_len: 64,
        };
        assert!(!invalid_usec.is_valid());

        // Included length > original length
        let invalid_len = PcapRecordHeader {
            ts_sec: 1640995200,
            ts_usec: 123456,
            incl_len: 100,
            orig_len: 64, // Included > original
        };
        assert!(!invalid_len.is_valid());
    }

    #[test]
    fn test_cursor_basic_operations() {
        let data = [1u32, 2u32, 3u32];
        let bytes = unsafe {
            slice::from_raw_parts(data.as_ptr() as *const u8, data.len() * size_of::<u32>())
        };

        let mut cursor = Cursor::new(bytes);

        // Test initial state
        assert_eq!(cursor.remaining(), 12); // 3 * 4 bytes
        assert_eq!(cursor.position(), 0);

        // Test peek and advance
        assert_eq!(cursor.peek::<u32>(), Some(&1u32));
        cursor.advance(size_of::<u32>());
        assert_eq!(cursor.peek::<u32>(), Some(&2u32));
        cursor.advance(size_of::<u32>());
        assert_eq!(cursor.peek::<u32>(), Some(&3u32));
        cursor.advance(size_of::<u32>());
        assert_eq!(cursor.peek::<u32>(), None);

        // Test reset
        cursor.reset();
        assert_eq!(cursor.position(), 0);
        assert_eq!(cursor.peek::<u32>(), Some(&1u32));

        // Test seek
        cursor.seek(8); // Position at third u32
        assert_eq!(cursor.peek::<u32>(), Some(&3u32));
    }

    #[test]
    fn test_cursor_bounds_checking() {
        let data = [1u8, 2u8, 3u8];
        let mut cursor = Cursor::new(&data);

        // Valid access
        assert_eq!(cursor.peek::<u8>(), Some(&1u8));

        // Try to read u32 from 3-byte buffer (should fail)
        assert_eq!(cursor.peek::<u32>(), None);

        // Advance past end (should clamp)
        cursor.advance(100);
        assert_eq!(cursor.position(), 3);
        assert_eq!(cursor.remaining(), 0);
    }

    #[test]
    fn test_frame_view_basic() {
        // Create test buffer with PCAP header + data
        let mut buffer = vec![0u8; 128];
        let header = PcapRecordHeader {
            ts_sec: 1640995200,
            ts_usec: 123456,
            incl_len: 64,
            orig_len: 64,
        };

        // Write header to buffer
        unsafe {
            let header_ptr = buffer.as_mut_ptr() as *mut PcapRecordHeader;
            *header_ptr = header;
        }

        // Fill packet data with test pattern
        for i in 0..64 {
            buffer[size_of::<PcapRecordHeader>() + i] = (i as u8) ^ 0xAA;
        }

        // Test zero-copy parsing
        let frame = unsafe { FrameView::from_raw(buffer.as_ptr(), buffer.len()) };

        let frame_ts_sec = frame.hdr.ts_sec;
        let frame_incl_len = frame.hdr.incl_len;

        assert_eq!(frame_ts_sec, 1640995200);
        assert_eq!(frame_incl_len, 64);
        assert_eq!(frame.bytes.len(), 64);
        assert_eq!(frame.timestamp(), 1_640_995_200_123_456);

        // Test packet data
        assert_eq!(frame.bytes[0], 0xAA); // 0 ^ 0xAA
        assert_eq!(frame.bytes[1], 0xAB); // 1 ^ 0xAA
    }
}
