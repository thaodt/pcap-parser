# Zero-copy 10 Gbps PCAP Parser

A high-performance packet capture parser inspired by my team discussion about parsing network packets without memory copies. This project implements zero-copy techniques for 10+ Gbps (expected) network processing, demonstrating memory-efficient parsing patterns for terabyte-sized files and high-frequency data streams.

## Background

This lib emerged from recent team discussion about the challenges of packet capture analysis at scale:

- **The Problem**: Traditional parsers copy packet data multiple times, limiting throughput to ~1 Gbps
- **The Solution**: Zero-copy techniques that work directly on DMA buffers (not yet implemented here) and memory-mapped files
- **The Goal**: Parse network packets at line rate (10+ Gbps) without memory allocations in the critical path

## Key Features

- **Zero-Copy PCAP Parsing**: Parse network packets without memory copies using unsafe pointer operations with safe abstractions
- **Memory-Mapped File Processing**: Safely process terabyte-sized files with SIGBUS protection and huge page optimization
- **Zero-Copy IPC**: High-performance inter-process communication using Unix domain sockets and reference-counted buffers
- **Async-Safe Lifetimes**: explore solutions for managing zero-copy data across async boundaries and task spawning
- **SIMD Processing**: Vectorized operations on memory-mapped data for bulk processing

## Testing Philosophy

### Comprehensive Unit Testing

- **Property-based testing** for PCAP header validation (`test_pcap_header_validation`)
- **Bounds checking** for cursor operations (`test_cursor_bounds_checking`)
- **Zero-copy verification** ensuring no data copying in critical paths (`test_frame_view_basic`)
- **Edge case coverage** for empty files, truncated data, and alignment issues

### Integration Testing

- **IPC patterns demonstration** in [`examples/ipc_patterns.rs`](examples/ipc_patterns.rs)
- A simple **performance benchmarking** comparing static vs instance handler patterns
- **Cross-platform compatibility** with feature flags for different OS capabilities

## Usage Examples

### Basic Zero-Copy Parsing

```rust
use pcap_parser::{FrameView, PcapRecordHeader};

// Create PCAP record (normally)
let header = PcapRecordHeader {
    ts_sec: 1640995200,
    ts_usec: 123456,
    incl_len: 64,
    orig_len: 64,
};

// Zero-copy parsing (single unsafe operation)
let buffer = create_packet_buffer(&header);
let frame = unsafe { FrameView::from_raw(buffer.as_ptr(), buffer.len()) };

// All subsequent operations are safe and zero-copy
println!("Timestamp: {} μs", frame.timestamp());
println!("Packet size: {} bytes", frame.bytes.len());
```

### Memory-Mapped File Processing

```rust
use pcap_parser::mmap::SafeMmapFile;

// Open big size file safely
let mmap_file = SafeMmapFile::open("capture.pcap")?;
let mut cursor = mmap_file.cursor();

// Process packets without loading entire file into memory
while let Some(header) = cursor.peek::<PcapRecordHeader>() {
    if header.is_valid() {
        cursor.advance(size_of::<PcapRecordHeader>());
        let packet_data = cursor.remaining_bytes();
        // Process packet...
        cursor.advance(header.incl_len as usize);
    }
}
```

### High-Performance (not yet confirmed) IPC

```rust
use pcap_parser::ipc::*;

// Server: Reuses 64KB buffer for all responses
let mut server = ZeroCopyIpcServer::bind("parser.sock")?;
let mut client_stream = server.accept_one()?;
server.handle_client(&mut client_stream)?;

// Client: Async communication
let mut client = AsyncIpcClient::connect("parser.sock").await?;
let response = client.send_message(1, b"packet data").await?;
```

## Running Examples

I also add a simple example demonstrating different usage patterns:

### IPC Patterns Comparison

```bash
cargo run --example ipc_patterns
```

**Output shows**:

- Memory allocation differences (64MB vs 64KB for 1000 messages)
- Speed improvements (typically 2-5x faster)
- Practical usage patterns for different performance requirements

### Running Tests

```bash
# Run all tests
cargo test

# Run with output
cargo test -- --nocapture

# Run specific module tests
cargo test cursor
cargo test pcap_header
```

## 🔧 Development

### Building

```bash
# Debug build
cargo build

# Release build (optimized)
cargo build --release

# With all features
cargo build --all-features
```

## Performance Results

waiting for benches!

## Safety

While this lib uses `unsafe` operations for zero-copy performance, safety is maintained through the codebase. The only unsafe operation exposed to users is `FrameView::from_raw()`, which is clearly documented with safety requirements.
