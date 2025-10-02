/// Lifetime Back-Propagation Examples
///
/// This mod demonstrates the lifetime back-propagation issues mentioned
/// with zero-copy views and provides solutions for safely using zero-copy views
/// across async boundaries and thread spawning.
///
/// Addressed:
/// - FrameView borrows from ring buffer can't be tokio::spawn'd across threads
/// - Ring buffer lifetime must outlive tasks using its data
/// - Passing FFI buffers into async tasks requires epoch-style recycling
/// - Converting to Arc<Bytes> for cross-task sharing
use crate::{FrameView, PcapRecordHeader};
use bytes::{Bytes, BytesMut};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Mutex};
use tokio::time::sleep;

/// Convert to owned data for cross-task sharing
///
/// This demonstrates converting zero-copy views to owned data
/// when crossing async boundaries in high-performance systems
pub async fn solution_owned_data() -> Result<(), Box<dyn std::error::Error>> {
    // Simulate ring buffer with some data
    let mut ring_buffer = vec![0u8; 1024];

    // Create fake PCAP header
    let header = PcapRecordHeader {
        ts_sec: 1640995200,
        ts_usec: 123456,
        incl_len: 64,
        orig_len: 64,
    };

    unsafe {
        let header_ptr = ring_buffer.as_mut_ptr() as *mut PcapRecordHeader;
        *header_ptr = header;
    }

    for (i, item) in ring_buffer[16..80].iter_mut().enumerate() {
        *item = (i as u8) ^ 0xAA;
    }

    let frame = unsafe { FrameView::from_raw(ring_buffer.as_ptr(), 80) };

    // Convert to owned data before crossing async boundary
    let owned_header = *frame.hdr;
    let owned_payload = frame.bytes.to_vec();

    let task = tokio::spawn(async move {
        println!("Task processing owned data: {} bytes", owned_payload.len());

        // Simulate async processing
        sleep(Duration::from_millis(10)).await;

        println!("Task completed, header timestamp: {} µs", owned_header.ts());
    });

    task.await?;
    Ok(())
}

/// Use Arc<Bytes> for reference-counted sharing - leverage `bytes` crate for zero-copy async operations
pub async fn solution_arc_bytes() -> Result<(), Box<dyn std::error::Error>> {

    let mut buf = BytesMut::new();

    // Add PCAP header
    let header = PcapRecordHeader {
        ts_sec: 1640995200,
        ts_usec: 123456,
        incl_len: 64,
        orig_len: 64,
    };

    buf.extend_from_slice(unsafe {
        std::slice::from_raw_parts(
            &header as *const PcapRecordHeader as *const u8,
            std::mem::size_of::<PcapRecordHeader>(),
        )
    });

    // Add packet data
    for i in 0..64 {
        buf.extend_from_slice(&[i ^ 0x55]);
    }

    let shared_data: Bytes = buf.freeze();

    let tasks: Vec<_> = (0..3)
        .map(|task_id| {
            let data_clone = shared_data.clone();

            tokio::spawn(async move {
                println!("Task {} processing {} bytes", task_id, data_clone.len());

                // Parse header from shared data
                if data_clone.len() >= std::mem::size_of::<PcapRecordHeader>() {
                    let header = unsafe { &*(data_clone.as_ptr() as *const PcapRecordHeader) };

                    println!("Task {} sees timestamp: {} µs", task_id, header.ts());
                }

                // Simulate processing time
                sleep(Duration::from_millis(task_id * 5)).await;

                println!("Task {} completed", task_id);
            })
        })
        .collect();

    // Wait for all tasks to complete
    for task in tasks {
        task.await?;
    }

    Ok(())
}

/// Epoch-style recycling for FFI buffers
///
/// Demonstrates the epoch-style recycle pattern for handling FFI buffers
/// that must be recycled after async boundaries.
pub struct EpochRecycler {
    /// Channel for returning processed buffers
    return_channel: mpsc::UnboundedSender<Vec<u8>>,
    /// Pool of available buffers
    buffer_pool: Arc<Mutex<Vec<Vec<u8>>>>,
    /// Current epoch counter
    epoch: Arc<Mutex<u64>>,
}

impl EpochRecycler {
    /// Create new epoch recycler
    pub fn new() -> (Self, mpsc::UnboundedReceiver<Vec<u8>>) {
        let (tx, rx) = mpsc::unbounded_channel();

        // Pre-allocate buffer pool
        let mut pool = Vec::new();
        for _ in 0..10 {
            pool.push(vec![0u8; 4096]);
        }

        let recycler = Self {
            return_channel: tx,
            buffer_pool: Arc::new(Mutex::new(pool)),
            epoch: Arc::new(Mutex::new(0)),
        };

        (recycler, rx)
    }

    /// Get buffer from pool
    pub async fn get_buffer(&self) -> Option<Vec<u8>> {
        let mut pool = self.buffer_pool.lock().await;
        pool.pop()
    }

    /// Process buffer with epoch recycling
    ///
    /// This demonstrates the pattern: "recycle the whole batch after
    /// every await boundary or convert to Arc<Bytes>"
    pub async fn process_with_epoch(
        &self,
        mut buffer: Vec<u8>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        {
            let mut epoch = self.epoch.lock().await;
            *epoch += 1;
            println!("Starting epoch {}", *epoch);
        }

        let header = PcapRecordHeader {
            ts_sec: 1640995200,
            ts_usec: 123456,
            incl_len: 100,
            orig_len: 100,
        };

        let header_bytes = unsafe {
            std::slice::from_raw_parts(
                &header as *const PcapRecordHeader as *const u8,
                std::mem::size_of::<PcapRecordHeader>(),
            )
        };
        buffer[..header_bytes.len()].copy_from_slice(header_bytes);

        for i in 0..100 {
            buffer[header_bytes.len() + i] = (i as u8) ^ 0x33;
        }

        let frame = unsafe { FrameView::from_raw(buffer.as_ptr(), header_bytes.len() + 100) };

        println!(
            "Processing frame: {} bytes, timestamp: {} µs",
            frame.bytes.len(),
            frame.hdr.ts()
        );

        // Simulate async processing - this is where we need to be careful
        // about buffer lifetime
        sleep(Duration::from_millis(5)).await;

        // CRITICAL: After await boundary, return buffer to pool
        if self.return_channel.send(buffer).is_err() {
            eprintln!("Failed to return buffer to pool");
        }

        println!("Buffer returned to pool after epoch completion");
        Ok(())
    }
}

/// How to properly structure zero-copy code to avoid the
/// lifetime back-propagation issues in zero-copy systems
pub async fn safe_async_spawning() -> Result<(), Box<dyn std::error::Error>> {
    let (recycler, mut return_rx) = EpochRecycler::new();

    // Spawn background task to handle returned buffers
    let pool_clone = Arc::clone(&recycler.buffer_pool);
    let pool_task = tokio::spawn(async move {
        while let Some(returned_buffer) = return_rx.recv().await {
            println!(
                "Received returned buffer of {} bytes",
                returned_buffer.len()
            );

            // Return to pool for reuse
            let mut pool = pool_clone.lock().await;
            pool.push(returned_buffer);
            println!("Buffer returned to pool, pool size: {}", pool.len());
        }
    });

    // Process multiple buffers with epoch recycling
    let processing_tasks: Vec<_> = (0..5)
        .map(|i| {
            let recycler_clone = recycler.clone();

            tokio::spawn(async move {
                if let Some(buffer) = recycler_clone.get_buffer().await {
                    println!("Task {} got buffer from pool", i);

                    if let Err(e) = recycler_clone.process_with_epoch(buffer).await {
                        eprintln!("Task {} error: {}", i, e);
                    }
                } else {
                    println!("Task {} couldn't get buffer from pool", i);
                }
            })
        })
        .collect();

    for task in processing_tasks {
        task.await?;
    }

    // Allow time for buffer returns
    sleep(Duration::from_millis(100)).await;

    // Signal shutdown and wait for pool task
    drop(recycler.return_channel);
    pool_task.await?;

    Ok(())
}

impl Clone for EpochRecycler {
    fn clone(&self) -> Self {
        Self {
            return_channel: self.return_channel.clone(),
            buffer_pool: Arc::clone(&self.buffer_pool),
            epoch: Arc::clone(&self.epoch),
        }
    }
}

/// Combines all the techniques to show how to properly handle
/// zero-copy data across async boundaries
pub async fn complete_lifetime_solution() -> Result<(), Box<dyn std::error::Error>> {
    println!("\n=== Complete Lifetime Management ===");

    // Run all attempts in sequence
    solution_owned_data().await?;
    sleep(Duration::from_millis(100)).await;

    solution_arc_bytes().await?;
    sleep(Duration::from_millis(100)).await;

    safe_async_spawning().await?;

    println!("All lifetime management showcase completed successfully!");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_owned_data_solution() {
        assert!(solution_owned_data().await.is_ok());
    }

    #[tokio::test]
    async fn test_arc_bytes_solution() {
        assert!(solution_arc_bytes().await.is_ok());
    }

    #[tokio::test]
    async fn test_epoch_recycling() {
        let (recycler, _rx) = EpochRecycler::new();

        if let Some(buffer) = recycler.get_buffer().await {
            assert!(recycler.process_with_epoch(buffer).await.is_ok());
        }
    }

    #[tokio::test]
    async fn test_complete_solution() {
        assert!(complete_lifetime_solution().await.is_ok());
    }
}
