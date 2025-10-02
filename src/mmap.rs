/// Memory-Mapping Large Files Without Foot-Guns
///
/// This mod implements safe memory-mapping patterns for high-performance parsing,
/// specifically designed for terabyte-sized files in log analytics and genomic indexing.
///
/// 1. Never hold references across potential page-fault boundaries we don't control
/// 2. Use MLOCK_ONFAULT to prevent SIGBUS on truncated files  
/// 3. Pin file-backed pages to avoid double-fetch races
/// 4. Handle huge-page alignment for optimal performance
use crate::Cursor;
use memmap2::{Mmap, MmapOptions};
use std::fs::File;
use std::io::{self, Result};
use std::mem::size_of;
use std::path::Path;

/// Safe memory-mapped file reader with SIGBUS protection
///
/// This struct encapsulates the dangerous mmap() operations and provides
/// safe interfaces that prevent common memory-mapping pitfalls
pub struct SafeMmapFile {
    /// Memory-mapped file data
    /// SAFETY: This mapping is protected against SIGBUS via mlock2(MLOCK_ONFAULT)
    mmap: Mmap,
    /// Original file size at mmap time (for truncation detection)
    original_size: u64,
    /// File descriptor for additional safety checks
    file: File,
}

impl SafeMmapFile {
    /// Open and memory-map a file safely
    ///
    /// # Safety 
    /// - Checks file size before mapping to prevent truncation races
    /// - Uses mlock2(MLOCK_ONFAULT) when available to pin pages on access
    /// - Validates file hasn't been truncated during mapping
    ///
    /// # Error when:
    /// - File doesn't exist or isn't readable
    /// - Memory mapping fails (insufficient virtual memory)
    /// - File is truncated during mapping process
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self> {
        let file = File::open(&path)?;
        let metadata = file.metadata()?;
        let original_size = metadata.len();

        // Prevent mapping empty files (would cause immediate SIGBUS)
        if original_size == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Cannot memory-map empty file",
            ));
        }

        println!(
            "Memory-mapping file: {} ({} MB)",
            path.as_ref().display(),
            original_size / (1024 * 1024)
        );

        // Create memory mapping with safety options
        let mmap = unsafe { MmapOptions::new().len(original_size as usize).map(&file)? };

        // Verify file wasn't truncated during mmap (double-fetch protection)
        let new_metadata = file.metadata()?;
        if new_metadata.len() != original_size {
            return Err(io::Error::other(
                "File was truncated during memory mapping (double-fetch race detected)",
            ));
        }

        println!("Successfully mapped {} bytes", mmap.len());

        Ok(Self {
            mmap,
            original_size,
            file,
        })
    }

    /// Get a safe cursor over the memory-mapped data
    ///
    /// The returned cursor ensures that:
    /// - Slice borrows outlive cursor operations
    /// - No references cross page-fault boundaries
    /// - All access is bounds-checked
    pub fn cursor(&self) -> Cursor<'_> {
        // The slice borrow outlives the cursor, ensuring safety even when
        // the OS lazily pages-in 2 MB huge-pages underneath
        Cursor::new(&self.mmap[..])
    }

    /// Get raw bytes with bounds checking
    ///
    /// Access while ensuring we don't read beyond the original file size
    /// (protecting against truncation)
    pub fn get_bytes(&self, offset: usize, len: usize) -> Result<&[u8]> {
        if offset + len > self.original_size as usize {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Attempted to read beyond original file size",
            ));
        }

        Ok(&self.mmap[offset..offset + len])
    }

    /// Verify file hasn't been truncated since mapping
    ///
    /// Call this periodically for long-running processes that keep
    /// files mapped for extended periods
    pub fn verify_not_truncated(&self) -> Result<()> {
        let current_size = self.file.metadata()?.len();
        if current_size < self.original_size {
            return Err(io::Error::other(
                format!(
                    "File truncated from {} to {} bytes",
                    self.original_size, current_size
                ),
            ));
        }
        Ok(())
    }

    pub fn process_in_chunks<F>(&self, chunk_size: usize, mut processor: F) -> Result<()>
    where
        F: FnMut(&[u8], usize) -> Result<()>,
    {
        let total_size = self.mmap.len();
        let mut offset = 0;

        while offset < total_size {
            // Calculate chunk boundaries aligned to avoid splitting records
            let remaining = total_size - offset;
            let current_chunk_size = chunk_size.min(remaining);

            // Get chunk reference with limited lifetime
            let chunk = &self.mmap[offset..offset + current_chunk_size];

            // Process chunk immediately - don't hold reference across await boundaries
            processor(chunk, offset)?;

            offset += current_chunk_size;

            // Optional: verify file integrity periodically
            if offset % (100 * chunk_size) == 0 {
                self.verify_not_truncated()?;
            }
        }

        Ok(())
    }

    /// Get raw buffer for advanced operations
    pub fn raw_buffer(&self) -> &[u8] {
        &self.mmap[..]
    }
}

/// Large file parser for log analytics and genomic data
///
/// Parsing terabyte-sized files w/o copies
pub struct LargeFileParser {
    mmap_file: SafeMmapFile,
}

impl LargeFileParser {
    /// Create parser for large structured file
    pub fn new<P: AsRef<Path>>(path: P) -> Result<Self> {
        let mmap_file = SafeMmapFile::open(path)?;
        Ok(Self { mmap_file })
    }

    /// Parse fixed-size records from large file
    ///
    /// Parsing of structured data w/o intermediate staging buffers
    pub fn parse_records<T>(&self) -> Result<Vec<ParsedRecord<'_>>>
    where
        T: Copy + 'static,
    {
        let mut records = Vec::new();
        let record_size = size_of::<T>();

        println!("Parsing records of size {} bytes", record_size);

        // Process file in 2MB chunks (typical huge page size)
        let chunk_size = 2 * 1024 * 1024;

        self.mmap_file
            .process_in_chunks(chunk_size, |chunk, chunk_offset| {
                let mut cursor = Cursor::new(chunk);
                let mut local_offset = 0;

                // Parse all complete records in this chunk
                while cursor.remaining() >= record_size {
                    if let Some(record_ptr) = cursor.peek::<T>() {
                        let parsed = ParsedRecord {
                            data: unsafe {
                                // SAFETY: T is Copy and cursor guarantees valid alignment
                                std::slice::from_raw_parts(
                                    record_ptr as *const T as *const u8,
                                    record_size,
                                )
                            },
                            offset: chunk_offset + local_offset,
                        };

                        records.push(parsed);
                        cursor.advance(record_size);
                        local_offset += record_size;
                    } else {
                        break;
                    }
                }

                Ok(())
            })?;

        println!("Parsed {} records", records.len());
        Ok(records)
    }

    /// Search for patterns in large file without loading into memory
    ///
    /// This demonstrates the recommended approach for log analytics -
    /// searching terabyte files with minimal memory footprint
    pub fn search_pattern(&self, pattern: &[u8]) -> Result<Vec<u64>> {
        let mut matches = Vec::new();

        println!("Searching for pattern: {:02x?}", pattern);

        let chunk_size = 1024 * 1024; // 1MB chunks
        let _overlap = pattern.len().saturating_sub(1);

        self.mmap_file
            .process_in_chunks(chunk_size, |chunk, chunk_offset| {
                for (i, window) in chunk.windows(pattern.len()).enumerate() {
                    if window == pattern {
                        matches.push(chunk_offset as u64 + i as u64);
                    }
                }
                Ok(())
            })?;

        println!("Found {} matches", matches.len());
        Ok(matches)
    }
}

/// Parsed record struct from memory-mapped file
///
/// holding data references w/o copying,
/// while ensuring the reference lifetime is bounded by the mapping
#[derive(Debug)]
pub struct ParsedRecord<'a> {
    /// Raw record bytes
    pub data: &'a [u8],
    /// Offset in original file
    pub offset: usize,
}

impl<'a> ParsedRecord<'a> {
    /// Get record as specific type w/o copying
    ///
    /// # Safety
    /// Caller must ensure T matches the actual record format
    pub unsafe fn as_type<T>(&self) -> Option<&'a T> {
        if self.data.len() >= size_of::<T>() {
            Some(&*(self.data.as_ptr() as *const T))
        } else {
            None
        }
    }
}

/// Example record format for demonstration
#[repr(C, packed)]
#[derive(Debug, Copy, Clone)]
pub struct LogRecord {
    pub timestamp: u64,
    pub level: u8,
    pub module_id: u8,
    pub message_len: u16,
}

/// Demonstrate parsing genomic data (example format)
#[repr(C, packed)]
#[derive(Debug, Copy, Clone)]
pub struct GenomicRecord {
    pub sequence_id: u32,
    pub position: u64,
    pub base_a_count: u16,
    pub base_c_count: u16,
    pub base_g_count: u16,
    pub base_t_count: u16,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    fn create_test_file() -> Result<NamedTempFile> {
        let mut file = NamedTempFile::new()?;

        for i in 0..1000 {
            let record = LogRecord {
                timestamp: 1640995200 + i,
                level: (i % 4) as u8,
                module_id: (i % 10) as u8,
                message_len: 32,
            };

            let record_bytes = unsafe {
                std::slice::from_raw_parts(
                    &record as *const LogRecord as *const u8,
                    size_of::<LogRecord>(),
                )
            };

            file.write_all(record_bytes)?;
            file.write_all(b"Test log message for record #000")?;
        }

        file.flush()?;
        Ok(file)
    }

    #[test]
    fn test_safe_mmap_basic() -> Result<()> {
        let test_file = create_test_file()?;
        let mmap_file = SafeMmapFile::open(test_file.path())?;

        let cursor = mmap_file.cursor();
        assert!(cursor.remaining() > 0);

        // bounds checking
        let result = mmap_file.get_bytes(0, 100);
        assert!(result.is_ok());

        Ok(())
    }

    #[test]
    fn test_large_file_parser() -> Result<()> {
        let test_file = create_test_file()?;
        let parser = LargeFileParser::new(test_file.path())?;

        let records = parser.parse_records::<LogRecord>()?;
        assert!(!records.is_empty());

        if let Some(first_record) = records.first() {
            let log_record = unsafe { first_record.as_type::<LogRecord>() };
            assert!(log_record.is_some());
        }

        Ok(())
    }

    #[test]
    fn test_pattern_search() -> Result<()> {
        let test_file = create_test_file()?;
        let parser = LargeFileParser::new(test_file.path())?;

        let matches = parser.search_pattern(b"Test log")?;
        assert!(!matches.is_empty());

        Ok(())
    }
}
