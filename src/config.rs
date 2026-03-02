use crate::include::CompressionType;

pub static ENCRYPTION_KEY: [u8; 8] = [0x06, 0xC9, 0x43, 0xF3, 0xB9, 0x97, 0xF7, 0xE0];
pub static COMPRESSION_TYPE: CompressionType = CompressionType::Gzip;

//better not change these
pub static PART_SIZE: usize = 0x1000000;
pub static COMPR_HEADER_UNK_STR: &[u8; 4] = b"DRV ";
pub static CHECKSUM_SKIP: u32 = 16;
pub static ENCRYPTION_SIZE: usize = 0x1400;
pub static DATA_ALIGN_SIZE: u64 = 0x1000;