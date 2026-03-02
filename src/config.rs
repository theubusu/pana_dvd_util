//what to fill the "junk" part in the header with
pub static HEADER_FILL: &[u8; 31] = &[0x00; 31];

//size to align data in the FW file. 0x1000 is used in original firmware.
pub static DATA_ALIGN_SIZE: u64 = 0x1000;

//the size of parts that MAIN will be split into
pub static MAIN_PART_SIZE: usize = 0x1000000;

//size of MAIN start/end encryption size. (BETTER DONT CHANGE THIS. Hardcoded in FW)
pub static MAIN_ENCRYPTION_SIZE: usize = 0x1400;

//what to put in the unknown string spot in compressed file header
pub static COMPR_HEADER_UNK_STR: &[u8; 4] = b"DRV ";

//skip amount when calculating checksum of compressed file
pub static CHECKSUM_SKIP: u32 = 16;