use core::panic;
use crate::util::common;

use binrw::{BinRead, BinWrite};

// --- HEADER --- 
pub static HEADER_MAGIC: &[u8; 12] = b"PANASONIC\x00\x00\x00";
pub static HEADER_SIZE: usize = 0x30;

#[derive(BinRead, BinWrite)]
pub struct Header {
    pub magic_bytes: [u8; 12],
    pub junk: [u8; 31],
    pub encrypt_flag: u8,
    pub checksum: u32,
}

// --- MODULE LIST --- 
pub static LIST_SIZE: usize = 0x1800;

#[derive(BinRead, BinWrite)]
pub struct ModuleEntry {
    pub name_bytes: [u8; 4],
    pub version_bytes: [u8; 4],
    pub unk: u32,
    pub offset: u32,
    pub model_id_bytes: [u8; 8],
    pub oem_id: u8,                //0x4D = Panasonic
    pub force_update_flag: u8,     //if not 0x00, force the update and also "Scheduling Format HDD"
    pub id_bytes: [u8; 6],
    pub size: u32,
    pub data_checksum: u32,         //checksum of the entrys' DATA
    pub flags: [u8; 4],            //last byte denotes compression type in some firmwares, see CompressionType
    pub entry_checksum: u32,       //checksum of THIS header entry (all previous 44 bytes)
}
impl ModuleEntry {
    pub fn name(&self) -> String {
        common::string_from_bytes(&self.name_bytes)
    }
    pub fn version(&self) -> String {
        common::string_from_bytes(&self.version_bytes)
    }
    pub fn model_id(&self) -> String {
        common::string_from_bytes(&self.model_id_bytes)
    }
    pub fn id(&self) -> String {
        common::string_from_bytes(&self.id_bytes)
    }
    pub fn is_valid(&self) -> bool {
        self.name().is_ascii() && self.model_id().is_ascii()
    }
}

// --- MAIN LIST ---
#[derive(BinRead, BinWrite)]
pub struct MainListHeader {
    //pub checksum: u32,                 //checksum of whole list excluding this field (EXCLUDED FOR WRITE PURPOSES)
    pub unk: u32,                          //seems to be always 1
    pub list_size: u32,                 //size of the entire list, including the entries AND this header
    pub decompressed_part_size: u32,    
    pub compression_type: u32,         //see CompressionType
    #[br(count = (list_size - 20)/8)] pub entries: Vec<MainListEntry>,
}
impl MainListHeader {
    pub fn entry_count(&self) -> u32 {
        (&self.list_size - 20) / 8
    }
}

#[derive(BinRead, BinWrite)]
pub struct MainListEntry {
    pub size: u32,
    pub checksum: u32, //checksum of this MAIN entrys' data
}

// --- COMPR FILE --- 
pub const COMPRESSED_FILE_MAGIC: &[u8; 8] = b"EXTRHEAD";
pub const FOOTER_MAGIC: &[u8; 8] = b"EXTRFOOT";

#[derive(BinRead, BinWrite)]
pub struct CompressedFileHeader {
    pub magic_bytes: [u8; 8],      // EXTRHEAD
    pub unk_string: [u8; 4],       // "DRV " ?
    pub compressed_flag: u16,  // checks for 1 here, else -> "Error! Not compress"
    pub compression_type: u16,  // see CompressionType. GzipAndLzss is not used in this context.
    pub dest_size: u32,         // decompressed size
    pub dest_address: u32,
    pub src_size: u32,          // compressed size
    pub src_address: u32,
    pub footer_offset: u32,    // offset to footer, with magic bytes "EXTRFOOT". it aligns data to 8 bytes for encryption.
    pub unk: u32,
    pub checksum: u32,         // adler32 calculated every checksum_skip bytes of decompressed data
    pub checksum_skip: u32,
    pub unused: [u8; 16],
}

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum CompressionType {
    None,
    Gzip,
    Lzss,
    GzipAndLzss,
    Unknown,
}
impl CompressionType {
    pub fn to_num(self) -> u8 {
        match self {
            CompressionType::None => 0,
            CompressionType::Gzip => 1,
            CompressionType::Lzss => 2,
            CompressionType::GzipAndLzss => 3,
            CompressionType::Unknown => panic!("unknown compression type"),
        }
    }
}
impl From<u16> for CompressionType {
    fn from(value: u16) -> Self {
        match value {
            0 => CompressionType::None,
            1 => CompressionType::Gzip,
            2 => CompressionType::Lzss,
            3 => CompressionType::GzipAndLzss,
            _ => CompressionType::Unknown
        }
    }
}

// --- AES INNER ---
#[derive(BinRead)]
pub struct AesTableHeader {
    #[br(count = 4)] pub entries: Vec<AesTableHeaderEntry>,
    pub _magic_bytes: [u8; 12],
    pub checksum: u32,
}


#[derive(BinRead)]
pub struct AesTableHeaderEntry {
    pub offset: u32,
    pub size: u32,
}
