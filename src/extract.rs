use std::fs::{self, File, OpenOptions};
use std::io::{Cursor, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use binrw::BinReaderExt;
use simd_adler32::adler32;

use crate::keys::PANA_DVD_KEYONLY;
use crate::util::common::{self, binstruct_to_vec};
use crate::util::crypto::decrypt_data;
use crate::include::*;
use crate::util::compression::*;
use crate::util::chksum::adler32_w_skip;
use crate::util::serialize::*;

fn find_key<'a>(key_array: &'a [&'a str], data: &[u8], expected_magic: &[u8], magic_offset: usize) -> Result<Option<[u8; 8]>, Box<dyn std::error::Error>> {
    for key_hex in key_array {
        let key_bytes = hex::decode(key_hex)?;
        let key_array: [u8; 8] = key_bytes.as_slice().try_into()?;
        let decrypted = decrypt_data(data, &key_array);
     
        if decrypted[magic_offset..].starts_with(expected_magic) {
            return Ok(Some(key_array));
        }
    }
    Ok(None)
}

pub fn extract_file(file: File, out_dir: String) -> Result<(), Box<dyn std::error::Error>> {
    let enc_list = common::read_file(&file, 0, LIST_SIZE)?;

    let hdr = &enc_list[..HEADER_SIZE];
    if !hdr.starts_with(HEADER_MAGIC) {
        return Err("Invalid header magic!".into());
    }

    //check header checksum
    let hdr_checksum = adler32(&&hdr[..HEADER_SIZE - 4]);
    let exp_checksum = u32::from_le_bytes(hdr[HEADER_SIZE - 4 .. HEADER_SIZE].try_into().unwrap());
    println!("\n[HDR] Checksum - Calc: {:x}, Expect: {:x}", hdr_checksum, exp_checksum);
    if !hdr_checksum == exp_checksum  {
        return Err("Invalid header checksum!".into());
    }
    println!("[HDR] Checksum OK!");

    let key;
    if let Some(matching_key) = find_key(&PANA_DVD_KEYONLY, &enc_list, b"PROG", 48)? {
        println!("\nUsing key: {}", hex::encode_upper(matching_key));
        key = matching_key;
    } else {
        return Err("Failed to find matching key!".into());
    }

    let dec_list = decrypt_data(&enc_list, &key);
    let mut list_reader = Cursor::new(dec_list);
    list_reader.seek(SeekFrom::Start(48))?;

    let mut modules: Vec<ModuleEntry> = Vec::new();
    let mut modules_ser: Vec<Module> = Vec::new();
    let mut main_info: Option<MainInfo> = None;

    for i in 0..128 {
        let entry: ModuleEntry = list_reader.read_le()?;
        if !entry.is_valid() {break};
        println!("\nModule {} - Name: {}, Version: {}, Model ID: {}, ID: {}, Offset: {}, Size: {}",
                i + 1, entry.name(), entry.version(), entry.model_id(), entry.id(), entry.offset, entry.size);
        
        //module entry checksum
        let entry_b = binstruct_to_vec(&entry)?;
        let ent_checksum = adler32(&&entry_b.as_slice()[..44]);
        let exp_checksum = u32::from_le_bytes(entry_b[HEADER_SIZE - 4 .. HEADER_SIZE].try_into().unwrap());
        println!("[MOD] Checksum - Calc: {:x}, Expect: {:x}", ent_checksum, exp_checksum);
        if ent_checksum != exp_checksum  {
            return Err("Invalid module entry checksum!".into());
        }
        println!("[MOD] Checksum OK!");

        //data checksum
        let mut module_data = common::read_file(&file, entry.offset as u64, entry.size as usize)?;
        if entry.name() != "MAIN" {
            println!("- Decrypting...");
            module_data = decrypt_data(&module_data, &key);
        }
        let dat_checksum = adler32(&module_data.as_slice());
        println!("[DAT] Checksum - Calc: {:x}, Expect: {:x}", entry.data_checksum, dat_checksum);
        if dat_checksum != entry.data_checksum  {
            return Err("Invalid module data checksum!".into());
        }
        println!("[DAT] Checksum OK!");

        fs::create_dir_all(&out_dir)?;
        let out_name = format!("{}_{}.bin", i + 1, entry.name());
        let out_path = Path::new(&out_dir).join(&out_name);

        //extract
        if entry.name() == "MAIN" {
            //do main extraction
            println!("- Extracting MAIN...");
            main_info = Some(extract_main(module_data, key, out_path)?);
        } else {
            //normal save
            let mut out_file = OpenOptions::new().write(true).create(true).open(out_path)?;
            out_file.write_all(&module_data)?;
        }
        println!("- Saved to {}!", out_name);

        let module_ser = Module {
            name:           entry.name(),
            version:        entry.version(),
            model_id:       entry.model_id(),
            oem_id:         entry.oem_id,
            ver_id:         entry.id(),
            force_update:   entry.force_update_flag == 0x01,
            compr_flag:     entry.flags[3],
            src:            out_name,
        };

        modules_ser.push(module_ser);        
        modules.push(entry);
    }

    let json_data = Root {
        enc_key: hex::encode_upper(key),
        main_info: main_info,
        modules: modules_ser,
    };

    let json = serde_json::to_string_pretty(&json_data)?;
    let out_path = Path::new(&out_dir).join("desc.json");
    let mut out_file = OpenOptions::new().write(true).create(true).open(out_path)?;
    write!(out_file, "{}", json)?;

    Ok(())
} 

fn extract_main(data: Vec<u8>, key: [u8; 8], out_path: PathBuf) -> Result<MainInfo, Box<dyn std::error::Error>> {
    let mut reader = Cursor::new(data);

    let exp_chk: u32 = reader.read_le()?;
    let main_list_hdr: MainListHeader = reader.read_le()?;

    let hdr_b = binstruct_to_vec(&main_list_hdr)?;
    let hdr_chk = adler32(&hdr_b.as_slice());
    println!("[MAIN_HDR] Checksum - Calc: {:x}, Expect: {:x}", hdr_chk, exp_chk);
    if hdr_chk != exp_chk  {
        return Err("Invalid MAIN header checksum!".into());
    }
    println!("[MAIN_HDR] Checksum OK!");

    println!("MAIN - List size: {}, Entry count: {}, Decompressed part size: {}, Compression type: {:?}",
            main_list_hdr.list_size, main_list_hdr.entry_count(), main_list_hdr.decompressed_part_size, CompressionType::from(main_list_hdr.compression_type as u16));

    let mut main_out_file = OpenOptions::new().write(true).create(true).truncate(true).open(&out_path)?;
    for (i, entry) in main_list_hdr.entries.iter().enumerate() {
        let mut data = common::read_exact(&mut reader, entry.size as usize)?;
        let data_chk = adler32(&data.as_slice());
        println!("[MAIN {}] Checksum - Calc: {:x}, Expect: {:x}", i+1, entry.checksum, data_chk);
        if data_chk != entry.checksum {
            return Err("Invalid MAIN entry checksum!".into());
        }
        println!("[MAIN {}] Checksum OK!", i+1);

        //decrypt
        let decrypt_size: usize = if main_list_hdr.decompressed_part_size == 0x2000000 {10240} /* old type */ else {5120};
        if entry.size > decrypt_size as u32 {
            //decrypt first and last 5kb
            let first_decrypted = decrypt_data(&data[..decrypt_size], &key);
            data[..decrypt_size].copy_from_slice(&first_decrypted);

            let last_decrypted = decrypt_data(&data[entry.size as usize - decrypt_size..], &key);
            data[entry.size as usize - decrypt_size..].copy_from_slice(&last_decrypted);
            //
        } else {
            let decrypted = decrypt_data(&data, &key);
            data.copy_from_slice(&decrypted);
        }

        let decompressed_data = decompress_data(&data)?;
        main_out_file.write_all(&decompressed_data)?;
    }
    
    let main_info = MainInfo {
        part_size: main_list_hdr.decompressed_part_size,
        compression_type: main_list_hdr.compression_type as u8,
    };

    Ok(main_info)
}

fn decompress_data(data: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if !data.starts_with(COMPRESSED_FILE_MAGIC) {
        return Err("Invalid compressed file magic!".into());
    }

    let mut data_reader = Cursor::new(data);
    let header: CompressedFileHeader = data_reader.read_le()?;

    let compression_type = CompressionType::from(header.compression_type);

    println!("[COMP] Compression type: {:?}({}), Compressed size: {}, Decompressed size: {}, Footer offset: {}", 
            compression_type, header.compression_type, header.src_size, header.dest_size, header.footer_offset);

    data_reader.seek(SeekFrom::Start(header.footer_offset as u64))?;
    let footer_chk = common::read_exact(&mut data_reader, 8)?;
    if footer_chk != FOOTER_MAGIC {
        return Err("Invalid footer check!".into());
    }
    println!("[COMP] Footer check OK!");

    data_reader.seek(SeekFrom::Start(0x40))?;
    let compressed_data = common::read_exact(&mut data_reader, header.src_size as usize)?;
    let mut decompressed_data;

    if compression_type == CompressionType::Gzip {
        println!("- Decompressing GZIP...");
        let (decompressed_gzip, gzip_filename) = decompress_gzip_get_filename(&compressed_data)?;
        if let Some(gzip_filename) = gzip_filename {
            println!("- GZIP filename: {}", gzip_filename);
        }    
        decompressed_data = decompressed_gzip;
    
    } else if compression_type == CompressionType::Lzss {
        println!("- Decompressing LZSS...");
        decompressed_data = decompress_lzss(&compressed_data);
        if decompressed_data.len() != header.dest_size as usize {
            return Err("Decompressed size does not match size in header, decompression failed!".into());
        }

    } else if compression_type == CompressionType::None {
        decompressed_data = compressed_data;
            
    //GzipAndLzss is not used in this context.
    } else {
        return Err("Invalid compression method!".into());
    }

    let decomp_chk = adler32_w_skip(&decompressed_data, header.checksum_skip as usize);
    println!("[COMP] Checksum - Calc: {:x}, Expect: {:x}", decomp_chk, header.checksum);
    if decomp_chk != header.checksum  {
        return Err("Invalid decompressed data checksum!".into());
    }
    println!("[COMP] Checksum OK!");


    // the decompressed data can have another header
    if decompressed_data.starts_with(COMPRESSED_FILE_MAGIC) {
        decompressed_data = decompress_data(&decompressed_data)?;
    }

    Ok(decompressed_data)
}