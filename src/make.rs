use binrw::BinWrite;
use flate2::{Compression, GzBuilder};
use simd_adler32::{adler32};
use std::fs::{File, OpenOptions};
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use crate::config::*;
use crate::include::*;
use crate::util::common::{binstruct_to_vec, str_to_padded_array};
use crate::util::crypto::encrypt_data;
use crate::util::chksum::adler32_w_skip;
use crate::util::serialize::*;
use lzs::{IOSimpleWriter, Lzs, SliceReader};

fn round_align(n: u64) -> u64 {
    ((n + DATA_ALIGN_SIZE - 1) / DATA_ALIGN_SIZE) * DATA_ALIGN_SIZE
}

pub fn make(desc: String, out_path: String) -> Result<(), Box<dyn std::error::Error>> {
    let desc: Root = serde_json::from_str(&desc)?;

    println!("Encryption key: {}", desc.enc_key);
    let key_bytes = hex::decode(desc.enc_key)?;
    let key: [u8; 8] = key_bytes.as_slice().try_into().expect("invalid encryption key!");

    let mut offset = round_align(LIST_SIZE as u64);
    let mut module_list: Vec<ModuleEntry> = Vec::new();

    let mut out_file = OpenOptions::new().write(true).create(true).truncate(true).open(&out_path)?;

    for module in desc.modules {
        println!("\nModule - {}\n- Version: {}\n- Model ID: {}\n- OEM ID: {:x}\n- Ver ID: {}\n- Force update: {}\n- Compr flag: {}",
                module.name, module.version, module.model_id, module.oem_id, module.ver_id, module.force_update, module.compr_flag);

        println!("-- Input file: {}", module.src);
        let mut mod_file = File::open(module.src)?;

        let mut mod_data = Vec::new();
        let data_checksum;
        mod_file.read_to_end(&mut mod_data)?;

        if module.name == "MAIN" {
            println!("[+] Creating MAIN...");
            mod_data = make_main(mod_data, CompressionType::from(module.compr_flag as u16), MAIN_PART_SIZE, key)?;

            //checksum is of finished main data
            data_checksum = adler32(&mod_data.as_slice());

        } else {
            //checksum is of decrypted data
            data_checksum = adler32(&mod_data.as_slice());

            println!("[+] Encrypting data...");
            mod_data = encrypt_data(&mod_data, &key);
        }

        let size = mod_data.len();
        println!("[+] Offset: {}", offset);
        println!("[+] Size: {}", size);
        println!("[+] Data checksum: {:x}", data_checksum);

        let mut entry = ModuleEntry {
            name_bytes:         str_to_padded_array(&module.name)?,
            version_bytes:      str_to_padded_array(&module.version)?,
            unk:                0,
            offset:             offset as u32,
            model_id_bytes:     str_to_padded_array(&module.model_id)?,
            oem_id:             module.oem_id,
            force_update_flag:  if module.force_update {0x01} else {0x00},
            id_bytes:           str_to_padded_array(&module.ver_id)?,
            size:               size as u32,
            data_checksum:      data_checksum,
            flags:              [0x00, 0x00, 0x00, module.compr_flag],
            entry_checksum:     0,  //calc after
        };

        let entry_checksum = adler32(&&binstruct_to_vec(&entry)?.as_slice()[..44]); //hax
        println!("[+] Entry checksum: {:x}", entry_checksum);
        entry.entry_checksum = entry_checksum;

        module_list.push(entry);

        out_file.seek(SeekFrom::Start(offset))?;
        out_file.write_all(&mod_data)?;

        println!("[+] Wrote to file!");

        offset += round_align(size as u64);
    }

    //to make sure last module is aligned as well
    out_file.set_len(offset)?;

    println!();

    //write header and list
    out_file.seek(SeekFrom::Start(0))?;

    let mut header = Header {
        magic_bytes:    *HEADER_MAGIC,
        junk:           *HEADER_FILL,
        encrypt_flag:   0x01,
        checksum:       0, //calc after
    };
    let header_checksum = adler32(&&binstruct_to_vec(&header)?.as_slice()[..44]); //hax
    println!("[HDR] Header checksum: {:x}\n", header_checksum);
    header.checksum = header_checksum;
    header.write_le(&mut out_file)?;

    let mut list_writer = Cursor::new(Vec::new());
    for module in module_list {
        println!("[LIST] Add {} entry", module.name());
        module.write_le(&mut list_writer)?;
    }

    let list = list_writer.into_inner();
    println!("[LIST] Encrypting list...");
    let enc_list = encrypt_data(&list, &key);
    out_file.write_all(&enc_list)?;

    Ok(())
}

//CREATE MAIN
pub fn make_main(data: Vec<u8>, compression_type: CompressionType, split_part_size: usize, key: [u8; 8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut reader = Cursor::new(data);
    
    //process start
    let mut main_list_entries: Vec<MainListEntry> = Vec::new();
    let mut parts: Vec<Vec<u8>> = Vec::new();

    let mut buf = vec![0u8; split_part_size];
    let mut main_i = 0;

    loop {
        let bytes_read = reader.read(&mut buf)?;
        if bytes_read == 0 {
            break; // EOF
        }

        let data = &buf[..bytes_read];
        println!("\n[MAIN] == PART {} - {} bytes", main_i + 1, bytes_read);

        let mut out_data;
        if compression_type == CompressionType::GzipAndLzss {
            let comp_lzss = compress_part(data.to_vec(), CompressionType::Lzss, None)?;
            out_data = compress_part(comp_lzss, CompressionType::Gzip, Some(format!("bank.rom.in{}.s", main_i)))?;
        } else {
            out_data = compress_part(data.to_vec(), compression_type, Some(format!("bank.rom.in{}.s", main_i)))?;
        }
        
        let part_size = out_data.len();
        println!("- Part final size: {}", part_size);

        println!("- Encrypting...");
        //encrypt part
        if part_size > MAIN_ENCRYPTION_SIZE {
            let first_encrypted = encrypt_data(&out_data[..MAIN_ENCRYPTION_SIZE], &key);
            out_data[..MAIN_ENCRYPTION_SIZE].copy_from_slice(&first_encrypted);

            let last_encrypted = encrypt_data(&out_data[part_size - MAIN_ENCRYPTION_SIZE..], &key);
            out_data[part_size - MAIN_ENCRYPTION_SIZE..].copy_from_slice(&last_encrypted);
        } else {
            let encrypted = encrypt_data(&out_data[MAIN_ENCRYPTION_SIZE..], &key);
            out_data.copy_from_slice(&encrypted);
        }

        let part_checksum = adler32(&out_data.as_slice());
        println!("- Part final checksum: {:x}", part_checksum);

        let entry = MainListEntry {
            size:       part_size as u32,
            checksum:   part_checksum,
        };

        parts.push(out_data);
        main_list_entries.push(entry);

        main_i += 1;
    }

    println!("\n[MAIN] CREATE MAIN HEADER:");
    let list_size = 20 + (main_list_entries.len() * 8);
    println!("- List size: {}", list_size);

    let mut header = MainListHeader {
        checksum:               0, //calc later
        unk:                    1,
        list_size:              list_size as u32,
        decompressed_part_size: split_part_size as u32,
        compression_type:       CompressionType::to_num(compression_type) as u32,
        entries:                main_list_entries,
    };

    let list_checksum = adler32(&&binstruct_to_vec(&header)?.as_slice()[4..]); //hax
    println!("- List checksum: {:x}\n", list_checksum);
    header.checksum = list_checksum;

    let mut out_writer = Cursor::new(Vec::new());

    println!("\n[MAIN] WRITING MAIN...");
    header.write_le(&mut out_writer)?;
    for (i, part) in parts.iter().enumerate() {
        println!("- Writing part {}", i + 1);
        out_writer.write_all(part)?;
    }
    
    Ok(out_writer.into_inner())
}

fn compress_part(data: Vec<u8>, compression_type: CompressionType, filename: Option<String>)  -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let decompressed_size = data.len();
    println!("[COMP] Init size: {}", decompressed_size);
    
    //1.calculate initial (decomp) checksum
    let init_checksum = adler32_w_skip(&data, CHECKSUM_SKIP as usize);
    println!("[COMP] Init checksum: {:x}", init_checksum);

    //2.compress data
    let mut compressed_data: Vec<u8> = Vec::new();
    if compression_type == CompressionType::Gzip {
        println!("[COMP] Compressing GZIP...");  
        let mut gz = if let Some(filename) = filename {
            println!("[COMP] GZIP filename: {}", filename);
            GzBuilder::new().filename(filename).operating_system(3).write(Vec::new(), Compression::new(9))
        } else {
            GzBuilder::new().write(Vec::new(), Compression::new(9))
        };

        gz.write_all(&data)?;
        compressed_data = gz.finish()?;
    }
    else if compression_type == CompressionType::Lzss {
        println!("[COMP] Compressing LZSS...");  
        Lzs::new(0x00).compress(SliceReader::new(&data), IOSimpleWriter::new(&mut compressed_data))?;
    }
    else if compression_type == CompressionType::None {
        println!("[COMP] Not compressing...");
        compressed_data = data;
    }
    else {
        return Err("Unsupported compression type.".into());
    }

    let compressed_size = compressed_data.len();
    println!("[COMP] Comp size: {}", compressed_size);

    //3.make extrfoot
    let mut footer: Vec<u8> = Vec::new();

    let rem4 = compressed_size % 4;
    if rem4 != 0 {
        footer.extend(std::iter::repeat(0x00).take(4 - rem4));
    }

    footer.extend_from_slice(FOOTER_MAGIC);

    let rem8 = footer.len() % 8;
    if rem8 != 0 {
        footer.extend(std::iter::repeat(0x00).take(8 - rem8));
    }

    let offset_to_extrfoot = 0x40 + compressed_size + if rem4 != 0 {4 - rem4} else {0};
    println!("[COMP] footer offset: {}", offset_to_extrfoot);

    //4.create header
    let header = CompressedFileHeader {
        magic_bytes:        *COMPRESSED_FILE_MAGIC,
        unk_string:         *COMPR_HEADER_UNK_STR,
        compressed_flag:    1,                              //need to be 1, means compressed
        compression_type:   CompressionType::to_num(compression_type) as u16,
        dest_size:          decompressed_size as u32,
        dest_address:       0,                              //does not matter
        src_size:           compressed_size as u32,
        src_address:        0,                              //does not matter
        footer_offset:      offset_to_extrfoot as u32,
        unk:                0,                              //does not matter
        checksum:           init_checksum,
        checksum_skip:      CHECKSUM_SKIP,
        unused:             [0x00; 16],
    };

    //5.write final data
    let mut out_writer = Cursor::new(Vec::new());
    header.write_le(&mut out_writer)?;
    out_writer.write(&compressed_data)?;
    out_writer.write(&footer)?;

    let out = out_writer.into_inner();
    
    Ok(out)
}