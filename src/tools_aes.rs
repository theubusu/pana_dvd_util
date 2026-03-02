use std::fs::{self, File, OpenOptions};
use std::io::{Cursor, Write};
use std::path::Path;
use binrw::BinReaderExt;
use simd_adler32::adler32;

use crate::include::{AesTableHeader, HEADER_SIZE};
use crate::util::aes::decrypt_aes128_cbc_nopad;
use crate::util::crypto::decrypt_data;
use crate::util::common;
use crate::keys;

pub fn find_aes_key_pair<'a>(key_array: &'a [(&'a str, &'a str, &'a str)], data: &[u8], expected_magic: &[u8], magic_offset: usize) -> Result<Option<([u8; 16], [u8; 16], [u8; 8])>, Box<dyn std::error::Error>> {
    for (aes_key_hex, aes_iv_hex, cust_key_hex) in key_array {
        let aes_key: [u8; 16] = hex::decode(aes_key_hex)?.as_slice().try_into()?;
        let aes_iv: [u8; 16] = hex::decode(aes_iv_hex)?.as_slice().try_into()?;
        let aes_decrypted = decrypt_aes128_cbc_nopad(data, &aes_key, &aes_iv)?;

        let key_bytes = hex::decode(cust_key_hex)?;
        let key_array: [u8; 8] = key_bytes.as_slice().try_into()?;
        let decrypted = decrypt_data(&aes_decrypted, &key_array);
     
        if decrypted[magic_offset..].starts_with(expected_magic) {
            return Ok(Some((aes_key, aes_iv, key_array)));
        }
    }
    Ok(None)
}

pub fn unpack_aes(mut file: File, out_dir: String) -> Result<(), Box<dyn std::error::Error>> {
    let enc_table = common::read_file(&file, 0, HEADER_SIZE)?;

    let aes_key;
    let aes_iv;
    let key;

    if let Some((f_aes_key, f_aes_iv, matching_key)) = find_aes_key_pair(&keys::PANA_DVD_AESPAIR, &enc_table, b"PANASONIC", 32)? {
        aes_key = f_aes_key;
        aes_iv = f_aes_iv;
        key = matching_key;
        println!("\nUsing key: {} + AES key: {}, IV: {}", hex::encode_upper(key), hex::encode_upper(aes_key), hex::encode_upper(aes_iv));
    }
    else {
        return Err("Failed to find key!".into());
    }

    let file_table_dec_aes = decrypt_aes128_cbc_nopad(&enc_table, &aes_key, &aes_iv)?;
    let file_table_dec = decrypt_data(&file_table_dec_aes, &key);
    let mut file_table_reader = Cursor::new(&file_table_dec);
    let file_table: AesTableHeader = file_table_reader.read_le()?;

    //check table checksum
    let tbl_checksum = adler32(&&file_table_dec[..HEADER_SIZE - 4]);
    println!("\n[TBL] Checksum - Calc: {:x}, Expect: {:x}", tbl_checksum, file_table.checksum);
    if !tbl_checksum == file_table.checksum  {
        return Err("Invalid table checksum!".into());
    }
    println!("[TBL] Checksum OK!");

    for (i, entry) in file_table.entries.iter().enumerate() {
        if entry.size == 0 && entry.offset == 0 {
            break
        }
        println!("Entry {} - Offset: {}, Size: {}", i+1, entry.offset, entry.size);

        let entry_data = common::read_file(&mut file, entry.offset as u64, entry.size as usize)?;
        println!("- Decrypting...");
        let dec_data = decrypt_aes128_cbc_nopad(&entry_data, &aes_key, &aes_iv)?;

        fs::create_dir_all(&out_dir)?;
        let out_path = Path::new(&out_dir).join(format!("{}.bin", i+1));

        let mut out_file = OpenOptions::new().write(true).create(true).open(out_path)?;
        out_file.write_all(&dec_data)?;

        println!("-- Saved file!");
    }

    Ok(())
}