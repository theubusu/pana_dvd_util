mod include;
mod create;
mod extract;
mod config;
mod util;
mod keys;
mod tools_aes;

use clap::Parser;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};

use crate::config::{COMPRESSION_TYPE, PART_SIZE};
use crate::create::{create, create_main};
use crate::extract::extract_file;
use crate::tools_aes::unpack_aes;

#[derive(Parser, Debug)]
struct Args {
    command: String,
    input: String,
    output: String,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    let input = args.input;
    println!("Input: {}", input);

    let output = args.output;
    println!("Output: {}", output);

    let mut file = File::open(&input)?;

    if args.command == "create" {
        println!("[i] Creating firmware from desc {} -> {}...", input, output);
        let desc = fs::read_to_string(input)?;
        create(desc, output)?;

        println!("\nDone !!")
    }
    else if args.command == "make_main" {
        println!("[i] Making MAIN from {} -> {}, using config setting...", input, output);
        let mut data = Vec::new();
        file.read_to_end(&mut data)?;

        let main = create_main(data, COMPRESSION_TYPE, PART_SIZE)?;

        let mut out_file = OpenOptions::new().truncate(true).write(true).create(true).open(&output)?;
        out_file.write_all(&main)?;

        println!("\nDone !!")
    }
    else if args.command == "extract" {
        println!("[i] Extracting firmware {} -> {}, using auto setting...", input, output);
        extract_file(file, output)?;

        println!("\nDone !!")
    }
    else if args.command == "unpack_aes" {
        println!("[i] Unpacking AES firmware {} -> {}, using auto setting...", input, output);
        unpack_aes(file, output)?;

        println!("\nDone !!")
    }
    else {
        println!("Unknown command!")
    }

    Ok(())
}

