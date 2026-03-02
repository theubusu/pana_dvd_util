mod include;
mod make;
mod extract;
mod config;
mod util;
mod keys;
mod tools_aes;

use clap::Parser;
use std::fs::{self, File};

use crate::make::{make};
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

    let file = File::open(&input)?;

    if args.command == "make" {
        println!("[i] Making firmware from desc {} -> {}...", input, output);
        let desc = fs::read_to_string(input)?;
        make(desc, output)?;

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

