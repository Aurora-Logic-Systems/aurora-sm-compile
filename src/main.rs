// SPDX-License-Identifier: Apache-2.0
//! Command-line front end. The command syntax is **provisional**.
//!
//! Argument values are not echoed in usage or seed-file errors, so that a seed
//! mistakenly typed on the command line is not repeated into logs.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use aurora_sm_compile::{compile, MAX_INPUT_BYTES, SEED_LEN};

const USAGE: &str = "\
Usage: aurora-sm-compile --seed-file <SEED> --output <OUT.sm> <INPUT.sm.toml>

  --seed-file <SEED>  file holding exactly 32 raw bytes (Ed25519 seed)
  --output <OUT.sm>   archive to create; an existing file is never overwritten
  -h, --help          show this help";

struct Args {
    input: PathBuf,
    seed_file: PathBuf,
    output: PathBuf,
}

/// `Ok(None)` means help was requested.
fn parse_args(args: impl Iterator<Item = OsString>) -> Result<Option<Args>, &'static str> {
    let (mut input, mut seed_file, mut output) = (None, None, None);
    let mut args = args;
    while let Some(arg) = args.next() {
        let (slot, value) = match arg.to_str() {
            Some("-h" | "--help") => return Ok(None),
            Some("--seed-file") => (&mut seed_file, args.next()),
            Some("--output") => (&mut output, args.next()),
            Some(s) if s.starts_with('-') => return Err("unknown option"),
            _ => (&mut input, Some(arg)),
        };
        let value = value.ok_or("an option is missing its value")?;
        if slot.replace(PathBuf::from(value)).is_some() {
            return Err("an argument was given more than once");
        }
    }
    Ok(Some(Args {
        input: input.ok_or("missing input file")?,
        seed_file: seed_file.ok_or("missing --seed-file")?,
        output: output.ok_or("missing --output")?,
    }))
}

/// Reads at most `buf.len()` bytes and returns the count.
fn fill(mut reader: impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut used = 0;
    while used < buf.len() {
        match reader.read(&mut buf[used..]) {
            Ok(0) => break,
            Ok(n) => used += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(used)
}

/// Creates `path`, failing if it exists. Removes it again if writing fails.
fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    let result = file.write_all(bytes).and_then(|()| file.sync_all());
    if result.is_err() {
        drop(file);
        // Best effort. The write error is the one to report.
        let _ = fs::remove_file(path);
    }
    result
}

fn run(args: &Args) -> Result<(), String> {
    // One byte past each limit is enough to detect an oversized file.
    let mut source = Vec::new();
    File::open(&args.input)
        .and_then(|f| f.take(MAX_INPUT_BYTES as u64 + 1).read_to_end(&mut source))
        .map_err(|e| format!("cannot read input {:?}: {e}", args.input))?;

    let mut seed = [0u8; SEED_LEN + 1];
    let seed_len = File::open(&args.seed_file)
        .and_then(|f| fill(f, &mut seed))
        .map_err(|e| format!("cannot read seed file: {e}"))?;
    if seed_len != SEED_LEN {
        return Err(format!("seed file must hold exactly {SEED_LEN} raw bytes"));
    }

    let archive = compile(&source, &seed[..SEED_LEN]).map_err(|e| e.to_string())?;
    write_new(&args.output, &archive)
        .map_err(|e| format!("cannot create output {:?}: {e}", args.output))
}

fn main() -> ExitCode {
    match parse_args(std::env::args_os().skip(1)) {
        Ok(None) => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Ok(Some(args)) => match run(&args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(message) => {
                eprintln!("error: {message}");
                ExitCode::FAILURE
            }
        },
        Err(message) => {
            eprintln!("error: {message}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}
