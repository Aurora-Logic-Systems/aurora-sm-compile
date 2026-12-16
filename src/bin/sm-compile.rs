// SPDX-License-Identifier: Apache-2.0
//! `sm-compile`: compiles a `.sm.toml` policy into a signed wire-spec v0.1.1 `.sm` archive.
//!
//! ```text
//! sm-compile --source <FILE.sm.toml> --seed <HEX|FILE> --out <FILE.sm> [--force]
//! ```
//!
//! * `--seed` is 64 hex characters, or a file holding 32 raw bytes or 64 hex characters.
//!   The seed is never printed. The tool never generates keys.
//! * The archive is written only if compilation succeeds, and an existing output file is
//!   refused unless `--force` is given.
//! * stdout on success: `public_key=<hex>` and `fingerprint=<hex>` (the archive's digest
//!   field, `SHA-256(header[0..16] || payload)`), one per line.
//! * Exit codes: 0 success, 2 any failure. Nothing is written on failure.

#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::process::ExitCode;

use aurora_sm_compile::{compile, read_package, PinnedKey, MAX_INPUT_BYTES, SEED_LEN};

const USAGE: &str = "\
sm-compile: compile a .sm.toml policy into a signed .sm archive

USAGE:
    sm-compile --source <FILE.sm.toml> --seed <HEX|FILE> --out <FILE.sm> [--force]

--seed      64 hex characters, or a file holding 32 raw bytes or 64 hex characters.
--force     Overwrite an existing output file (default: refuse).
";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    fn nib(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    }
    s.as_bytes()
        .chunks(2)
        .map(|p| match p {
            [a, b] => Some((nib(*a)? << 4) | nib(*b)?),
            _ => None,
        })
        .collect()
}

fn read_limited(path: &str, limit: usize) -> Result<Vec<u8>, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("{path}: {e}"))?;
    let mut buf = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut buf).map_err(|e| format!("{path}: {e}"))?;
    if buf.len() > limit {
        return Err(format!("{path}: larger than {limit} bytes"));
    }
    Ok(buf)
}

fn resolve_seed(arg: &str) -> Result<Vec<u8>, String> {
    if arg.len() == SEED_LEN * 2 {
        if let Some(b) = unhex(arg) {
            return Ok(b);
        }
    }
    let data = read_limited(arg, 4096)
        .map_err(|e| format!("--seed is not 64 hex characters and not a readable file ({e})"))?;
    if data.len() == SEED_LEN {
        return Ok(data);
    }
    if let Some(b) = std::str::from_utf8(&data).ok().and_then(|t| unhex(t.trim())) {
        if b.len() == SEED_LEN {
            return Ok(b);
        }
    }
    Err("--seed file must hold 32 raw bytes or 64 hex characters".to_owned())
}

/// Returns the lines to print on success.
fn run(args: &[String]) -> Result<Vec<String>, String> {
    let (mut source, mut seed, mut out, mut force) = (None, None, None, false);
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let (name, inline) = match arg.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n, Some(v.to_owned())),
            _ => (arg.as_str(), None),
        };
        let mut value = || match inline.clone() {
            Some(v) => Ok(v),
            None => it.next().cloned().ok_or_else(|| format!("{name} requires a value")),
        };
        let slot = match name {
            "--source" => &mut source,
            "--seed" => &mut seed,
            "--out" => &mut out,
            "--force" => {
                if inline.is_some() {
                    return Err("--force does not take a value".to_owned());
                }
                force = true;
                continue;
            }
            "-h" | "--help" => return Ok(USAGE.lines().map(str::to_owned).collect()),
            other => return Err(format!("unknown argument '{other}'")),
        };
        if slot.replace(value()?).is_some() {
            return Err(format!("{name} given more than once"));
        }
    }
    let source = source.ok_or("missing required --source")?;
    let seed = seed.ok_or("missing required --seed")?;
    let out = out.ok_or("missing required --out")?;

    let seed = resolve_seed(&seed)?;
    let seed_arr: [u8; SEED_LEN] = seed.as_slice().try_into().map_err(|_| "seed must be 32 bytes".to_owned())?;
    let toml = read_limited(&source, MAX_INPUT_BYTES)?;
    let archive = compile(&toml, &seed).map_err(|e| format!("policy rejected: {e}"))?;

    // Self-check before anything touches the disk: the archive must verify under the
    // public key derived from the seed.
    let key = PinnedKey::from_seed(&seed_arr);
    let verified = read_package(&archive, &key.to_bytes()).map_err(|e| format!("self-check failed: {e}"))?;

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true);
    if force {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    let mut file = opts.open(&out).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            format!("{out}: already exists (use --force to overwrite)")
        } else {
            format!("{out}: {e}")
        }
    })?;
    file.write_all(&archive).map_err(|e| format!("{out}: {e}"))?;
    Ok(vec![
        format!("public_key={}", hex(&key.to_bytes())),
        format!("fingerprint={}", hex(verified.fingerprint())),
    ])
}

fn main() -> ExitCode {
    let args: Result<Vec<String>, std::ffi::OsString> =
        std::env::args_os().skip(1).map(std::ffi::OsString::into_string).collect();
    let Ok(args) = args else {
        let _ = writeln!(std::io::stderr(), "sm-compile: arguments must be valid UTF-8");
        return ExitCode::from(2);
    };
    match run(&args) {
        Ok(lines) => {
            let mut stdout = std::io::stdout();
            for l in lines {
                let _ = writeln!(stdout, "{l}");
            }
            ExitCode::SUCCESS
        }
        Err(msg) => {
            let _ = writeln!(std::io::stderr(), "sm-compile: {msg}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRC: &str = "version = 1\ninitial_state = 'a'\n[transitions]\na = ['b']\nb = []\n";

    fn tmp(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("smc_{tag}_{}", std::process::id()))
    }

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn compiles_matches_library_and_refuses_overwrite() {
        let (src, out) = (tmp("src"), tmp("out"));
        let _ = std::fs::remove_file(&out);
        std::fs::write(&src, SRC).unwrap();
        let seed = "07".repeat(32);
        let a = args(&["--source", src.to_str().unwrap(), "--seed", &seed, "--out", out.to_str().unwrap()]);
        let lines = run(&a).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), compile(SRC.as_bytes(), &[7u8; 32]).unwrap());
        assert!(lines[0].starts_with("public_key=") && lines[1].starts_with("fingerprint="));
        assert!(run(&a).unwrap_err().contains("already exists"));
        let mut forced = a.clone();
        forced.push("--force".to_owned());
        assert!(run(&forced).is_ok());
        let _ = std::fs::remove_file(&src);
        let _ = std::fs::remove_file(&out);
    }

    #[test]
    fn invalid_policy_and_bad_arguments_write_nothing() {
        let (src, out) = (tmp("bsrc"), tmp("bout"));
        let _ = std::fs::remove_file(&out);
        std::fs::write(&src, "version = 2\n").unwrap();
        let seed = "07".repeat(32);
        let a = args(&["--source", src.to_str().unwrap(), "--seed", &seed, "--out", out.to_str().unwrap()]);
        assert!(run(&a).unwrap_err().contains("policy rejected"));
        assert!(!out.exists());
        assert!(run(&args(&["--bogus"])).is_err());
        assert!(run(&args(&["--source"])).is_err());
        assert!(run(&args(&[])).unwrap_err().contains("--source"));
        assert!(run(&args(&["--source", "x", "--source", "y"])).unwrap_err().contains("more than once"));
        assert!(run(&args(&["--source", "x", "--seed", "abc", "--out", "o"])).is_err());
        let _ = std::fs::remove_file(&src);
    }

    #[test]
    fn seed_forms() {
        assert_eq!(resolve_seed(&"ab".repeat(32)).unwrap(), vec![0xab; 32]);
        let f = tmp("seedf");
        std::fs::write(&f, [9u8; 32]).unwrap();
        assert_eq!(resolve_seed(f.to_str().unwrap()).unwrap(), vec![9u8; 32]);
        std::fs::write(&f, format!("{}\n", "0f".repeat(32))).unwrap();
        assert_eq!(resolve_seed(f.to_str().unwrap()).unwrap(), vec![0x0f; 32]);
        std::fs::write(&f, [1u8; 5]).unwrap();
        assert!(resolve_seed(f.to_str().unwrap()).is_err());
        let _ = std::fs::remove_file(&f);
    }
}
