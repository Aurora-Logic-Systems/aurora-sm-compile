// SPDX-License-Identifier: Apache-2.0
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use aurora_sm_compile::{compile, MAX_INPUT_BYTES};

const SOURCE: &[u8] = include_bytes!("fixtures/sample_policy.sm.toml");

/// A private scratch directory, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("cli-{name}-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Dir(path)
    }

    fn write(&self, name: &str, bytes: &[u8]) {
        fs::write(self.0.join(name), bytes).unwrap();
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_aurora-sm-compile"))
            .current_dir(&self.0)
            .args(args)
            .output()
            .unwrap()
    }

    fn compile(&self) -> Output {
        self.run(&["--seed-file", "seed", "--output", "out.sm", "in.sm.toml"])
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn writes_the_library_output_and_never_overwrites() {
    let d = Dir::new("ok");
    d.write("in.sm.toml", SOURCE);
    d.write("seed", &[0x42; 32]);
    let first = d.compile();
    assert!(first.status.success(), "{}", stderr(&first));
    assert!(first.stdout.is_empty() && first.stderr.is_empty());
    let archive = fs::read(d.0.join("out.sm")).unwrap();
    assert_eq!(archive, compile(SOURCE, &[0x42; 32]).unwrap());

    d.write("out.sm", b"keep me");
    let second = d.compile();
    assert_eq!(second.status.code(), Some(1));
    assert_eq!(fs::read(d.0.join("out.sm")).unwrap(), b"keep me");
}

#[test]
fn seed_file_of_31_or_33_bytes_is_rejected_without_being_printed() {
    for len in [31, 33] {
        let d = Dir::new(&format!("seed{len}"));
        d.write("in.sm.toml", SOURCE);
        d.write("seed", &vec![b'S'; len]);
        let o = d.compile();
        assert_eq!(o.status.code(), Some(1));
        assert!(stderr(&o).contains("exactly 32"));
        assert!(!stderr(&o).contains("SSSS"));
        assert!(!d.0.join("out.sm").exists());
    }
}

#[test]
fn invalid_and_oversized_input_create_no_output() {
    let mut oversized = SOURCE.to_vec();
    oversized.push(b'#');
    oversized.resize(MAX_INPUT_BYTES + 1, b'x');
    for (name, input, message) in [
        ("invalid", b"version = 2\n".to_vec(), "line 1, column 11"),
        ("oversized", oversized, "TOML input exceeds"),
    ] {
        let d = Dir::new(name);
        d.write("in.sm.toml", &input);
        d.write("seed", &[1; 32]);
        let o = d.compile();
        assert_eq!(o.status.code(), Some(1));
        assert!(stderr(&o).contains(message), "{}", stderr(&o));
        assert!(!d.0.join("out.sm").exists());
    }
}

#[test]
fn usage_errors_do_not_echo_values() {
    let d = Dir::new("usage");
    let secret = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    for args in [
        vec!["--seed", secret],
        vec!["--unvalidated"],
        vec!["--force"],
        vec![secret, secret],
        vec![],
    ] {
        let o = d.run(&args);
        assert_eq!(o.status.code(), Some(2), "{args:?}");
        assert!(!stderr(&o).contains(secret));
    }
    // A seed given where the seed file path belongs is not repeated either.
    d.write("in.sm.toml", SOURCE);
    let o = d.run(&["--seed-file", secret, "--output", "out.sm", "in.sm.toml"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(!stderr(&o).contains(secret));
    assert!(d.run(&["--help"]).status.success());
}
