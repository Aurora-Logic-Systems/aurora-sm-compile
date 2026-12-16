// SPDX-License-Identifier: Apache-2.0
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

use crate::*;

// Known-answer vector for wire-spec v0.1.1 (container format 2). It was
// produced by separate tooling (Python `cryptography`). Never regenerate these
// values with the code under test.
// The seed is the public RFC 8032 test 1 seed: TEST USE ONLY.
const KAT_SOURCE: &[u8] = include_bytes!("../tests/fixtures/sample_policy.sm.toml");
const KAT_SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const KAT_PUBLIC: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const KAT_PAYLOAD_LEN: usize = 160;
const KAT_PAYLOAD: &str = r#"{"initial_state":"idle","tool_rules":{"open":{"allowed_states":["idle"]}},"transitions":{"done":[],"idle":["running"],"running":["running","done"]},"version":1}"#;
const KAT_PAYLOAD_SHA256: &str = "689e40c5a2d5d05bfe7b1517c7d5e9fc4e980873d58c442cb598ac037ed86214";
const KAT_AUTH_HEADER: &str = "534d504b0200010101010000000000a0";
/// SHA-256(auth_header || payload): the digest field and package fingerprint.
const KAT_DIGEST: &str = "043a6ade8232bdac6c3666589ec1cac101cefe2a9261917da9be6975e6277d18";
const KAT_SIGNATURE: &str = "9847d961f1b872376e09c089535293d8fe276a6e96d9f92e9f3f08e42a386a631452b49298d1df04c84f768208901aeb41d5dfebce10e8cced9d9a5f712d440c";
const KAT_ARCHIVE_LEN: usize = 272;
const KAT_ARCHIVE_SHA256: &str = "de6f1a22a5d8a6baf372081b41138d4897b51825222bc0d353bf512237c05b67";
const KAT_ARCHIVE: &str = "534d504b0200010101010000000000a0043a6ade8232bdac6c3666589ec1cac101cefe2a9261917da9be6975e6277d189847d961f1b872376e09c089535293d8fe276a6e96d9f92e9f3f08e42a386a631452b49298d1df04c84f768208901aeb41d5dfebce10e8cced9d9a5f712d440c7b22696e697469616c5f7374617465223a2269646c65222c22746f6f6c5f72756c6573223a7b226f70656e223a7b22616c6c6f7765645f737461746573223a5b2269646c65225d7d7d2c227472616e736974696f6e73223a7b22646f6e65223a5b5d2c2269646c65223a5b2272756e6e696e67225d2c2272756e6e696e67223a5b2272756e6e696e67222c22646f6e65225d7d2c2276657273696f6e223a317d";

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn seed() -> [u8; 32] {
    unhex(KAT_SEED).try_into().unwrap()
}

fn public() -> [u8; 32] {
    unhex(KAT_PUBLIC).try_into().unwrap()
}

/// The 16 authenticated header bytes for a payload of `len` bytes, written
/// out from the wire specification rather than taken from the library.
fn spec_header(len: usize) -> Vec<u8> {
    let mut h = b"SMPK\x02\x00\x01\x01\x01\x01\x00\x00".to_vec();
    h.extend_from_slice(&u32::try_from(len).unwrap().to_be_bytes());
    h
}

/// Packages arbitrary bytes with a correct digest and signature over
/// `header[0..16] || payload`. Test only: the library has no way to sign
/// unvalidated input.
fn forge(payload: &[u8]) -> Vec<u8> {
    let mut message = spec_header(payload.len());
    message.extend_from_slice(payload);
    let mut a = spec_header(payload.len());
    a.extend_from_slice(&Sha256::digest(&message));
    a.extend_from_slice(&SigningKey::from_bytes(&seed()).sign(&message).to_bytes());
    a.extend_from_slice(payload);
    a
}

fn read(archive: &[u8]) -> Result<VerifiedPackage, Error> {
    read_package(archive, &public())
}

#[test]
fn known_answer() {
    assert_eq!(
        SigningKey::from_bytes(&seed()).verifying_key().to_bytes(),
        public()
    );

    let archive = compile(KAT_SOURCE, &seed()).unwrap();
    assert_eq!(archive.len(), KAT_ARCHIVE_LEN);
    assert_eq!(archive, unhex(KAT_ARCHIVE));
    assert_eq!(Sha256::digest(&archive).to_vec(), unhex(KAT_ARCHIVE_SHA256));

    let payload = &archive[HEADER_LEN..];
    assert_eq!(payload.len(), KAT_PAYLOAD_LEN);
    assert_eq!(payload, KAT_PAYLOAD.as_bytes());
    assert_eq!(&archive[..16], unhex(KAT_AUTH_HEADER));
    assert_eq!(&archive[12..16], &[0, 0, 0, 0xa0]);
    assert_eq!(Sha256::digest(payload).to_vec(), unhex(KAT_PAYLOAD_SHA256));
    assert_eq!(&archive[16..48], unhex(KAT_DIGEST));
    assert_eq!(&archive[48..112], unhex(KAT_SIGNATURE));

    let package = read(&unhex(KAT_ARCHIVE)).unwrap();
    assert_eq!(package.payload(), KAT_PAYLOAD.as_bytes());
    assert_eq!(package.fingerprint().to_vec(), unhex(KAT_DIGEST));
    assert_eq!(package.policy(), &Policy::from_toml(KAT_SOURCE).unwrap());
    assert_eq!(package.policy().to_canonical_json(), package.payload());
}

#[test]
fn constants() {
    assert_eq!(MAX_POLICY_BYTES, 1_048_576);
    assert_eq!(MAX_INPUT_BYTES, 1_048_576);
    assert_eq!((HEADER_LEN, FORMAT_VERSION, SEED_LEN), (112, 2, 32));
    assert_eq!(MAX_PACKAGE_BYTES, 1_048_688);
}

// --- Canonical form ---------------------------------------------------------

#[test]
fn keys_sort_by_utf16_code_units() {
    // U+10000 is D800 DC00 in UTF-16, so it sorts before U+E000. Rust's
    // string order is the reverse.
    let (bmp, astral) = ("\u{E000}", "\u{10000}");
    assert!(bmp < astral);
    let source = format!(
        "version = 1\ninitial_state = \"{bmp}\"\n\
         [transitions]\n\"{bmp}\" = []\n\"{astral}\" = []\n\
         [tool_rules.\"{bmp}\"]\nallowed_states = []\n\
         [tool_rules.\"{astral}\"]\nallowed_states = []\n"
    );
    let json = Policy::from_toml(source.as_bytes())
        .unwrap()
        .to_canonical_json();
    let expected = format!(
        "{{\"initial_state\":\"{bmp}\",\"tool_rules\":{{\
         \"{astral}\":{{\"allowed_states\":[]}},\"{bmp}\":{{\"allowed_states\":[]}}}},\
         \"transitions\":{{\"{astral}\":[],\"{bmp}\":[]}},\"version\":1}}"
    );
    assert_eq!(String::from_utf8(json).unwrap(), expected);
}

#[test]
fn array_order_is_preserved() {
    let source = b"version=1\ninitial_state='a'\n[transitions]\na=['c','a','b']\nb=[]\nc=[]\n";
    assert_eq!(
        Policy::from_toml(source).unwrap().to_canonical_json(),
        br#"{"initial_state":"a","transitions":{"a":["c","a","b"],"b":[],"c":[]},"version":1}"#
    );
}

#[test]
fn string_escaping_follows_rfc_8785() {
    let source = br#"version = 1
initial_state = "\b\t\n\f\r\u0000\u001f\"\\/\u007f\u2028\u20ac"
[transitions]
"\b\t\n\f\r\u0000\u001f\"\\/\u007f\u2028\u20ac" = []
"#;
    let name = "\\b\\t\\n\\f\\r\\u0000\\u001f\\\"\\\\/\u{7f}\u{2028}\u{20ac}";
    let expected =
        format!("{{\"initial_state\":\"{name}\",\"transitions\":{{\"{name}\":[]}},\"version\":1}}");
    let json = Policy::from_toml(source).unwrap().to_canonical_json();
    assert_eq!(String::from_utf8(json.clone()).unwrap(), expected);
    assert!(read(&forge(&json)).is_ok());
}

#[test]
fn tool_rules_absent_and_empty_stay_distinct() {
    let base = "version=1\ninitial_state='a'\n";
    let absent = format!("{base}[transitions]\na=[]\n");
    let empty = format!("{base}[transitions]\na=[]\n[tool_rules]\n");
    let json = |s: &str| {
        String::from_utf8(Policy::from_toml(s.as_bytes()).unwrap().to_canonical_json()).unwrap()
    };
    assert!(!json(&absent).contains("tool_rules"));
    assert!(json(&empty).contains(r#""tool_rules":{}"#));
}

#[test]
fn source_layout_does_not_change_output() {
    let reordered = b"initial_state='idle'\nversion=0x1\n\
        tool_rules={open={allowed_states=['idle']}}\n\
        transitions={done=[],running=['running','done'],idle=['running']}\n";
    assert_eq!(compile(reordered, &seed()).unwrap(), unhex(KAT_ARCHIVE));
}

// --- Schema -----------------------------------------------------------------

const OK: &str = "version = 1\ninitial_state = \"a\"\n[transitions]\na = [\"b\"]\nb = []\n";

fn rejected(source: &str) -> Diagnostic {
    match compile(source.as_bytes(), &seed()) {
        Err(Error::Policy(d)) => d,
        other => panic!("expected a policy error for {source:?}, got {other:?}"),
    }
}

fn expect(source: &str, field: &str, message: &str) {
    let d = rejected(source);
    assert_eq!(d.field, field, "{source:?}: {d}");
    assert!(d.message.contains(message), "{source:?}: {d}");
}

fn parse_error(source: &[u8]) -> Diagnostic {
    match compile(source, &seed()) {
        Err(Error::Parse(d)) => d,
        other => panic!("expected a parse error, got {other:?}"),
    }
}

#[test]
fn baseline_is_valid() {
    compile(OK.as_bytes(), &seed()).unwrap();
}

#[test]
fn required_members() {
    expect(&OK.replace("version = 1\n", ""), "version", "missing");
    expect(
        &OK.replace("initial_state = \"a\"\n", ""),
        "initial_state",
        "missing",
    );
    expect(
        "version = 1\ninitial_state = \"a\"\n",
        "transitions",
        "missing",
    );
}

#[test]
fn version_must_be_integer_one() {
    for v in ["0", "2", "-1", "99999999999999999999"] {
        let source = OK.replace("version = 1", &format!("version = {v}"));
        expect(&source, "version", "must be 1");
    }
    for v in ["\"1\"", "1.0", "true", "[1]", "{}", "1979-05-27"] {
        let source = OK.replace("version = 1", &format!("version = {v}"));
        expect(&source, "version", "expected integer");
    }
}

#[test]
fn wrong_types() {
    expect(
        &OK.replace("\"a\"\n[", "1\n["),
        "initial_state",
        "expected string",
    );
    expect(
        "version=1\ninitial_state='a'\ntransitions=[]\n",
        "transitions",
        "expected table",
    );
    expect(
        &OK.replace("[\"b\"]", "\"b\""),
        "transitions.a",
        "expected array",
    );
    expect(
        &OK.replace("[\"b\"]", "[1]"),
        "transitions.a[0]",
        "expected string",
    );
    let rules = |body: &str| format!("{OK}[tool_rules.t]\n{body}\n");
    expect(
        &rules("allowed_states = 'a'"),
        "tool_rules.t.allowed_states",
        "expected array",
    );
    expect(
        &rules("allowed_states = [false]"),
        "tool_rules.t.allowed_states[0]",
        "expected string",
    );
    expect(
        &format!("{OK}[tool_rules]\nt = []\n"),
        "tool_rules.t",
        "expected table",
    );
    expect(
        &format!("tool_rules = 1\n{OK}"),
        "tool_rules",
        "expected table",
    );
    expect(
        &format!("{OK}[[tool_rules]]\n"),
        "tool_rules",
        "expected table",
    );
}

#[test]
fn unknown_keys() {
    expect(&format!("extra = 1\n{OK}"), "extra", "unknown key");
    // Concepts the specification defines no fields for.
    for name in ["kinematic_limits", "state_space_bounds", "lockout_windows"] {
        expect(&format!("{OK}[{name}]\n"), name, "unknown key");
    }
    expect(
        &format!("{OK}[tool_rules.t]\nallowed_states=[]\nlockout=1\n"),
        "tool_rules.t.lockout",
        "unknown key",
    );
}

#[test]
fn references_must_be_states() {
    expect(
        &OK.replace("initial_state = \"a\"", "initial_state = \"z\""),
        "initial_state",
        "not a key",
    );
    expect(
        &OK.replace("[\"b\"]", "[\"z\"]"),
        "transitions.a[0]",
        "not a key",
    );
    expect(
        &format!("{OK}[tool_rules.t]\nallowed_states=['a','z']\n"),
        "tool_rules.t.allowed_states[1]",
        "not a key",
    );
}

#[test]
fn a_terminal_state_is_required() {
    expect(
        &OK.replace("b = []", "b = [\"a\"]"),
        "transitions",
        "no terminal state",
    );
    expect(
        "version=1\ninitial_state='a'\n[transitions]\n",
        "initial_state",
        "not a key",
    );
}

#[test]
fn tool_rule_members() {
    expect(
        &format!("{OK}[tool_rules.t]\n"),
        "tool_rules.t.allowed_states",
        "missing",
    );
    compile(
        format!("{OK}[tool_rules.t]\nallowed_states=[]\n").as_bytes(),
        &seed(),
    )
    .unwrap();
}

#[test]
fn names_must_not_be_empty() {
    expect(
        &OK.replace("initial_state = \"a\"", "initial_state = \"\""),
        "initial_state",
        "must not be empty",
    );
    expect(
        &format!("{OK}\"\" = []\n"),
        "transitions.\"\"",
        "must not be empty",
    );
    expect(
        &OK.replace("[\"b\"]", "[\"\"]"),
        "transitions.a[0]",
        "must not be empty",
    );
    expect(
        &format!("{OK}[tool_rules.\"\"]\nallowed_states=[]\n"),
        "tool_rules.\"\"",
        "must not be empty",
    );
    expect(
        &format!("{OK}[tool_rules.t]\nallowed_states=['']\n"),
        "tool_rules.t.allowed_states[0]",
        "must not be empty",
    );
}

#[test]
fn duplicate_array_entries() {
    expect(
        &OK.replace("[\"b\"]", "[\"b\", \"b\"]"),
        "transitions.a[1]",
        "duplicate entry",
    );
    expect(
        &format!("{OK}[tool_rules.t]\nallowed_states=['a','a']\n"),
        "tool_rules.t.allowed_states[1]",
        "duplicate entry",
    );
}

#[test]
fn unreachable_states_are_allowed() {
    compile(format!("{OK}island = []\n").as_bytes(), &seed()).unwrap();
}

#[test]
fn duplicate_toml_keys() {
    let d = parse_error(format!("{OK}a = []\n").as_bytes());
    assert_eq!(d.position, Some(Position { line: 6, column: 1 }));
    assert_eq!(d.field, "near transitions.a");
    assert!(d.message.contains("duplicate key"), "{d}");

    let d = parse_error(format!("{OK}[transitions]\n").as_bytes());
    assert_eq!(d.field, "near transitions");
    assert!(d.message.contains("duplicate key"), "{d}");
}

#[test]
fn invalid_toml() {
    let d = parse_error(b"version = 1\ninitial_state = idle\n");
    assert_eq!(d.field, "near initial_state");
    assert_eq!(d.position.unwrap().line, 2);

    let d = parse_error(b"[transitions]\na = [\"b\",\n");
    assert_eq!(d.field, "near transitions.a");

    parse_error(b"not toml");
    parse_error(format!("x = {}", "[".repeat(100_000)).as_bytes());

    let d = parse_error(b"version = 1\n# \xff\n");
    assert_eq!(d.position, Some(Position { line: 2, column: 3 }));
    assert!(d.message.contains("UTF-8"));
}

#[test]
fn diagnostics_give_line_and_character_column() {
    let d = rejected(&OK.replace("[\"b\"]", "[\"b\", \"z\"]"));
    assert_eq!(
        d.position,
        Some(Position {
            line: 4,
            column: 11
        })
    );
    assert_eq!(
        d.to_string(),
        "line 4, column 11: field `transitions.a[1]`: state \"z\" is not a key in `transitions`"
    );
    // A two-byte character counts as one column.
    let d = rejected("version=1\ninitial_state='é'\ntransitions={'é'=[], b=['é','z']}\n");
    assert_eq!(
        d.position,
        Some(Position {
            line: 3,
            column: 29
        })
    );
}

#[test]
fn diagnostics_escape_control_characters() {
    let d = rejected(&format!("{OK}[tool_rules.\"\\u001b\"]\nx=1\n"));
    assert!(!d.to_string().contains('\u{1b}'));
}

// --- Spec section 6.3 and reader-side validation ----------------------------

#[test]
fn spec_6_3_rejected_payloads() {
    assert!(matches!(read(&forge(b"not json")), Err(Error::Parse(_))));
    assert!(matches!(
        read(&forge(br#"{"version":2}"#)),
        Err(Error::Policy(_))
    ));
    let no_terminal = br#"{"version":1,"initial_state":"a","transitions":{"a":["b"],"b":["a"]}}"#;
    match read(&forge(no_terminal)) {
        Err(Error::Policy(d)) => assert!(d.message.contains("no terminal"), "{d}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn spec_6_3_cases_as_toml() {
    parse_error(b"not json");
    expect("version = 2\n", "version", "must be 1");
    expect(
        &OK.replace("b = []", "b = [\"a\"]"),
        "transitions",
        "no terminal state",
    );
}

#[test]
fn spec_minimal_example_is_accepted() {
    // Not in canonical member order: the reader does not require it.
    let json = br#"{"version":1,"initial_state":"a","transitions":{"a":["b"],"b":[]}}"#;
    assert_eq!(read(&forge(json)).unwrap().payload(), json);
}

#[test]
fn reader_validates_after_authentication() {
    let good = r#"{"version":1,"initial_state":"a","transitions":{"a":[]}}"#;
    for bad in [
        good.replace("\"version\":1", "\"version\":1.0"),
        good.replace("\"version\":1", "\"version\":\"1\""),
        good.replace("\"version\":1", "\"version\":null"),
        good.replace("\"version\":1", "\"version\":1,\"x\":1"),
        good.replace("[]", "[\"z\"]"),
        "[]".to_string(),
    ] {
        assert!(
            matches!(read(&forge(bad.as_bytes())), Err(Error::Policy(_))),
            "{bad}"
        );
    }
    for bad in [
        String::new(),
        format!("{good} x"),
        good.replace("\"version\":1", "\"version\":2,\"version\":1"),
        good.replace("{\"a\":[]}", "{\"a\":[\"a\"],\"a\":[]}"),
        format!("{}{}", "[".repeat(100_000), "]".repeat(100_000)),
    ] {
        assert!(matches!(read(&forge(bad.as_bytes())), Err(Error::Parse(_))));
    }
}

// --- Size limits ------------------------------------------------------------

/// An otherwise valid source whose canonical payload is exactly `len` bytes.
fn source_with_payload_len(len: usize) -> String {
    let make = |n: usize| {
        format!(
            "version=1\ninitial_state='a'\n[transitions]\na=[]\n{}=[]\n",
            "b".repeat(n)
        )
    };
    let base = Policy::from_toml(make(1).as_bytes())
        .unwrap()
        .to_canonical_json()
        .len();
    let source = make(len - base + 1);
    assert!(source.len() <= MAX_INPUT_BYTES);
    source
}

fn canonical(source: &str) -> Vec<u8> {
    Policy::from_toml(source.as_bytes())
        .unwrap()
        .to_canonical_json()
}

#[test]
fn payload_at_the_limit_is_accepted() {
    let source = source_with_payload_len(MAX_POLICY_BYTES);
    let archive = compile(source.as_bytes(), &seed()).unwrap();
    assert_eq!(archive.len(), HEADER_LEN + MAX_POLICY_BYTES);
    assert_eq!(read(&archive).unwrap().payload().len(), MAX_POLICY_BYTES);
}

#[test]
fn payload_one_byte_over_is_rejected_by_writer_and_reader() {
    let source = source_with_payload_len(MAX_POLICY_BYTES + 1);
    let expected = MAX_POLICY_BYTES as u64 + 1;
    assert!(matches!(
        compile(source.as_bytes(), &seed()),
        Err(Error::PayloadTooLarge { len }) if len == expected
    ));
    let payload = canonical(&source);
    assert_eq!(payload.len(), MAX_POLICY_BYTES + 1);
    assert!(matches!(
        read(&forge(&payload)),
        Err(Error::PayloadTooLarge { len }) if len == expected
    ));
}

#[test]
fn declared_length_is_checked_before_the_body() {
    for declared in [MAX_POLICY_BYTES as u32 + 1, u32::MAX] {
        // Header only: the limit check must come before the length match.
        let mut header = unhex(KAT_ARCHIVE)[..HEADER_LEN].to_vec();
        header[12..16].copy_from_slice(&declared.to_be_bytes());
        assert!(matches!(
            read(&header),
            Err(Error::PayloadTooLarge { len }) if len == u64::from(declared)
        ));
    }
}

#[test]
fn input_limit() {
    let at = format!("{OK}#{}", "x".repeat(MAX_INPUT_BYTES - OK.len() - 1));
    assert_eq!(at.len(), MAX_INPUT_BYTES);
    compile(at.as_bytes(), &seed()).unwrap();
    assert!(matches!(
        compile(format!("{at}x").as_bytes(), &seed()),
        Err(Error::InputTooLarge)
    ));
}

#[test]
fn reader_stops_after_the_declared_length() {
    // An endless stream after a valid archive must not be consumed.
    use std::io::Read;
    let archive = unhex(KAT_ARCHIVE);
    let stream = archive.as_slice().chain(std::io::repeat(0));
    assert!(matches!(
        read_package_from(stream, &public()),
        Err(Error::LengthMismatch { declared: 160 })
    ));
}

// --- Tampering and keys -----------------------------------------------------

fn flipped(offset: usize) -> Error {
    let mut a = unhex(KAT_ARCHIVE);
    a[offset] ^= 0x01;
    read(&a).unwrap_err()
}

#[test]
fn flip_every_region() {
    for i in 0..4 {
        assert!(matches!(flipped(i), Error::BadMagic));
    }
    assert!(matches!(flipped(4), Error::UnsupportedVersion(3)));
    for i in 5..8 {
        assert!(matches!(flipped(i), Error::UnsupportedSpecVersion(_)));
    }
    assert!(matches!(flipped(8), Error::UnsupportedHashAlgorithm(0)));
    assert!(matches!(flipped(9), Error::UnsupportedSignatureAlgorithm(0)));
    for i in 10..12 {
        assert!(matches!(flipped(i), Error::ReservedNonZero));
    }
    assert!(matches!(flipped(12), Error::PayloadTooLarge { .. }));
    assert!(matches!(flipped(15), Error::LengthMismatch { .. }));
    for i in 16..48 {
        assert!(matches!(flipped(i), Error::DigestMismatch));
    }
    for i in 48..112 {
        assert!(matches!(flipped(i), Error::BadSignature));
    }
    for i in HEADER_LEN..KAT_ARCHIVE_LEN {
        assert!(matches!(flipped(i), Error::DigestMismatch));
    }
}

#[test]
fn every_truncation_and_an_appended_byte() {
    let a = unhex(KAT_ARCHIVE);
    for len in 0..a.len() {
        let error = read(&a[..len]).unwrap_err();
        if len < HEADER_LEN {
            assert!(matches!(error, Error::FileTooShort), "{len}: {error}");
        } else {
            assert!(matches!(error, Error::LengthMismatch { .. }), "{len}");
        }
    }
    let mut longer = a;
    longer.push(0);
    assert!(matches!(read(&longer), Err(Error::LengthMismatch { .. })));
}

#[test]
fn check_order() {
    let mut a = unhex(KAT_ARCHIVE);
    a[48] ^= 1; // signature
    a[16] ^= 1; // digest
    assert!(matches!(read(&a), Err(Error::DigestMismatch)));
    a.push(0); // length match
    assert!(matches!(read(&a), Err(Error::LengthMismatch { .. })));
    a[12] = 0xff; // length limit
    assert!(matches!(read(&a), Err(Error::PayloadTooLarge { .. })));
    a[10] = 1; // reserved
    assert!(matches!(read(&a), Err(Error::ReservedNonZero)));
    a[9] = 2; // signature algorithm
    assert!(matches!(read(&a), Err(Error::UnsupportedSignatureAlgorithm(2))));
    a[8] = 2; // hash algorithm
    assert!(matches!(read(&a), Err(Error::UnsupportedHashAlgorithm(2))));
    a[7] = 0; // spec version
    assert!(matches!(read(&a), Err(Error::UnsupportedSpecVersion([0, 1, 0]))));
    a[4] = 1; // format 1 is a downgrade, not a fallback
    assert!(matches!(read(&a), Err(Error::UnsupportedVersion(1))));
    a[0] = 0;
    assert!(matches!(read(&a), Err(Error::BadMagic)));
    assert!(matches!(read(&a[..111]), Err(Error::FileTooShort)));
    // The pinned key is checked before any byte of the archive.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    assert!(matches!(read_package(&a, &identity), Err(Error::InvalidPublicKey)));
}

#[test]
fn wrong_key() {
    let other = SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes();
    assert!(matches!(
        read_package(&unhex(KAT_ARCHIVE), &other),
        Err(Error::BadSignature)
    ));
}

#[test]
fn changed_payload_with_recomputed_digest_fails_the_signature() {
    let mut a = unhex(KAT_ARCHIVE);
    // Still a valid policy: only the tool name changes.
    let changed = KAT_PAYLOAD.replace("\"open\"", "\"shut\"");
    a[HEADER_LEN..].copy_from_slice(changed.as_bytes());
    let mut message = a[..16].to_vec();
    message.extend_from_slice(changed.as_bytes());
    let digest = Sha256::digest(&message);
    a[16..48].copy_from_slice(&digest);
    assert!(matches!(read(&a), Err(Error::BadSignature)));
}

#[test]
fn payload_is_not_parsed_before_authentication() {
    let mut a = forge(b"not json");
    a[48] ^= 1;
    assert!(matches!(read(&a), Err(Error::BadSignature)));
}

#[test]
fn strict_verification_rejects_a_small_order_key() {
    // With the identity point as key and as R, and s = 0, the permissive
    // equation holds for every message. wire-spec v0.1.1 section 5.4 rejects
    // a small-order key when it is pinned, before the archive is read.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let mut a = unhex(KAT_ARCHIVE);
    a[48..112].fill(0);
    a[48] = 1;
    assert!(matches!(
        read_package(&a, &identity),
        Err(Error::InvalidPublicKey)
    ));
    assert!(matches!(
        read_package_from(a.as_slice(), &identity),
        Err(Error::InvalidPublicKey)
    ));
    // The same forged signature also fails against the real key.
    assert!(matches!(read(&a), Err(Error::BadSignature)));
}

#[test]
fn seed_must_be_32_bytes() {
    for len in [0, 31, 33, 64] {
        assert!(matches!(
            compile(OK.as_bytes(), &vec![1; len]),
            Err(Error::SeedLength { len: l }) if l == len
        ));
    }
}
