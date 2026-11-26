# aurora-sm-compile

Compiles a declarative `.sm.toml` policy template into a signed `.sm` archive
(`SMPK` container, format version 1), and provides a library reader that
authenticates and validates it. Policies are data only: no scripts, Lua or WASM
are embedded or executed.

Pipeline: strict parse, validate, RFC 8785 JSON, size check, SHA-256 and
Ed25519, container. The wire format follows the draft `SM_WIRE_SPEC.md`.

## Command line

```sh
aurora-sm-compile --seed-file seed.bin --output policy.sm policy.sm.toml
```

The seed file holds exactly 32 raw bytes. This tool does not generate keys. An
existing output file is never overwritten, and no option signs unvalidated
input. Exit status: 0 success, 1 failure, 2 usage error.

The command line only compiles. Verification is available through the library.

## Library

```rust,ignore
let archive = aurora_sm_compile::compile(&toml_bytes, &seed)?;
let package = aurora_sm_compile::read_package(&archive, &trusted_public_key)?;
let json: &[u8] = package.payload();
```

`read_package_from` does the same for any `std::io::Read`. The reader runs the
checks of specification section 5 in order, checks the declared length before
allocating for the payload, and parses nothing until the digest and signature
pass. The public key must come from a trusted channel. Only the payload is
signed, so do not treat header fields as authenticated.

## Limits

| Limit | Bytes | Source |
|---|---:|---|
| `MAX_POLICY_BYTES`: canonical payload, inclusive, writer and reader | 1,048,576 | Supplied by the owner |
| `MAX_INPUT_BYTES`: TOML source, inclusive | 1,048,576 | **Provisional** tool limit |

The two are separate constants that happen to be equal. A source within the
input limit can still produce a payload over the payload limit. The draft
specification does not yet state a value for `MAX_POLICY_BYTES`.

## Provisional choices

These fill gaps in the draft specification. They are **provisional**: not an
official schema and not a final specification. This compiler and reader may
accept or reject policies differently from existing consumers.

### Schema profile

- Required: `version` (integer 1), `initial_state` (string), `transitions`
  (table of state name to string array). Optional: `tool_rules`.
- Unknown keys are rejected at fixed-schema levels. State and tool names are
  user-defined keys. There are no fields for kinematic limits, state-space
  bounds or lockout windows, so such keys are rejected.
- Every `initial_state`, successor and `allowed_states` reference must be a key
  of `transitions`.
- At least one state has an empty successor array.
- Each tool rule has `allowed_states`, which may be empty, and nothing else.
- State and tool names are non-empty. There are no other name or count limits.
- Duplicate array entries and duplicate TOML keys are rejected.
- There is no reachability rule and no type coercion.

The TOML and JSON parsers also have their own nesting depth limits.

### Other choices from the handoff brief

- Payloads are RFC 8785 JSON with no trailing newline. Keys sort by UTF-16 code
  units and array order is preserved. The encoder is written for this schema
  only (its one number is the integer 1) and is not a general RFC 8785 library.
- Signatures are checked with `verify_strict`. The owner has not chosen this.
- The TOML input limit above.

### Choices made during implementation (owner review needed)

- The reader rejects duplicate JSON member names. The profile names only
  duplicate TOML keys.
- The reader does **not** require a canonical payload. It accepts any
  authenticated JSON that passes validation, such as the specification's
  minimal example.
- An absent `tool_rules` is omitted from the payload; an empty table is kept
  as `{}`.
- The command syntax shown above.
- Detached signatures (specification section 4.5, optional) are not
  implemented.

## Diagnostics

Errors name a field and give a line and column when one is available. Columns
count Unicode characters. For TOML syntax errors and duplicate keys, the TOML
parser gives a position but no field, so the field is a best-effort guess from
the source text, shown as `near ...`; rely on the line and column. A missing
top-level key has no position. Schema errors found by the reader in a JSON
payload have a field but no position. Only the first error is reported.

## Key handling

The caller supplies the seed. The library does not store, print or log it, and
no type of this crate holds it. The command line takes it only from a file and
does not echo argument values in usage or seed-file errors. `ed25519-dalek` is
built with `zeroize` for its signing key. Other copies, including the command
line's read buffer, are **not** wiped from memory.

## Tests

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
```

The known-answer test is **provisional**. It uses the vector in the handoff
brief, made with separate tooling, and checks consistency, not compatibility
with any existing packager. Its seed is the public RFC 8032 test 1 seed: **test
use only**.

Dependencies, licenses and native code are listed in `DEPENDENCIES.md`.

## License

Apache License 2.0. See `LICENSE` and `NOTICE`.
