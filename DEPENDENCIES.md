# Dependencies

Generated from `Cargo.lock` with `cargo tree` and `cargo metadata`. Licenses are
the values each crate declares. This is an inventory, not a legal review.

## Direct dependencies

Default features are off for all five.

| Crate | Features enabled | Use |
|---|---|---|
| `ed25519-dalek` | `fast`, `zeroize` | Sign and strict verify |
| `serde` | `std` | Duplicate-checking JSON visitor |
| `serde_json` | `std` | JSON parsing and string escaping |
| `sha2` | none | SHA-256 |
| `toml` | `parse`, `std` | TOML parsing with source spans |

No separate RFC 8785 crate is used.

## Native code and build-time code

- The audit found no C, C++, assembly source or prebuilt binary files (by file
  extension) in the downloaded crates, no `links` key, and no `cc`, `cmake` or
  `bindgen` build dependency.
- Build scripts: `curve25519-dalek` (uses `rustc_version`), `libc`,
  `proc-macro2`, `quote`, `serde`, `serde_core`, `serde_json`, `zmij`. A text
  search found no native compile or link directives in their build scripts.
  Several run `rustc` to detect its version; `libc` can also run
  `freebsd-version` or `emcc` on those platforms. This was a search, not a full
  review of the scripts.
- One procedural macro of the dependencies runs at build time:
  `curve25519-dalek-derive`.
- Inline assembly (`asm!`) appears in source files of `cpufeatures`, `sha2`,
  `zeroize` and `zmij`. Some of it applies only to certain architectures.
- `libc`, bindings to the system C library, is pulled in by `cpufeatures` on
  some targets and is not in the Linux x86-64 build tree. The Rust standard
  library itself links the platform's system libraries.
- The dependencies contain `unsafe` Rust. Only this crate's own code is under
  `#![forbid(unsafe_code)]`.

## Crates in the build, all targets

| Crate | Version | Declared license |
|---|---|---|
| `block-buffer` | 0.12.1 | MIT OR Apache-2.0 |
| `cfg-if` | 1.0.5 | MIT OR Apache-2.0 |
| `cpufeatures` | 0.3.1 | MIT OR Apache-2.0 |
| `crypto-common` | 0.2.2 | MIT OR Apache-2.0 |
| `curve25519-dalek` | 5.0.0 | BSD-3-Clause |
| `curve25519-dalek-derive` | 0.1.1 | MIT/Apache-2.0 |
| `digest` | 0.11.3 | MIT OR Apache-2.0 |
| `ed25519` | 3.0.0 | Apache-2.0 OR MIT |
| `ed25519-dalek` | 3.0.0 | BSD-3-Clause |
| `fiat-crypto` | 0.3.0 | MIT OR Apache-2.0 OR BSD-1-Clause |
| `hybrid-array` | 0.4.15 | MIT OR Apache-2.0 |
| `itoa` | 1.0.19 | MIT OR Apache-2.0 |
| `libc` | 0.2.191 | MIT OR Apache-2.0 |
| `memchr` | 2.8.3 | Unlicense OR MIT |
| `proc-macro2` | 1.0.107 | MIT OR Apache-2.0 |
| `quote` | 1.0.47 | MIT OR Apache-2.0 |
| `rustc_version` | 0.4.1 | MIT OR Apache-2.0 |
| `semver` | 1.0.28 | MIT OR Apache-2.0 |
| `serde` | 1.0.229 | MIT OR Apache-2.0 |
| `serde_core` | 1.0.229 | MIT OR Apache-2.0 |
| `serde_json` | 1.0.154 | MIT OR Apache-2.0 |
| `serde_spanned` | 1.1.3 | MIT OR Apache-2.0 |
| `sha2` | 0.11.2 | MIT OR Apache-2.0 |
| `signature` | 3.0.0 | Apache-2.0 OR MIT |
| `subtle` | 2.6.1 | BSD-3-Clause |
| `syn` | 2.0.119 | MIT OR Apache-2.0 |
| `toml` | 1.2.3+spec-1.1.0 | MIT OR Apache-2.0 |
| `toml_datetime` | 1.1.3+spec-1.1.0 | MIT OR Apache-2.0 |
| `toml_parser` | 1.1.7+spec-1.1.0 | MIT OR Apache-2.0 |
| `typenum` | 1.20.1 | MIT OR Apache-2.0 |
| `unicode-ident` | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 |
| `winnow` | 1.0.5 | MIT |
| `zeroize` | 1.9.2 | Apache-2.0 OR MIT |
| `zmij` | 1.0.23 | MIT |

`Cargo.lock` also lists crates that are not built. The all-targets tree below
shows `serde_derive` and `syn` 3.0.10 because `serde_core` declares
`serde_derive` under `cfg(any())`, which is never true. It only pins a version,
so both are left out of the table.

## Tree, Linux x86-64

```text
aurora-sm-compile v0.1.0
├── ed25519-dalek v3.0.0
│   ├── curve25519-dalek v5.0.0
│   │   ├── cfg-if v1.0.5
│   │   ├── cpufeatures v0.3.1
│   │   ├── curve25519-dalek-derive v0.1.1 (proc-macro)
│   │   │   ├── proc-macro2 v1.0.107
│   │   │   │   └── unicode-ident v1.0.27
│   │   │   ├── quote v1.0.47
│   │   │   │   └── proc-macro2 v1.0.107 (*)
│   │   │   └── syn v2.0.119
│   │   │       ├── proc-macro2 v1.0.107 (*)
│   │   │       ├── quote v1.0.47 (*)
│   │   │       └── unicode-ident v1.0.27
│   │   ├── digest v0.11.3
│   │   │   ├── block-buffer v0.12.1
│   │   │   │   └── hybrid-array v0.4.15
│   │   │   │       └── typenum v1.20.1
│   │   │   └── crypto-common v0.2.2
│   │   │       └── hybrid-array v0.4.15 (*)
│   │   ├── subtle v2.6.1
│   │   └── zeroize v1.9.2
│   │   [build-dependencies]
│   │   └── rustc_version v0.4.1
│   │       └── semver v1.0.28
│   ├── ed25519 v3.0.0
│   │   └── signature v3.0.0
│   ├── sha2 v0.11.2
│   │   ├── cfg-if v1.0.5
│   │   ├── cpufeatures v0.3.1
│   │   └── digest v0.11.3 (*)
│   ├── subtle v2.6.1
│   └── zeroize v1.9.2
├── serde v1.0.229
│   └── serde_core v1.0.229
├── serde_json v1.0.154
│   ├── itoa v1.0.19
│   ├── memchr v2.8.3
│   ├── serde_core v1.0.229
│   └── zmij v1.0.23
├── sha2 v0.11.2 (*)
└── toml v1.2.3+spec-1.1.0
    ├── serde_spanned v1.1.3
    ├── toml_datetime v1.1.3+spec-1.1.0
    ├── toml_parser v1.1.7+spec-1.1.0
    │   └── winnow v1.0.5
    └── winnow v1.0.5
```

## Tree, all targets

```text
aurora-sm-compile v0.1.0
├── ed25519-dalek v3.0.0
│   ├── curve25519-dalek v5.0.0
│   │   ├── cfg-if v1.0.5
│   │   ├── cpufeatures v0.3.1
│   │   │   └── libc v0.2.191
│   │   ├── curve25519-dalek-derive v0.1.1 (proc-macro)
│   │   │   ├── proc-macro2 v1.0.107
│   │   │   │   └── unicode-ident v1.0.27
│   │   │   ├── quote v1.0.47
│   │   │   │   └── proc-macro2 v1.0.107 (*)
│   │   │   └── syn v2.0.119
│   │   │       ├── proc-macro2 v1.0.107 (*)
│   │   │       ├── quote v1.0.47 (*)
│   │   │       └── unicode-ident v1.0.27
│   │   ├── digest v0.11.3
│   │   │   ├── block-buffer v0.12.1
│   │   │   │   └── hybrid-array v0.4.15
│   │   │   │       └── typenum v1.20.1
│   │   │   └── crypto-common v0.2.2
│   │   │       └── hybrid-array v0.4.15 (*)
│   │   ├── fiat-crypto v0.3.0
│   │   ├── subtle v2.6.1
│   │   └── zeroize v1.9.2
│   │   [build-dependencies]
│   │   └── rustc_version v0.4.1
│   │       └── semver v1.0.28
│   ├── ed25519 v3.0.0
│   │   └── signature v3.0.0
│   ├── sha2 v0.11.2
│   │   ├── cfg-if v1.0.5
│   │   ├── cpufeatures v0.3.1 (*)
│   │   └── digest v0.11.3 (*)
│   ├── subtle v2.6.1
│   └── zeroize v1.9.2
├── serde v1.0.229
│   └── serde_core v1.0.229
│       └── serde_derive v1.0.229 (proc-macro)
│           ├── proc-macro2 v1.0.107 (*)
│           ├── quote v1.0.47 (*)
│           └── syn v3.0.10
│               ├── proc-macro2 v1.0.107 (*)
│               ├── quote v1.0.47 (*)
│               └── unicode-ident v1.0.27
├── serde_json v1.0.154
│   ├── itoa v1.0.19
│   ├── memchr v2.8.3
│   ├── serde v1.0.229 (*)
│   ├── serde_core v1.0.229 (*)
│   └── zmij v1.0.23
├── sha2 v0.11.2 (*)
└── toml v1.2.3+spec-1.1.0
    ├── serde_spanned v1.1.3
    ├── toml_datetime v1.1.3+spec-1.1.0
    ├── toml_parser v1.1.7+spec-1.1.0
    │   └── winnow v1.0.5
    └── winnow v1.0.5
```
