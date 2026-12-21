# SigmaOS-suspicious-source

`SigmaOS-suspicious-source` is a faithful Rust port of the
`suspicious-source` Python script from the Debian `devscripts`
package: it scans a source tree for files whose MIME type is not on
the free-content whitelist.

## What it does

`suspicious-source [options]` walks the source tree, classifies each
file via libmagic (`file --mime-type -b`, matching python-magic
output), and reports files whose MIME type is not whitelisted.

Supported surface:

- **MIME detection** — delegates to `file --mime-type -b`; a
  whitelist of free mimetypes (fonts, images, XML, WAV, …) is
  skipped.
- **Whitelist table** — the reference `DEFAULT_WHITELISTED_MIMETYPES`
  list replicated verbatim.
- **CLI** — `-b` batch mode and `--mime-type`/`--version` forms.
- **Diagnostics** — byte-identical stdout/stderr and exit codes vs
  the devscripts implementation.

## Build & test

```sh
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## See Also

- [SigmaOS-dep3changelog](https://github.com/AaryanSinghChauhan09/SigmaOS-dep3changelog) —
  sibling devscripts DEP3 header tool
- [SigmaOS-diff2patches](https://github.com/AaryanSinghChauhan09/SigmaOS-diff2patches) —
  sibling devscripts patch-archive tool
- [SigmaOS](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet
  connector and registry
