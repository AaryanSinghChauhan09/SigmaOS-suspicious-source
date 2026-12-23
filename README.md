# SigmaOS-suspicious-source

`suspicious-source`-compatible scanner that reports files whose MIME type
or extension is not whitelisted (non-free/non-text files in a source
tree), implemented in Rust as a SigmaOS component.

## Behavior

Byte-identical to the reference implementation:

- MIME detection via libmagic (`file --mime-type -b`), matching
  python-magic output including `inode/symlink` and `inode/x-empty`
- Default whitelists for ~50 mimetypes and ~20 extensions;
  `-m`/`--mimetype` and `-e`/`--extension` append (repeatable);
  extensions are lowercased, mimetypes are not
- `os.walk` top-down traversal in directory order; VCS dirs
  (`.bzr`, `CVS`, `.git`, `.svn`, `.hg`, `_darcs`) pruned; unreadable
  dirs silently skipped
- `./`-style display paths preserved from the `-d` argument
- Full argparse surface: long-option abbreviations, `--opt=val`,
  `-dVAL`/`-d=VAL` attached forms, clustered short flags, `-h` immediate
  exit, `unrecognized arguments` including the literal `--`, exit 2 on
  parse errors
- `-v` appends ` (mimetype)` to each reported path

## Build & Test

```sh
cargo build
cargo test
cargo clippy -- -D warnings
cargo fmt --check
```

## License

GPL-3.0-or-later

## What's next

- Declared next milestone: none
- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

## See Also

- [SigmaOS](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet connector & registry
- [SigmaOS-meta](https://github.com/AaryanSinghChauhan09/SigmaOS-meta) — fleet status & agent guide
- [SigmaOS-ISO](https://github.com/AaryanSinghChauhan09/SigmaOS-ISO) — bootable images + installers
