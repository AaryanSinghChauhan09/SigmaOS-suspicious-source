# STATUS — SigmaOS-suspicious-source

- **State:** Implemented, verified.
- **Verification:** 34/34 differential cases byte-identical vs devscripts
  `suspicious-source` (argparse surface, MIME/extension whitelists, VCS
  pruning, traversal order, error paths); `cargo test` green; clippy
  `-D warnings` clean; `cargo fmt` clean.
- **Provides:** `suspicious-source`, `sigmaos-suspicious-source`.
- **Depends on:** system `file` (libmagic).
- **Agent rules:** see AGENTS.md.
