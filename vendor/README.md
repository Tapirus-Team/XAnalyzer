# Native tools bundle

`xanalyzer-tools-win64.zip` is generated from `bin/` by `scripts/package_tools.py`.
`xa install tools` downloads it from this repository, verifies the SHA-256 pinned in
`src/xanalyzer/install.py`, and copies `bin/` into `$XA_HOME/bin` (default `~/.xanalyzer/bin`).

Regenerate after rebuilding native tools, then update `TOOLS_BUNDLE_SHA256`.
