# Fixtures

These are hand-written **magic-byte stubs**, not valid archives or media.
Each file exists only to exercise the L0 sniffer and the end-to-end CLI:

| File | Purpose |
| ---- | ------- |
| `sample.elf` | ELF magic, plus the `UnityPlayer` fingerprint. |
| `sample.mp4` | ISO BMFF `ftypmp42` header, plus the `ftypmp4` fingerprint. |
| `sample.png` | PNG signature and an `IHDR` chunk header. |
| `sample.pdf` | `%PDF` header and a minimal body. |
| `sample.zip` | `PK\x03\x04` local header; contains no `AndroidManifest.xml`. |
| `unknown.bin` | Invalid UTF-8 with no known magic. |

They are intentionally not openable by real tools. Do not replace them with
generated archives without keeping the byte lengths stable: the integration
tests assert the resulting evidence count.

`scripts/verify.sh` references this directory directly
(`crates/rc-cli/tests/fixtures/...`); there is no root-level copy or symlink.
