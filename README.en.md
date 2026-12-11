# NZ Firmware Toolkit

`nzfw` is an offline toolkit for Nikon Z-series firmware containers: parse, decrypt, verify, extract, and repack when key material is supplied.

> N = Nikon / New (new encryption scheme), Z = Z series.

This repository contains tool code only. It does **not** include any keys, vendor firmware, or decrypted output. Supply legally obtained firmware and key material yourself.

## Supported

| Model | Decrypt / verify / extract | Repack |
|---|---|---|
| Z 6III | Yes | Yes (K8 required) |
| ZR | Yes | Needs that model's K8 |
| Z5 II | Format rules known, pending a real sample | Needs that model's K8 |

Writing to or flashing the camera is out of scope.

## Install

Python 3.12+.

```bash
# with uv
uv venv
uv sync --extra dev

# or with pip
pip install cryptography
```

## Usage

Run from source (`src` layout):

```bash
export PYTHONPATH=src       # Windows PowerShell: $env:PYTHONPATH = 'src'
python -m nzfw --help
```

### Commands

| Command | Purpose |
|---|---|
| `inspect PACKAGE [-m MATERIAL] [-j]` | Show outer structure; with material, decrypt and list modules |
| `verify PACKAGE -m MATERIAL [-k K8]` | Check module CRCs, package CRC, optionally the outer digest |
| `extract PACKAGE -m MATERIAL -o DIR` | Extract all modules and a `manifest.json` |
| `pack -c DIR -H ORIGINAL -m MATERIAL [-k K8] [-M MODEL] -o NEW` | Build a package from a module directory |
| `repack PACKAGE [-r NAME=FILE ...] -m MATERIAL [-k K8] [-M MODEL] -o NEW` | Replace modules and repack |

| Option | Meaning |
|---|---|
| `PACKAGE` | Firmware package file |
| `-m/--material FILE` | 48-byte AES material (32 B key + 16 B IV) |
| `-k/--k8 FILE` | 8-byte K8; needed to recompute the outer digest |
| `-c/--components DIR` | Module directory (order from `manifest.json` when present) |
| `-H/--header FILE` | Package or 0x260 header file supplying the outer header (RSA slots are kept) |
| `-r/--replace NAME=FILE` | Repeatable module replacement |
| `-M/--model NAME` | `z6iii` / `z5ii` / `zr`; auto-detected when omitted |
| `-o/--out PATH` | Output path; existing files are refused |
| `-j/--json` | JSON output |

### Examples

```bash
python -m nzfw inspect firmware.bin -m material.bin
python -m nzfw verify firmware.bin -m material.bin -k k8.bin
python -m nzfw extract firmware.bin -m material.bin -o modules/
python -m nzfw repack firmware.bin -r eg2010_0200i1.bi=patched.bi \
    -m material.bin -k k8.bin -o firmware.patched.bin
python -m nzfw pack -c modules/ -H firmware.bin -m material.bin -k k8.bin -o rebuilt.bin
```

### As a library

```python
from nzfw.container import decrypt, parse
from nzfw.crypto.material import AesMaterial
from nzfw.verify import verify

material = AesMaterial(key32, iv16)
package = decrypt(parse(open("firmware.bin", "rb").read()), material)
report = verify(package)
print(report.ok, [c.name for c in package.components])
```

## Layout

```
src/nzfw/
├── cli.py          command line entry
├── container.py    container parse / decrypt / encrypt / pack / repack
├── verify.py       module CRC and package CRC
├── errors.py
├── crypto/
│   ├── material.py key-material value objects (redacted repr)
│   ├── der.py      ASN.1 DER
│   ├── rsa.py      RSA private key and PKCS#1 v1.5
│   └── aes.py      AES-256-CTR
└── profiles/       model profiles and registry
tests/              pytest
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Argument / IO / format error |
| 2 | Verification failed |
| 3 | Unsupported model or missing key parameter |

## Tests

```bash
uv run --extra dev pytest -q
```

## Security and legal

- For firmware research on hardware you own. Follow local law and the vendor's terms.
- Do not flash modified firmware. The tool cannot guarantee the camera accepts an output, and a bad flash can damage the device.
- The tool never prints or stores key material in cleartext; keys are supplied by the caller through files.
- Nikon is a trademark of Nikon Corporation. This project is not affiliated with or endorsed by Nikon.
- See [LEGAL-NOTES.md](LEGAL-NOTES.md) for a summary of the legal considerations (not legal advice).

## Provenance

This is an independent implementation. It contains no code from other Nikon firmware projects; container facts were established from firmware I lawfully own and public documentation.

## License

GPL-3.0-only. See [LICENSE](LICENSE).
