# App Privacy Checker v19.32 — User Manual (English)

Static privacy-compliance self-check for Android APK and iOS IPA. Point it at a build, get a report where every finding traces back to evidence.

This is the short English manual. The complete manual — every flag, every report field, every verification step — is the Chinese one: [`用户手册.md`](用户手册.md). Anything not covered here is covered there.

> This is a self-check tool. It is **not** a CMA/CNAS-accredited lab report and cannot replace one. Use it to find out what is in your package before you pay an accredited lab.

## 1. Requirements

- Python 3.8+ (3.13 is what the 973 tests run on)
- Windows / Linux / macOS
- 4 GB RAM recommended, 1 GB disk for temporary files and results

## 2. Install

```bash
pip install -r requirements.txt
```

If you received a packaged release rather than a source checkout, verify the box before scanning anything:

```bash
python tools/verify_package.py --expect-version 19.32
```

It prints every check and ends with a single pass/fail line. This verifies that the package you hold is the version it claims to be — it is unrelated to scan results, so run it first.

## 3. Three entry points

All three run the same scan chain; they differ only in how you drive it.

### 3.1 Web UI (main entry)

```bash
python app_web_v17.py
```

Open http://localhost:5000, pick a role (security analyst / compliance officer / developer / manager), upload an APK or IPA, wait 10–60 s, download the report.

Defaults are deliberately conservative: bind to localhost only, 200 MB upload cap, keep the last 50 result sets. See §6.1 of the Chinese manual to change them.

### 3.2 Desktop GUI

```bash
python app.py
```

PySide6. Same engine, plus a rule editor and batch queue.

### 3.3 Command line

```bash
python -m scanner.apk_scanner path/to/app.apk
python -m scanner.apk_scanner path/to/app.apk --format pdf
python -m scanner.apk_scanner path/to/app.apk --format all
```

To compare a build against the one it replaced (before/after remediation):

```bash
python main.py diff before.json after.json
```

## 4. Output formats

Seven formats, produced from one scan:

| Format | `--format` | Role |
|---|---|---|
| Word | `word` | Signable document |
| PDF | `pdf` | Signable document |
| HTML | `html` | Readable in a browser |
| Markdown | `markdown` | Diffable, paste-able |
| Excel | `excel` | Three-sheet workbook |
| JSON | `json` | Raw structure, for tooling |
| CSV | `csv` | Flat finding table |

The four document formats (Word / PDF / HTML / Markdown) share **one** ten-chapter outline, in the same order with the same numbering — switching format never drops or reorders a chapter. The three data carriers (JSON / CSV / Excel) intentionally carry no chapter headings: raw structure, flat table, workbook.

Two numbers in every report describe the scan, not the export: the detection timestamp is the scan's `scanned_at` (scan at 11:30, export at 14:00, the report still says 11:30), and the rule count plus rule-set fingerprint come from the rule set actually used for that scan.

## 5. HTTP API

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/v17/health` | Service status, version |
| POST | `/scan` | Submit a scan (multipart: `file`, `scan_type`, `depth`) |
| GET | `/api/v17/scan/<id>/status` | Progress |
| GET | `/api/v17/scan/<id>/result` | Full result as JSON |
| GET | `/api/v17/scan/list` | Task list |
| GET | `/api/v17/stats` | Version, vuln DB, registered blueprints |

OpenAPI definition: [`openapi.yaml`](openapi.yaml).

## 6. Reading the report

The risk index is an internal ranking number for comparing apps within one batch and for before/after remediation. It is not a compliance grade, and the report does not award one.

Findings are ordered P0 / P1 / P2 by remediation sequence, and that priority is computed once, so the same scan shows the same P-level counts in all seven outputs.

## 7. iOS: read this before scanning a store build

An IPA downloaded from the App Store carries FairPlay encryption: the Mach-O header has `LC_ENCRYPTION_INFO` (`_64`) with `cryptid = 1`, and the `__TEXT` segment is ciphertext on disk. Strings extracted from it are random bytes.

So on an encrypted binary the tool does **not** claim things are missing. String-based rules are downgraded to "needs a decrypted binary", and the report states plainly that unreadable ciphertext is not the same as an absent policy. Of the 119 rules, 24 are string rules that can take iOS input at all; the rest read DEX, AndroidManifest, or Android permission names.

To get a readable binary you need your own Debug build, or a dump from a jailbroken device.

## 8. Data handling

Scans run locally. Uploaded packages are written to a temporary directory and removed after the report is produced; no package content is sent anywhere. See [`数据安全与隐私保护声明.md`](数据安全与隐私保护声明.md).

Only scan applications you own or are authorized to analyze. Results are reference material, not legal advice.

## 9. Where to go next

- [`README.md`](README.md) — index of every document, marked current or expired
- [`../QUICKSTART.md`](../QUICKSTART.md) — shortest path to a first scan
- [`CHANGELOG.md`](CHANGELOG.md) — 40 versions, each saying what changed and why
- [`numbers.json`](numbers.json) — the only source for externally quoted figures
- [`../README.md`](../README.md) / [`../README.en.md`](../README.en.md) — project overview

Licensing: commercial, per copy. See [`../LICENSE`](../LICENSE).