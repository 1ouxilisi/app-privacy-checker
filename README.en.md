# App Privacy Compliance Checker

A local-first static analysis tool that scans Android APK and iOS IPA packages for privacy-compliance issues: permissions, third-party SDK fingerprints, sensitive behaviors, exported components, network/data exposure, and privacy-policy compliance. It ships a Flask web UI, a PySide6 desktop GUI, and a command-line interface with CI/CD exit codes.

> Verified locally: 973 test cases pass (pytest 9.2, Python 3.13). Snapshot numbers come from `docs/numbers.json`; run `tools/check_numbers.py` before quoting any figure externally.

**See a real report without installing anything** → [report on the open-source F-Droid client](https://1ouxilisi.github.io/samples/fdroid-report.html) (13 MB APK, 28 findings). The app was picked because it is open source and can be downloaded and diffed against; every number in that report reproduces with the command below. The report body is Chinese-only (the tool targets mainland reviewers) — the structure is identical across the 7 export formats.

## Features

### Dual-platform static scan
- **Android APK:** DEX parsing, permission detection, SDK identification, component config, network/data review, packer/hardening detection, repackaging check.
- **iOS IPA:** Info.plist parsing, permission detection, SDK fingerprints, ATS check, URL Scheme detection.

### Call-site evidence (why high-risk findings hold up)

Every high-risk finding points to the app's own class that actually calls the API:

| Caller | Verdict |
|---|---|
| App-owned class (e.g. `ContactsBackupWork`) | keeps its risk level, caller listed in the report |
| Framework/library only (OkHttp, AndroidX, Ktor, ...) | downgraded to a hint, with the library named |
| Bundled collection SDK (ACRA, Bugly, Crashlytics) | high becomes medium, flagged "confirm it is enabled" |
| Obfuscated caller (`K6.h`, `a.b`) | cannot be attributed: high becomes medium, flagged for manual review |
| No call site found | downgraded to a hint, marked "no call site" |

Call sites cover both method invocations and class references, so
`query(ContactsContract.Contacts.CONTENT_URI)` counts even though `ContactsContract` is never invoked.

This removes the classic false positive "uses OkHttp -> SSL verification bypass": `checkServerTrusted`
is the verification entry point implemented by nearly every TLS library. Call sites are read from DEX
`invoke-*` instructions (`scanner/call_sites.py`), so small and large APKs use the same rule. Cost is
roughly +25-30 s on a 100 MB app; set `PRIVACY_CHECKER_NO_CALLSITE=1` to disable (old behaviour, false
positives return).

### 119 detection rules (frozen snapshot)

| Category | Count | Scope |
|---|---|---|
| Permissions | 15 | Dangerous / sensitive / over-broad permissions |
| SDK detection | 50 | Third-party SDK fingerprinting |
| Sensitive behaviors | 14 | Contacts, location, camera, microphone, etc. |
| Components | 11 | Activity / Service / Receiver export risk |
| Network & data | 14 | Plaintext HTTP, hard-coded secrets, data storage |
| Privacy compliance | 15 | Cross-border data, AI algorithms, personalization, profiling |

Risk levels: high 17 / medium 71 / low 31.

### Reports
Word, HTML, PDF, JSON, CSV, Excel (three sheets: summary / detail / remediation list), plus Markdown via `--format markdown`.

### Analysis and review
- Privacy-policy analysis: URL extraction, content fetch, required-clause check, high-risk wording detection (the internal index is used for ranking only, not a compliance rating).
- Repackaging detection: tool residual signatures, signature consistency, Manifest tampering, DEX integrity, risk score.
- Packer/hardening detection: vendor identification, obfuscation assessment, hard-coded secret check.

### Enterprise / CI/CD
- Batch and recursive scanning with a task queue; SQLite history, version comparison, trend analysis; risk dashboard (internal weighted index, not a compliance rating) and high-risk top list; GUI rule editor; quiet mode with non-zero exit on high-risk findings.

## Quick start

### Requirements
- Python 3.8+
- Windows / macOS / Linux

### Install
```bash
pip install -r requirements.txt
```

Development / test / packaging tools live in `requirements-dev.txt` (inherits the runtime dependencies).

### Prove it yourself (better than trusting a badge)

```bash
git clone https://github.com/1ouxilisi/app-privacy-checker.git
cd app-privacy-checker
pip install -r requirements-dev.txt
python -m pytest -q                                    # 973 tests, ~20s
python tools/verify_package.py --expect-version 19.32  # 23 delivery checks; non-zero exit = not shippable
```

Verified on Windows and on a fresh Linux clone: 973 passing. If it is red on your platform, that is a bug — open an issue.

The report reproduces too: same APK as the sample page (the F-Droid client), fresh clone plus a separate venv on another machine, and both fingerprints match the sample byte for byte — artifact `cb3f3ed4d18277537da1f19bfab16a59adbb734b0986bf0fb59e30df7173de3d`, rule set `f680aacee5c24726d9dc3ba47edbcee9a55bbd995bed60fa5d5d56243a501e92`. If the rule-set fingerprint differs, the rules were changed and it is not the same verdict.

### Web mode (primary entry)
```bash
python app_web_v17.py
# open http://127.0.0.1:5000 (PORT env var to change port; FLASK_DEBUG=true for debug)
```

### GUI mode
```bash
python app.py
```

### Command line
```bash
# scan one APK, export Word
python main.py scan --file app.apk

# scan IPA, export HTML and JSON
python main.py scan --file app.ipa --format html,json

# batch scan a directory, all formats
python main.py scan --dir ./apps --recursive --format all

# CI/CD: quiet scan, non-zero exit on high risk
python main.py scan --file app.apk --quiet --fail-on-high

python main.py info --file app.apk
python main.py rules --list --risk high
python main.py dashboard --output dashboard.html
```

### Remediation diff (before vs after)
Export one JSON before remediation and one after, then compare. The report splits findings into
new, fixed, and still-present, so "we fixed it" can be evidenced instead of assumed.

```bash
python main.py scan --file app_v1.apk --format json -o before/
python main.py scan --file app_v2.apk --format json -o after/

# Markdown report that can be attached to a delivery
python main.py diff --old before/app_v1.json --new after/app_v2.json \
  --format markdown -o remediation.md

# CI gate: fail if total/high exceeds the baseline or any new finding appears
python main.py diff --old before/app_v1.json --new after/app_v2.json --fail-on-regress
```

Verdict: fewer high-risk findings → improved; more → regressed; unchanged high-risk falls back to
total-count change. The diff reflects rule hits under the same rule set, not proof of compliance.

## Large-package mode (≥ 40 MB)

Packages over 40 MB switch automatically to `fast-large` mode: `scanner/dex_fast.py` indexes the DEX string / type / method tables without building an androguard object or parsing bytecode/annotations; rule matching uses the merged broad-regex prefilter in `RuleEngine.match_filters()`.

- Coverage in this mode: api / string / sdk / permission rule categories only.
- It does **not** perform control-flow or data-flow analysis, so reports do not claim that a permission is actually invoked at runtime.

Recorded local timing/memory ranges are machine-dependent and are not a production SLA; see the Chinese README for the sample table.

## Independent evidence verification

```bash
python tools/verify_evidence.py --apk app.apk --report report.json --out verify.json
```

This bypasses the rule engine: it reads the full `uses-permission` set from `AndroidManifest` via AXMLPrinter, then searches the DEX as a raw byte stream for each matched class descriptor, method name, permission string, and SDK prefix. Exit code 0 means every finding is re-found in the raw bytes; non-zero means items need manual review.

Across four commercial packages (Anjuke, Zhihu, JD, Alipay), **234/234** findings passed independent byte-level evidence review (Anjuke 55, Zhihu 63, JD 58, Alipay 58); see `docs/证据复核_商业包.md`.

## Verified snapshot

From `docs/numbers.json` (frozen rule snapshot):

- 119 rules — high 17 / medium 71 / low 31
- 59 scanner modules, 176 Python files, 42,912 lines
- 973 tests passing; 20 benchmark samples; 100% recall; 560 findings

## Rule freeze and number consistency

```bash
python tools/rule_lock.py status      # rule drift -> exit 1
python tools/check_numbers.py         # exit non-zero if docs still cite old numbers
```

`freeze` writes SHA-256 of the rule YAMLs, manifest, and rule engine into `rules/.rule_lock.json` and marks them read-only; a rule drift fails the corresponding pytest. `check_numbers.py` treats `docs/numbers.json` as the single source of truth and flags stale sample counts, finding counts, false-positive denominators, module counts, and line counts in docs.

## Scope and boundaries

- Static analysis only; large-package mode does not do control-flow or full data-flow analysis.
- Findings are reference material and **do not constitute legal advice**; no approval or fixed accuracy is promised.
- Scan only applications you own or have authorization to analyze.
- Timing and memory figures are local multi-run ranges that vary with disk, antivirus, and background load; they are not production SLAs.

## Compliance references

- Personal Information Protection Law of the PRC
- Cybersecurity Law of the PRC
- Data Security Law of the PRC
- Provisions on Determining Illegal Collection and Use of Personal Information in Apps
- GB/T 35273, Information Security Technology — Personal Information Security Specification
- Interim Measures for the Management of Generative AI Services

## License

Commercial, per-copy license — see `LICENSE`. This software is proprietary: redistribution, resale and sublicensing are not permitted. The source in this repository is publicly visible for review and demonstration only; visibility is not a license and grants no right to use, copy, modify or distribute it. Sample data and models, where included, are for demonstration only.
