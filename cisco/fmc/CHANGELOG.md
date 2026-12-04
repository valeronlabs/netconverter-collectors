# Changelog — Cisco FMC (`cisco/fmc/`)

All notable changes to the FMC collector and its HTML builder. Collect and HTML
share one `__version__`. Versions are independent of other collectors and of
the NetConverter.local appliance.

## [2.5.1] — 2026-12-04

### Security

- The Windows helper clears an inherited password before bootstrap and asks for the
  password only after dependency installation succeeds. `pip` cannot inherit the
  collection password. Static regression checks cover this ordering; native Windows
  execution remains unverified. Dependency installation uses `python -m pip` to
  match the collection interpreter. If the Python entrypoint must install missing
  `requests` itself, that bootstrap child receives an environment with the manager
  password removed; the collection process retains its credential.
- The FMC password no longer appears on any child process's command line (#19).
  `collect_for_netconverter.py`, `run_collect.sh` and `run_collect.bat` passed it to
  `fmc_collect_data.py` as `--password`, whether it came from the flag or from
  `FMC_PASSWORD`, so any local user could read it in the process list while the
  collect ran. They now hand it over in the child's `FMC_PASSWORD` environment
  variable, only to the collect step (the HTML and packaging steps get none); with no
  password the collector prompts (`getpass`). `--password` is still accepted, but the
  prompt or `FMC_PASSWORD` is preferred because a flag value shows in the caller's own
  command line. The collector itself never logs or writes the password
  (`collection.log`, `manifest.json` and the snapshot files do not carry it).
- `run_collect.bat` runs under `setlocal` and clears `FMC_PASSWORD` after the collect
  step, so the HTML and packaging steps do not inherit it and it does not stay in the
  caller's `cmd` session. `run_collect.sh` drops an export attribute that a caller's
  own `PASSWORD` variable would otherwise put on the password.
- The `fmc_test_auth.py` usage example no longer shows `--password` with a value.
- Collected data, output files and the HTML are unchanged.
- Validation: synthetic tests (`test_fmc_password_argv.py`: wrapper argv and env by
  flag, by environment and with neither; `run_collect.sh` run with a stand-in Python;
  the batch file read as text). Not tested against a live FMC of any version, and the
  batch file was not run on Windows.

## [2.5.0] — 2026-12-04

- Added native SLA monitor, SNMP alert, FlexConfig, platform-settings and decryption
  policy catalogs. Full mode separately retains listed policies and validated GET-by-ID
  bodies in `policy-details/<family>/<id>.json`, with a 5,000-record expansion budget
  per family. Identity mismatches and budget exhaustion remain explicit receipts.
- Captures access-policy security intelligence lists/details, file rules, Snort 3
  intrusion rules, and documented platform HTTP/NetFlow/SNMP sections. Successful
  resource reads do not establish complete effective behavior or target conversion.
- DNS now collects documented `allowdnsrules` and `blockdnsrules`; decryption rules
  use `decryptionpolicyrules`. Native arrays preserve family order without inventing
  a combined order. Legacy SSL endpoint results remain separate observations.
- Corrected device-group collection to `/devicegroups/devicegrouprecords`, added
  separate SI network-feed capture, and bounded GET-by-ID for explicitly typed
  access-rule SGT references. Original catalog errors remain beside individual
  detail receipts; 422 is not guessed to mean ISE is enabled or the page is too big.
  Validated definitions and diagnostic response envelopes are separate files.
- Validation is synthetic/offline, including failed/partial child lists, identity
  mismatch, unsafe IDs and bounded expansion. Not tested against a live FMC 7.6.7
  (or another live FMC version). Older archives require recollection; missing data
  cannot be reconstructed. Public publication and Local release are separate steps.

## [2.4.0] — 2026-12-03

- Full collection now reads native site-to-site and remote-access VPN topology lists,
  individual topology records, S2S endpoints/IKE/IPsec/advanced settings, and RA
  connection profiles. Referenced RA address-assignment/IPsec advanced records are
  read only when the policy supplies their IDs. Native records and endpoint evidence
  are separate; failed/partial or unavailable details remain explicit.
- Added subinterface and EtherChannel interface reads alongside existing IPv4/IPv6
  static routes. Older captures need recollection to supply previously omitted data.
- Managed-device HTML resolves native device/HA policy assignments by identity,
  includes all captured assigned access/NAT rows, and shows source/destination SGTs.
  Duplicate device names no longer overwrite device pages. VPN catalog objects alone
  are not presented as proof of captured tunnels.
- Validation: synthetic successful, partial, failed and unsafe-ID cases; no live FMC
  version tested for these new endpoints. This does not prove tunnel state, secret
  availability, target VPN conversion, or complete coverage of every FMC subsystem.

## Unreleased — capture readiness integration

- Add explicit selected-domain/device supplementary evidence collection using
  the canonical FMC client. Verify native device identity before querying
  interfaces and configured routes; retain partial results and retry failures.
- Enforce trusted TLS, refuse redirects and configuration writes, bound response
  sizes, support cancellation, and retain exact configuration GET response bytes
  separately from parsed JSON. Authentication responses are excluded.
- This manager evidence does not establish deployment state or replace the
  complete policy/object collector. Validation is synthetic/offline; live
  acceptance and release publication are pending.

## [2.3.5] — 2026-11-21

### Fixed
- Read each device record using its domain and device UUID. This restores device
  metadata on FMC versions that reject the list-only `expanded` query on
  individual records. The device inventory still requests expanded list entries.

## [2.3.4] — 2026-11-12

### Added
- Collect TrustSec / ISE Security Group Tag catalogs:
  `/object/isesecuritygrouptags` and `/object/securitygrouptags` (the latter is
  refused with HTTP 422 when ISE is enabled — that is recorded, not fatal).
- Harvest SGT use from Access Policy rules (`sourceSecurityGroupTags` /
  `destinationSecurityGroupTags`) into `objects-sgt-from-access-rules.json` and
  the flattened snapshot (`source_sgts` / `dest_sgts` on each access rule).
- HTML Access Rules table shows Src/Dst SGT columns; Objects → Security Group
  Tags lists tags referenced by ACP rules.
- Customer instruction sheet: `CUSTOMER.md` (auth → full collect → send the
  single `fmc_audit_*.zip`).

### Verified
- Live GET-only collect against Cisco DevNet FMC 7.7.12 (build 3) on 2026-11-12:
  exit 0; ACP rule `tim access` retained `sourceSecurityGroupTags` → `SGT1`.
- NetConverter.local 2.0.7.3 accepted the packaged `fmc_audit_*.zip` via
  `/api/files/upload-bundle` (`ok: true`, vendor `fmc`).

## [2.3.3] — 2026-09-19

### Fixed
- Windows cp1252 consoles no longer abort after a successful collect when a log
  line contains `→` / `…` / `—`. Collect, auth and HTML builders reconfigure
  stdout/stderr to UTF-8 and replace any character the console still cannot
  encode, instead of raising `UnicodeEncodeError`.
- `collection.log` and `manifest.json` are written after the snapshot is on disk
  even if a console write fails. Previously the final “Done →” line crashed the
  process and those two files were missing.
- `run_collect.bat` sets UTF-8 for the helper process (`chcp 65001`,
  `PYTHONUTF8=1`, `PYTHONIOENCODING=utf-8`).

### Verified
- Offline: `test_safe_stdio`, `test_capture_evidence`, `test_static_routes` — 26/26.
- Live GET-only collect against Cisco DevNet FMC 7.7.12 (build 3) on 2026-09-19:
  exit 0 in 133.9s (`run-20260919-154953`); completeness 346 complete / 0 partial /
  15 API errors (sandbox DNS/SSL/health endpoints). HTML viewer badge v2.3.3.

## [2.3.2] — 2026-09-06

- Preserve native policy assignments in `policy-assignments.json`, including
  policy and target type/ID fields even when device records omit ACP/NAT links.
- Record separate per-endpoint `collection-evidence.json`: pagination totals,
  requested offsets, timestamps, success/empty/partial/error, and route-family
  fallback outcomes. Native device, object, assignment and rule JSON is unchanged.
- Follow server-shortened pages and same-origin/same-endpoint next offsets;
  reject repeated/skipped pages, changing totals and redirects. Failed later pages
  remain explicitly partial. Bound collection by page and item limits.
- Save successfully empty rule arrays. Completeness uses recorded FMC totals for
  each endpoint/policy, never a captured count presented as an independent total.
  HTTP errors do not establish that a feature is unsupported by the platform.
- HTML generation works with core 1.1.2, including empty bundles; CSV actions
  explicitly export the filtered rows. An older core must be upgraded with FMC.

## [2.3.1] — 2026-09-05

- Collect IPv6 static routes independently of IPv4 routes. A populated IPv4 table no longer suppresses IPv6 collection; the legacy IPv4 endpoint remains a fallback only.
- HTML viewer version updated to 2.3.1. Synthetic dual-stack and IPv4-fallback regression coverage added.

## [2.3.0] — 2026-06-22
### Added
- Per-run completeness self-audit (`completeness.csv`) + a Completeness page
  reconciling captured vs live FMC totals; API-blocked endpoints labelled so a
  `0` is never mistaken for data loss.
- One-click Excel / CSV export on every browse/rule table.
- Applications & URLs "in use" L7 view: L7 objects referenced by access rules,
  cross-referenced to those rules + catalog risk/type.
- HTML viewer **v2.3.0** badge (`viewer_version`) on every generated page.
### Fixed
- Token auth now auto-retries transient `401`/`429`/timeout/`5xx` with backoff
  (sandbox/lab FMC resilience).
### Known limitations
- DNS rule bodies are not exposed by the FMC REST API on current versions
  (`/dnspolicies/{id}/dnsrules` -> `404`); shown as `api_blocked` in the audit.
  NAT, access, and L7 app/URL references are captured in full.
