# Cisco Secure Firewall (FMC) — read-only collector

Pulls a **read-only snapshot with explicit capture coverage** of your Cisco Secure Firewall Management
Center (FMC) configuration over the REST API, renders a browsable HTML view, and
packages a single `fmc_audit_*.zip` you upload to **NetConverter** for audit,
optimization, and migration to Palo Alto / Fortinet.

**Use the complete [2.5.1 release repository](https://github.com/valeronlabs/netconverter-collectors/releases/tag/fmc-v2.5.1), including shared `core/`, with [CUSTOMER.md](CUSTOMER.md)** (short runbook:
auth → `./run_collect.sh … full` → send only `fmc_audit_*.zip`).

Read-only: the collector only issues `GET` requests (plus the auth token call).
It never modifies your FMC.

**Security Group Tags (SGT):** Access Policy rules retain
`sourceSecurityGroupTags` / `destinationSecurityGroupTags`. The collector also
attempts the ISE and local SGT object catalogs, and writes
`objects-sgt-from-access-rules.json` so SGT use is visible even when FMC refuses
the local catalog (HTTP 422 while ISE is enabled).

## Requirements

- Python 3.8+
- Network reach to the FMC on HTTPS/TCP 443
- An FMC API user with read access to the requested domains and endpoints

```bash
pip install -r requirements.txt   # just: requests
```

## Quick start

```bash
# 1. Confirm connectivity + credentials
python fmc_test_auth.py --host FMC_HOST --user API_USER

# 2. Collect (prompts for password, or set FMC_PASSWORD)
python fmc_collect_data.py --host FMC_HOST --user API_USER --output .

# 3. Build the HTML view
python build_html.py --input run-YYYYMMDD-HHMMSS
open run-YYYYMMDD-HHMMSS/html_view/index.html

# 4. Package the single deliverable
python package_run.py --input run-YYYYMMDD-HHMMSS   # -> fmc_audit_YYYYMMDD-HHMMSS.zip
```

**One step (Linux/macOS)** — collect + HTML + zip:

```bash
./run_collect.sh --host FMC_HOST --user API_USER full
```

Windows: `run_collect.bat` prompts for connection details and runs a full capture;
it does not forward command-line flags. Use the Python commands above when you
need `--all-domains` or other collector options. The `.bat` helper forces UTF-8 so a
default Windows console cannot drop `collection.log` / `manifest.json` after a
successful pull. For a lab / self-signed FMC, the batch helper prompts about TLS;
the shell wrapper and Python collector accept `--insecure`.

## What you get

A timestamped `run-*/` folder containing the raw JSON snapshot, a `manifest.json`
(vendor, version, counts, duration), `collection-evidence.json`, `policy-assignments.json`,
`completeness.csv`, `collection.log`, and a
self-contained `html_view/` site:

- **Dashboard** — inventory / policy / object KPIs (Cisco FMC theme)
- **Completeness** — recorded FMC totals vs retained rows, per endpoint and policy
  (see below)
- **Managed Devices** — per-device interfaces and static routes
- **Policies** — access, NAT, prefilter, intrusion, file, DNS (containers + rules,
  with colored action badges)
- **Objects** — applications, hosts, networks, network-groups, FQDNs, URLs,
  protocol-ports, port-groups, security-zones
- **Apps & URLs In Use** — the L7 applications/URLs/categories *actually referenced
  by access rules*, cross-referenced to those rules with catalog risk/type — the
  migration-relevant set for Palo App-ID / Fortinet application-control mapping
- **Export CSV** — supported tables have a button that downloads the currently
  filtered rows as CSV (opens directly in Excel). No extra software.

The FMC HTML CSV controls require shared core 1.1.2 or later; distribute the matching
collector/core bundle. A builder error may leave a partial dashboard on disk and
must not be reported as a successful HTML build.

`policy-assignments.json` retains the native expanded policy/target array from
`/assignment/policyassignments`. It is authoritative assignment evidence; device
records are not rewritten to insert ACP/NAT references.

Each domain's `collection-evidence.json` has schema version 1, collector/version,
domain ID, and an `endpoints` map keyed by the exact config-relative API path.
Entries record `status` (`complete`, `partial`, `error`), `items_captured`,
`reported_total` (null if FMC supplied none), timestamps and individual page
offsets/counts/errors. Interface and IPv4/IPv6 fallback endpoints remain separate.
The same evidence is embedded in the domain snapshot. Native JSON is not annotated.
An empty rule array is saved only after successful complete collection; absent or
failed capture must not be interpreted as an empty policy.

### Multi-domain (MDS / multitenancy)

Add `--all-domains` to collect every authorized domain into `domains/<name>/`
subfolders; the HTML view merges them and the completeness audit runs per domain.

## Resilient authentication

The FMC token endpoint can return transient `401`/`429`/timeouts under load
(common on shared sandbox/lab systems) — a later attempt with the same
credentials succeeds. Both `fmc_test_auth.py` and `fmc_collect_data.py`
**automatically retry** the token call (up to 6 attempts, exponential backoff)
on 401/429/5xx and network errors. If you see `Auth 401 … retry in Ns`, that is
expected; let it run. A `FAIL` only after all attempts means a real credential
or access-policy problem.

## Completeness audit and limits

After every collect, the tool compares saved endpoint evidence and actual reported
`paging.count` with retained rows, writing `completeness.csv` and a **Completeness**
HTML page. Rule endpoints are audited per policy; a captured count is never used
as an independent live total. A later successful probe cannot erase an earlier
pagination failure.

| Status | Meaning |
|--------|---------|
| `complete` | Recorded pagination reached the FMC-reported total. |
| `captured` | Successful capture, but FMC supplied no independent total. |
| `api_error` | Request failed; review the recorded HTTP status, permissions, version and endpoint. |
| `PARTIAL` | Pagination failed, repeated/skipped rows, changed totals, or exceeded bounds. |
| `not_collected` | Endpoint was not attempted, for example in quick mode. |

Counts also clarify nuances such as NAT: e.g. *81 NAT policy containers, 22 rules*
— most ASA-migration NAT containers are empty shells, which is normal and not a
loss.

Requests returning 403/404 do not establish that the platform lacks a feature.
Historical captures used the label `api_blocked`; inspect their underlying evidence.
NAT ordered/auto/manual endpoints overlap and their row counts are not additive.
Counts do not prove atomic capture, deployment state, inheritance, HA, live routing,
hit counters or migration equivalence. Those remain separate evidence requirements.

## Delivery

Send the single **`fmc_audit_*.zip`** (not the loose folder). It contains the
`run-*/` directory with JSON, `html_view/`, `completeness.csv`, and
`manifest.json`.

| Format | When |
|--------|------|
| **zip** (default) | Client handoff — opens natively on Windows/macOS/Linux |
| **tar.gz** (`--format tgz`) | Slightly smaller; Linux-only paths |

## Options (`fmc_collect_data.py`)

| Option | Meaning |
|--------|---------|
| `--host` | FMC IP or hostname, no `https://` (**required**) |
| `--user` | API username (**required**) |
| `--password` | Password (or `FMC_PASSWORD` env, else prompt). Prefer the prompt or `FMC_PASSWORD`: a value here is visible in the process list |
| `--domain-uuid` | Specific domain UUID (default: token domain) |
| `--all-domains` | Collect every authorized domain into `domains/<name>/` |
| `--output` | Output parent directory (default `.`) |
| `--insecure` | Skip TLS verification (lab / self-signed only) |
| `--quick` | Smoke test: subset of objects + access/NAT only |

Re-pull only per-device interfaces/routes into an existing run:

```bash
python backfill_device_details.py --input run-YYYYMMDD-HHMMSS \
  --host FMC_HOST --user API_USER --insecure
python build_html.py --input run-YYYYMMDD-HHMMSS
```

## Supplementary selected-device evidence (development)

`device_evidence.py` exposes an explicit collection adapter for a selected FMC
domain and device. It uses the existing client and pagination accounting, first
checks native identity, and then requests physical/logical/bridge interfaces and
configured IPv4/IPv6 routes. It never installs policy or writes device settings.

Receipts bind the selected source revision, scope, time, content hash and
collector version. Configuration GET responses retain their exact bytes inside
an `nc.fmc-api-responses.v1` envelope alongside the parsed result. Failed and
partial endpoints remain explicit. Token responses are never included. Trusted
TLS is required; this adapter has no insecure switch.

The caller must preview the scope and obtain an explicit collection action.
Manager results are not observed FTD deployment state. Existing complete
policy/object collection remains separate. Current validation uses synthetic
clients; this adapter is not yet a live-validated release.

## License

MIT — ValeronLabs LLC / NetConverter


### VPN and network capture (2.4.0)

Full collection includes `policies-vpn-s2s.json`, `policies-vpn-ra.json` and
`vpn-details/<family>/<id>.json`. Each detail bundle separates native `policy`,
`listed_policy` and `children` records from `collection_evidence` and
`unresolved_detail_sections`. Quick mode omits VPN. Empty or failed endpoints must
be assessed with their evidence; IKE object catalogs do not establish tunnel capture.
Older archives need recollection for missing topology, subinterface and EtherChannel
records. New reads follow the [Cisco FMC 7.3 REST API reference](https://www.cisco.com/c/en/us/td/docs/security/firepower/730/api/REST/secure_firewall_management_center_rest_api_quick_start_guide_730/Objects_In_The_REST_API.html).
No live FMC verification or VPN target-equivalence claim is made for this release.

### Policy dependency capture (2.5.0)

Full collection adds `objects-slamonitors.json`, `policies-snmpalerts.json`,
`policies-flexconfig.json`, `policies-platformsettings.json` and
`policies-decryption.json`. Native types and identifiers are retained. Each
`policy-details/<api-family>/<id>.json` keeps `listed_policy`, validated `policy`,
the individual GET `response`, native `children`, original `listed_children`, and
`collection_evidence` separate. A mismatched response stays in `response` with an
error receipt and an empty `policy`; it is not an eligible definition.

Documented child reads include access-policy `securityintelligencepolicies`
(with individual expansion), file `filerules`, Snort 3 `intrusionrules`, and platform
`httpaccesssettings`, `netflowpolicies`, `snmpsettings`. Other platform sections,
full intrusion engine/default behavior, and health modules are not collected by
these child reads. A health policy GET retains only the body FMC returns.

DNS raw files under `policy-rules/dnspolicies/` contain `allowdnsrules` and
`blockdnsrules` arrays. Decryption raw files under `policy-rules/decryptionpolicies/`
contain `decryptionpolicyrules`. Array order is native within each family; concatenation
does not prove cross-family evaluation order. The legacy `/policy/sslpolicies` request
is retained separately for compatibility: its failure does not erase a successful
decryption capture, and no equivalence between these endpoint families is assumed.
Both SGT catalogs remain attempted; a failed custom/ISE request never proves that
the other catalog is empty. HTTP 422 alone does not identify its cause.

Detail expansion is capped at 5,000 individual records per policy family; skipped
records carry `not_collected` receipts. List pagination retains its existing bounds.
Quick mode omits policy detail expansion. Failed, partial or identity-mismatched
responses remain explicit; use `collection-evidence.json` and `completeness.csv`.
Native capture is not a migration support claim: operational state, secrets, parent
domain inheritance, unsupported sections and target equivalence still need their
own evidence or manual review. Old captures need a new collection to supply these
files; they cannot be repaired by assuming missing means empty.

Paths were checked against Cisco's [FMC 7.4 REST object reference](https://www.cisco.com/c/en/us/td/docs/security/firepower/740/api/REST/secure_firewall_management_center_rest_api_quick_start_guide_740/Objects_In_The_REST_API.html),
with the health GET clarified by Cisco's [FMC Ansible operation reference](https://developer.cisco.com/docs/fmc-ansible/gethealthpolicy/).
Validation is synthetic; no live FMC version, including 7.6.7, has been tested for
these additions.

Device groups use the documented `/devicegroups/devicegrouprecords` path.
`objects-sinetworkfeeds.json` separately captures native `SINetworkFeed` objects;
it does not relabel the legacy `/object/networkfeeds` response or prove equivalence.
Explicitly typed native access-rule SGT references also receive bounded GET-by-ID
requests (at most 5,000 distinct custom/ISE paths per domain, no list query retries).
`objects-sgt-details.json` contains only matching native definitions;
`sgt-detail-responses.json` holds diagnostic envelopes and must not be indexed as
definitions. The original catalog failure remains in evidence even when a referenced
detail succeeds; detail success proves only that referenced object, not the full catalog.
Unknown types, unsafe IDs, mismatched replies and exhausted budgets remain explicit.

Cisco documents [SGT list offset, limit and expanded parameters](https://developer.cisco.com/docs/fmc-ansible/7.3/getallsecuritygrouptag/)
and [custom SGT GET-by-ID](https://developer.cisco.com/docs/fmc-ansible/getsecuritygrouptag/)
and [ISE SGT GET-by-ID](https://developer.cisco.com/docs/fmc-ansible/getisesecuritygrouptag/).
The FMC 7.6 guide permits list limits up to 1,000; the collector does not infer that
422 requires a smaller limit. Receipts retain HTTP status and safe collector error
descriptions. Arbitrary vendor error bodies are not copied into receipts or logs;
native diagnostic response files can contain sensitive configuration and need the
same handling as the capture. No live verification of these corrections is claimed.
