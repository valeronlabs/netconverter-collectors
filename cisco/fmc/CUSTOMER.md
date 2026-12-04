# Customer instructions — Cisco FMC / FTD collect for NetConverter

Use this folder to pull a **read-only** snapshot of your Cisco Secure Firewall
Management Center (FMC) and the managed FTD devices it manages. The result is a
single ZIP that you send to NetConverter / ValeronLabs for audit, optimization,
and migration analysis.

This collector never changes your FMC. It only authenticates and issues `GET`
requests (plus the token call).

## Current release and fresh recollection

Use [FMC collector 2.5.1](https://github.com/valeronlabs/netconverter-collectors/releases/tag/fmc-v2.5.1).
Download the complete release source archive or clone the release tag so the shared
`core/` folder is included; copying only `cisco/fmc/` is insufficient.

```bash
git clone --branch fmc-v2.5.1 https://github.com/valeronlabs/netconverter-collectors.git netconverter-collectors-fmc-2.5.1
cd netconverter-collectors-fmc-2.5.1
```

For a new collection, run a **full** capture. If you already completed the requested
full capture with 2.5.0, send that entire ZIP: 2.5.1 has the same capture coverage, so
the password-handling change alone does not require another run. Older or incomplete
captures may still require recollection; updating the collector cannot add missing
data to an existing ZIP. Version 2.5.1 retains the policy, SGT and VPN capture additions and improves
password handling. Validation is synthetic: no live FMC version, including 7.6.7,
has been verified for these additions.

## What you need

- Python 3.8 or newer on a workstation that can reach FMC over HTTPS (TCP 443)
- An FMC API user with **read** access to the domains you want collected
  (a dedicated read-only account is preferred)
- Network reach to the FMC management address (hostname or IP)

```bash
cd cisco/fmc
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt    # installs: requests
```

## 1. Confirm credentials

```bash
python3 fmc_test_auth.py --host FMC_HOST --user API_USER
# Enter the password at the local hidden prompt.
```

Success prints `OK: authentication succeeded` and the FMC version.

Lab / self-signed certificate: add `--insecure`.

## 2. Collect (recommended: one command)

**Any OS (Python)**

```bash
python3 collect_for_netconverter.py --host FMC_HOST --user API_USER --mode full
```

**macOS / Linux helper**

```bash
./run_collect.sh --host FMC_HOST --user API_USER full
```

**Windows helper**

```bat
run_collect.bat
```

The Windows helper prompts for connection details and runs a full capture; it does
not forward command-line flags. Use the Python command for domain options.

For every required domain that your API account is authorized to read, add
`--all-domains` to the Python command (or the macOS/Linux helper):

```bash
python3 collect_for_netconverter.py --host FMC_HOST --user API_USER --mode full --all-domains
```

Use this only when **all** accessible domains are authorized and required. Otherwise,
collect the approved domain using the detailed [README domain options](README.md#options-fmc_collect_datapy).
Confirm that each expected domain and managed device appears in the output.

Optional flags:

| Flag | Meaning |
|------|---------|
| `--insecure` | Skip TLS verify (lab / self-signed only) |
| `--all-domains` | Collect every authorized FMC domain |
| `--output DIR` | Where to write the `run-*` folder and ZIP |
| `--mode quick` (Python) or `quick` (shell helper) | Smaller smoke collect; do not use for this recollection |

Password options (pick one): interactive prompt, `FMC_PASSWORD` in the environment,
or `--password …` (never email the password). Prefer the prompt or
`FMC_PASSWORD`: a `--password` value is visible to other local users in the process
list. The collector hands the password to its child process through the environment,
never on a command line.

## 3. What to send us

Review the generated **Completeness** page and `completeness.csv`, then send the
**entire** packaged file through your agreed secure transfer channel:

```text
fmc_audit_YYYYMMDD-HHMMSS.zip
```

Do **not** send the loose `run-*` folder, screenshots of the HTML browser, or
FMC credentials.

The ZIP includes:

- FMC + FTD inventory (devices, interfaces, routes)
- Access / NAT / prefilter / DNS / identity policy containers and rules
- Network, service, zone, application, and related objects
- **Security Group Tags (SGT)** used on Access Policy rules
  (`sourceSecurityGroupTags` / `destinationSecurityGroupTags`), plus the ISE /
  local SGT object catalogs when FMC exposes them
- Completeness evidence so missing API areas are explicit

Open `run-*/html_view/index.html` locally to review before sending. Keep the JSON,
`collection-evidence.json`, `completeness.csv`, `manifest.json` and `collection.log`
inside the ZIP. Record any failed, partial or unsupported reads; zero VPN or SGT
records does not prove that no VPN or SGT is configured. NetConverter analysis
needs the ZIP, not the HTML alone.

After import into NetConverter Local, select the firewall, review its audit and
capture readiness, and export its device handoff ZIP for hosted prescan, validation
and optimization. Capture and handoff preparation do not establish target conversion
or live-device acceptance.

## 4. Security Group Tags (TrustSec / ISE)

If you use SGTs on Access Control rules:

- Keep those rules in the Access Policies that the API user can read
- Prefer `full` mode (not `quick`) so every ACP and its rules are pulled
- When ISE is integrated, FMC may refuse the local `/object/securitygrouptags`
  catalog; the collector still records SGT **references on each access rule**
  and attempts `/object/isesecuritygrouptags`

You do not need a separate SGT export from ISE for this package.

## 5. Troubleshooting

| Symptom | What to try |
|---------|-------------|
| `AUTH FAILED: 401` | Wrong user/password, or the account lacks API access |
| `Auth 401 … retry` then success | Normal on busy lab/sandbox FMCs — let it finish |
| Connection / TLS errors | Confirm HTTPS reachability; lab certs need `--insecure` |
| ZIP missing / collect aborted | Re-run `full`; send `collection.log` from the `run-*` folder with the ZIP if it still fails |

## Support

Questions about the package or upload: your NetConverter contact, or
https://netconverter.ai
