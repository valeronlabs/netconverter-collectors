"""Read-only VPN topology capture; native records and request evidence stay separate.

Endpoints: Cisco FMC 7.3 Objects in the REST API, VPN policy sections.
No operational tunnel state, secret availability or target equivalence is inferred.
"""
from __future__ import annotations

import copy
import json
import re
from pathlib import Path

VPN_FAMILIES = (
    ('ftds2svpns', 'policies-vpn-s2s.json', 'vpn_s2s', ('endpoints', 'ikesettings', 'ipsecsettings', 'advancedsettings')),
    ('ravpns', 'policies-vpn-ra.json', 'vpn_ra', ('connectionprofiles',)),
)
# RA singleton endpoints require an ID from the native policy, never a guessed ID.
RA_REFERENCES = {'addressAssignmentSettings': 'addressassignmentsettings',
                 'ipsecAdvancedSettings': 'ipsecadvancedsettings'}


def _safe_id(value):
    return isinstance(value, str) and bool(re.fullmatch(r'[A-Za-z0-9_-]{1,128}', value))


def _write(path: Path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False), encoding='utf-8')


def collect_vpn(client, run, snap, log):
    for family, filename, key, children in VPN_FAMILIES:
        base = f'/policy/{family}'
        log(f'VPN /{family} …')
        policies = client.get_all(base, expanded=True)
        _write(run / filename, policies)
        snap[key] = copy.deepcopy(policies)
        snap['counts'][key] = len(policies)
        for policy in policies:
            pid = policy.get('id') if isinstance(policy, dict) else None
            if not _safe_id(pid):
                snap.setdefault('errors', []).append(f'{base}: invalid or missing topology ID; details not collected')
                continue
            path = f'{base}/{pid}'
            detail = client.capture_record(path)
            attempted = [base, path]
            data = {}
            for child in children:
                endpoint = f'{path}/{child}'
                data[child] = client.get_all(endpoint, expanded=True)
                attempted.append(endpoint)
            missing = []
            if family == 'ravpns':
                for field, child in RA_REFERENCES.items():
                    ref = detail.get(field) if isinstance(detail, dict) else None
                    rid = ref.get('id') if isinstance(ref, dict) else None
                    if _safe_id(rid):
                        endpoint = f'{path}/{child}/{rid}'
                        data[child] = client.capture_record(endpoint)
                        attempted.append(endpoint)
                    else:
                        missing.append(child)
            _write(run / 'vpn-details' / family / f'{pid}.json', {
                'policy': detail, 'listed_policy': policy, 'children': data,
                'unresolved_detail_sections': missing,
                'collection_evidence': {p: copy.deepcopy(client.endpoint_evidence.get(p, {})) for p in attempted},
            })
