"""Bounded native policy detail capture (Cisco FMC 7.4 REST object reference).

Endpoint success proves only the captured resource, never complete feature coverage.
No arbitrary self links are followed and no unsupported section is guessed empty.
"""
from __future__ import annotations

import copy
import json
import re

MAX_DETAIL_RECORDS = 5000
POLICY_CHILDREN = {
    'accesspolicies': ('securityintelligencepolicies',),
    'filepolicies': ('filerules',),
    # Cisco documents these as Snort 3 rules; Snort 2/full effective behavior
    # and inherited defaults still require separate verification.
    'intrusionpolicies': ('intrusionrules',),
    'ftdplatformsettingspolicies': ('httpaccesssettings', 'netflowpolicies', 'snmpsettings'),
}
EXPAND_CHILDREN = {'securityintelligencepolicies'}


def _safe_id(value):
    return isinstance(value, str) and bool(re.fullmatch(r'[A-Za-z0-9_-]{1,128}', value))


def collect_policy_details(client, run, family, policies, snap):
    """Keep original listings, individual records and receipts in separate fields."""
    base = f'/policy/{family}'
    remaining = MAX_DETAIL_RECORDS

    def record(path, listed):
        nonlocal remaining
        if remaining <= 0:
            client.endpoint_evidence[path] = {
                'kind': 'record', 'status': 'not_collected', 'items_captured': 0,
                'error': 'Policy detail record budget exhausted; recapture required'}
            return {}, {}
        remaining -= 1
        response = client.capture_record(path)
        valid = (isinstance(response, dict) and '_error' not in response
                 and response.get('id') == listed.get('id')
                 and (not listed.get('type') or response.get('type') == listed['type']))
        if not valid:
            evidence = client.endpoint_evidence.setdefault(path, {})
            if evidence.get('status') == 'complete':
                evidence.update(status='error', items_captured=0,
                                error='Native detail identity/type differs from listed resource')
            return {}, response
        return response, response

    for listed in policies:
        pid = listed.get('id') if isinstance(listed, dict) else None
        if not _safe_id(pid):
            snap.setdefault('errors', []).append(f'{base}: invalid or missing policy ID; detail not collected')
            client.endpoint_evidence.setdefault(base, {}).update(
                detail_status='partial', detail_error='Invalid or missing policy ID; detail not collected')
            continue
        path = f'{base}/{pid}'
        policy, response = record(path, listed)
        attempted = [base, path]
        children = {}
        listed_children = {}
        # A failed parent does not become an empty policy or authorize child probes.
        if policy:
            for child in POLICY_CHILDREN.get(family, ()):
                child_path = f'{path}/{child}'
                rows = client.get_all(child_path, expanded=True)
                attempted.append(child_path)
                children[child] = copy.deepcopy(rows)
                if child not in EXPAND_CHILDREN:
                    continue
                listed_children[child] = rows
                for index, row in enumerate(rows):
                    rid = row.get('id') if isinstance(row, dict) else None
                    if not _safe_id(rid):
                        client.endpoint_evidence[child_path].update(
                            detail_status='partial', detail_error='Invalid or missing child ID')
                        continue
                    detail_path = f'{child_path}/{rid}'
                    detail, _response = record(detail_path, row)
                    attempted.append(detail_path)
                    if detail:
                        children[child][index] = detail
        bundle = {'policy': policy, 'listed_policy': listed, 'response': response,
                  'children': children, 'listed_children': listed_children,
                  'coverage': 'native_api_resources_only',
                  'collection_evidence': {p: copy.deepcopy(client.endpoint_evidence.get(p, {}))
                                          for p in attempted}}
        directory = run / 'policy-details' / family
        directory.mkdir(parents=True, exist_ok=True)
        (directory / f'{pid}.json').write_text(json.dumps(bundle, indent=2, ensure_ascii=False), encoding='utf-8')
