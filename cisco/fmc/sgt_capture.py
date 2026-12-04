"""Documented GET-by-ID for explicitly typed SGT references, never query probing."""
from __future__ import annotations

import json

from policy_capture import _safe_id

MAX_SGT_DETAILS = 5000
SGT_PATHS = {'SecurityGroupTag': '/object/securitygrouptags',
             'ISESecurityGroupTag': '/object/isesecuritygrouptags'}


def collect_sgt_details(client, run, references, snap):
    records = []
    responses = []
    seen = set()
    attempts = 0
    for ref in references:
        if not isinstance(ref, dict):
            continue
        kind, rid = ref.get('type'), ref.get('id')
        if kind not in SGT_PATHS or not _safe_id(rid):
            snap.setdefault('errors', []).append('SGT reference lacks a supported explicit type/safe ID; detail not collected')
            continue
        path = f'{SGT_PATHS[kind]}/{rid}'
        if path in seen:
            continue
        seen.add(path)
        if attempts >= MAX_SGT_DETAILS:
            client.endpoint_evidence[path] = {
                'kind': 'record', 'status': 'not_collected', 'items_captured': 0,
                'error': 'SGT detail budget exhausted; recapture required'}
            continue
        attempts += 1
        body = client.capture_record(path)
        receipt = client.endpoint_evidence[path]
        if (isinstance(body, dict) and '_error' not in body
                and body.get('id') == rid and body.get('type') == kind):
            records.append(body)
        elif receipt.get('status') == 'complete':
            receipt.update(status='error', items_captured=0,
                           error='Native SGT detail identity/type differs from reference')
        # Failed/mismatched responses stay outside the eligible native catalog.
        responses.append({'endpoint': path, 'reference': ref, 'response': body})
    (run / 'objects-sgt-details.json').write_text(json.dumps(records, indent=2), encoding='utf-8')
    (run / 'sgt-detail-responses.json').write_text(json.dumps(responses, indent=2), encoding='utf-8')
    snap['sgt_details'] = records
    snap['counts']['sgt_details'] = len(records)
