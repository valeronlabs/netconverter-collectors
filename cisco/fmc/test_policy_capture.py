"""Synthetic FMC dependency coverage; no network or customer captures."""
import json

from cisco.fmc import fmc_collect_data as collector


def test_full_capture_expands_native_policy_dependencies_and_keeps_failed_receipts(tmp_path, monkeypatch):
    monkeypatch.setattr(collector.time, 'sleep', lambda _: None)
    client = collector.FMCClient('fmc.example.invalid', 'offline', 'unused', domain_uuid='domain-one')
    calls = []
    families = {'accesspolicies': 'AccessPolicy', 'dnspolicies': 'DNSPolicy',
                'filepolicies': 'FilePolicy', 'intrusionpolicies': 'IntrusionPolicy',
                'flexconfigpolicies': 'FlexConfigPolicy', 'snmpalerts': 'SNMPAlert',
                'ftdplatformsettingspolicies': 'FTDPlatformSettingsPolicy',
                'decryptionpolicies': 'DecryptionPolicy', 'healthpolicies': 'HealthPolicy'}
    def get_json(path, **kwargs):
        calls.append(path)
        bits = path.strip('/').split('/')
        if path == '/object/slamonitors':
            return {'items': [{'id': 'sla-one', 'type': 'SLAMonitor', 'frequency': 10}], 'paging': {'count': 1}}
        if len(bits) == 2 and bits[0] == 'policy' and bits[1] in families:
            return {'items': [{'id': bits[1]+'-one', 'name': 'Synthetic', 'type': families[bits[1]]}], 'paging': {'count': 1}}
        if len(bits) == 3 and bits[0] == 'policy' and bits[1] in families:
            return {'id': bits[2], 'type': families[bits[1]], 'description': 'Native detail'}
        if path.endswith('/securityintelligencepolicies'):
            return {'items': [{'id': 'si-one', 'type': 'SecurityIntelligencePolicy'}], 'paging': {'count': 1}}
        if path.endswith('/securityintelligencepolicies/si-one'):
            return {'id': 'si-one', 'type': 'SecurityIntelligencePolicy', 'networks': {'blocklist': []}}
        if path.endswith('/filerules'):
            return {'items': [{'id': 'file-one', 'type': 'FileRule', 'action': 'BLOCK_FILES'}], 'paging': {'count': 2}}
        if path.endswith('/allowdnsrules'):
            return {'_error': 403}
        if path.endswith('/accessrules'):
            return {'items': [{'id': 'access-one', 'type': 'AccessRule',
                              'sourceSecurityGroupTags': {'objects': [{'id': 'sgt-one', 'type': 'SecurityGroupTag'}]}}],
                    'paging': {'count': 1}}
        if path == '/object/securitygrouptags/sgt-one':
            return {'id': 'sgt-one', 'type': 'SecurityGroupTag', 'tag': 23}
        return {'items': [], 'paging': {'count': 0}}
    monkeypatch.setattr(client, 'get_json', get_json)
    snap = collector.collect(client, tmp_path, log=lambda _: None)
    assert json.loads((tmp_path/'objects-slamonitors.json').read_text())[0]['frequency'] == 10
    assert json.loads((tmp_path/'policies-snmpalerts.json').read_text())[0]['type'] == 'SNMPAlert'
    detail = json.loads((tmp_path/'policy-details/accesspolicies/accesspolicies-one.json').read_text())
    assert detail['listed_policy']['name'] == 'Synthetic'
    assert detail['policy']['description'] == 'Native detail'
    assert detail['children']['securityintelligencepolicies'][0]['networks'] == {'blocklist': []}
    file = json.loads((tmp_path/'policy-details/filepolicies/filepolicies-one.json').read_text())
    assert file['children']['filerules'][0]['action'] == 'BLOCK_FILES'
    assert file['collection_evidence']['/policy/filepolicies/filepolicies-one/filerules']['status'] == 'partial'
    assert '/policy/dnspolicies/dnspolicies-one/blockdnsrules' in calls
    assert '/policy/dnspolicies/dnspolicies-one/dnsrules' not in calls
    assert '/policy/decryptionpolicies/decryptionpolicies-one/decryptionpolicyrules' in calls
    receipts = snap['collection_evidence']['endpoints']
    assert receipts['/policy/dnspolicies/dnspolicies-one/allowdnsrules']['status'] == 'error'
    assert receipts['/policy/healthpolicies/healthpolicies-one']['status'] == 'complete'
    assert json.loads((tmp_path/'objects-sgt-details.json').read_text())[0]['tag'] == 23


def test_policy_detail_budget_invalid_ids_and_identity_mismatch_are_explicit(tmp_path, monkeypatch):
    from cisco.fmc import policy_capture
    client = collector.FMCClient('fmc.example.invalid', 'offline', 'unused', domain_uuid='domain-one')
    calls = []
    monkeypatch.setattr(client, 'get_json', lambda path: calls.append(path) or {'id': 'wrong', 'type': 'FilePolicy'})
    monkeypatch.setattr(policy_capture, 'MAX_DETAIL_RECORDS', 1)
    policies = [{'id': '../escape', 'type': 'FilePolicy'}, {'id': 'one', 'type': 'FilePolicy'},
                {'id': 'two', 'type': 'FilePolicy'}]
    snap = {'errors': []}
    policy_capture.collect_policy_details(client, tmp_path, 'filepolicies', policies, snap)
    assert calls == ['/policy/filepolicies/one']
    receipt = client.endpoint_evidence['/policy/filepolicies/one']
    assert receipt['status'] == 'error' and 'identity' in receipt['error'].lower()
    assert client.endpoint_evidence['/policy/filepolicies/two']['status'] == 'not_collected'
    bundle = json.loads((tmp_path/'policy-details/filepolicies/one.json').read_text())
    assert bundle['policy'] == {} and bundle['response']['id'] == 'wrong'
    assert snap['errors'] and not (tmp_path/'escape.json').exists()
