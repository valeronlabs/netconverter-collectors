"""Explicit SGT identity recovery without speculative list retries."""
import json

from cisco.fmc import fmc_collect_data as collector


def test_sgt_detail_recovery_preserves_list_failure_and_refuses_unsafe_refs(tmp_path, monkeypatch):
    from cisco.fmc import sgt_capture
    client = collector.FMCClient('fmc.example.invalid', 'offline', 'unused', domain_uuid='domain-one')
    list_failure = {'status': 'error', 'error': 'HTTP 422', 'pages': [{'http_status': 422}]}
    client.endpoint_evidence['/object/securitygrouptags'] = list_failure.copy()
    calls = []
    def get_json(path):
        calls.append(path)
        return {'id': path.rsplit('/', 1)[-1], 'type': 'SecurityGroupTag', 'tag': 22}
    monkeypatch.setattr(client, 'get_json', get_json)
    monkeypatch.setattr(sgt_capture, 'MAX_SGT_DETAILS', 2)
    refs = [{'id': 'sgt-one', 'type': 'SecurityGroupTag'},
            {'id': 'sgt-one', 'type': 'SecurityGroupTag'},
            {'id': '../escape', 'type': 'SecurityGroupTag'},
            {'id': 'unknown-type'},
            {'id': 'ise-one', 'type': 'ISESecurityGroupTag'},
            {'id': 'over-budget', 'type': 'SecurityGroupTag'}]
    snap = {'counts': {}, 'errors': []}
    sgt_capture.collect_sgt_details(client, tmp_path, refs, snap)
    assert calls == ['/object/securitygrouptags/sgt-one', '/object/isesecuritygrouptags/ise-one']
    assert client.endpoint_evidence['/object/securitygrouptags'] == list_failure
    assert client.endpoint_evidence[calls[0]]['status'] == 'complete'
    assert client.endpoint_evidence[calls[1]]['status'] == 'error'
    assert client.endpoint_evidence['/object/securitygrouptags/over-budget']['status'] == 'not_collected'
    assert json.loads((tmp_path/'objects-sgt-details.json').read_text()) == [
        {'id': 'sgt-one', 'type': 'SecurityGroupTag', 'tag': 22}]
    assert snap['errors']


def test_documented_devicegroup_and_si_feed_endpoints_are_independent():
    assert ('devicegroups/devicegrouprecords', 'inventory-devicegroups.json', 'device_groups') in collector.INVENTORY_EXPORTS
    assert ('sinetworkfeeds', 'objects-sinetworkfeeds.json', 'si_network_feeds') in collector.OBJECT_EXPORTS
