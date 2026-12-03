import json
from cisco.fmc import fmc_collect_data as collector
from cisco.fmc import build_html


class Client:
    def __init__(self):
        self.endpoint_evidence = {}
        self.calls = []
    def get_all(self, path, **kwargs):
        self.calls.append(path)
        rows = [{'id': 'vpn-one', 'name': 'VPN'}] if path == '/policy/ftds2svpns' else []
        self.endpoint_evidence[path] = {'status': 'partial' if path.endswith('/endpoints') else 'complete', 'items_captured': len(rows)}
        return rows
    def capture_record(self, path):
        self.calls.append(path)
        self.endpoint_evidence[path] = {'status': 'complete', 'items_captured': 1}
        return {'id': path.split('/')[-1], 'native': True}


def test_vpn_native_capture_keeps_children_and_partial_evidence(tmp_path):
    from cisco.fmc.vpn_capture import collect_vpn
    client = Client()
    snap = {'counts': {}}
    collect_vpn(client, tmp_path, snap, lambda _: None)
    bundle = json.loads((tmp_path / 'vpn-details/ftds2svpns/vpn-one.json').read_text())
    assert bundle['policy'] == {'id': 'vpn-one', 'native': True}
    assert bundle['children']['endpoints'] == []
    assert bundle['collection_evidence']['/policy/ftds2svpns/vpn-one/endpoints']['status'] == 'partial'
    assert '/policy/ftds2svpns/vpn-one/advancedsettings' in client.calls
    assert json.loads((tmp_path / 'policies-vpn-ra.json').read_text()) == []
    assert '/policy/ravpns' in client.endpoint_evidence


def test_detail_lookup_and_policy_rules_use_identity_not_shared_name(tmp_path):
    (tmp_path / 'devices.json').write_text(json.dumps([
        {'id': 'one', 'name': 'same', 'accessPolicy': {'id': 'policy-one', 'name': 'same-policy'}},
        {'id': 'two', 'name': 'same', 'accessPolicy': {'id': 'policy-two', 'name': 'same-policy'}},
    ]))
    snap = build_html.enrich_snapshot(tmp_path, {'domain_uuid': 'domain-one', 'devices': [{'id':'one','name':'same'}, {'id':'two','name':'same'}]})
    assert snap['devices'][0]['access_policy_id'] == 'policy-one'
    assert snap['devices'][1]['access_policy_id'] == 'policy-two'
    assert snap['devices'][0]['slug'] != snap['devices'][1]['slug']
    from cisco.fmc.device_html import policy_rows
    snap['access_rules'] = [
        {'name':'included', 'policy_id':'policy-one', 'domain_uuid':'domain-one'},
        {'name':'other-policy', 'policy_id':'policy-two', 'domain_uuid':'domain-one'},
        {'name':'other-domain', 'policy_id':'policy-one', 'domain_uuid':'domain-two'},
    ]
    assert [r['name'] for r in policy_rows(snap, snap['devices'][0], 'access')] == ['included']


def test_network_capture_requests_subinterfaces_and_channels(tmp_path, monkeypatch):
    monkeypatch.setattr(collector.time, 'sleep', lambda _: None)
    client = collector.FMCClient('fmc.example.invalid', 'offline', 'unused', domain_uuid='domain-one')
    native = {'id': 'channel-one', 'name': 'Port-channel1', 'type': 'EtherChannelInterface'}
    calls = []
    def get_json(path, **kwargs):
        calls.append(path)
        if path == '/devices/devicerecords/one':
            return {'id': 'one', 'name': 'synthetic'}
        if path.endswith('/etherchannelinterfaces'):
            return {'items': [native], 'paging': {'count': 1}}
        if path.endswith('/ethernetchannelinterfaces'):
            return {'_error': 404}
        return {'items': [], 'paging': {'count': 0}}
    monkeypatch.setattr(client, 'get_json', get_json)
    snap = {'counts': {}}
    collector.collect_device_details(client, tmp_path, [{'id':'one','name':'synthetic'}], snap, lambda _:None)
    assert '/devices/devicerecords/one/subinterfaces' in calls
    bundle = json.loads((tmp_path / 'device-details/synthetic__one.json').read_text())
    assert bundle['interfaces'] == [native]
    assert snap['interfaces'][0]['name'] == 'Port-channel1'
    assert bundle['collection_evidence']['/devices/devicerecords/one/etherchannelinterfaces']['status'] == 'complete'


def test_vpn_refuses_path_ids_and_does_not_treat_failed_list_as_absence(tmp_path):
    from cisco.fmc.vpn_capture import collect_vpn
    client = Client()
    def get_all(path, **kwargs):
        client.endpoint_evidence[path] = {'status': 'error', 'items_captured': 1}
        return [{'id': '../escape', 'name': 'invalid'}]
    client.get_all = get_all
    snap = {'counts': {}}
    collect_vpn(client, tmp_path, snap, lambda _:None)
    assert not (tmp_path / 'vpn-details').exists()
    assert len(snap['errors']) == 2
    assert client.calls == []
    assert client.endpoint_evidence['/policy/ravpns']['status'] == 'error'


def test_device_html_renders_all_scoped_nat_and_sgt_rules(tmp_path):
    from cisco.fmc.device_html import policy_refs
    native = {'id':'one','type':'Device','name':'synthetic', 'metadata':{'isPartOfContainer':True,'containerDetails':{'id':'ha-one','type':'DeviceHAPair'}}}
    assignments = [{'policy':{'id':'acp','type':'AccessPolicy','name':'access'},'targets':[{'id':'ha-one','type':'DeviceHAPair'}]},
                   {'policy':{'id':'nat','type':'FTDNatPolicy','name':'nat'},'targets':[{'id':'one','type':'Device'}]}]
    dev = dict(native, slug='synthetic', domain_uuid='domain-one', **policy_refs(native, assignments))
    snap = {'domain_uuid':'domain-one', 'devices':[dev], 'access_rules':[
        {'policy_id':'acp','id':str(i),'name':'rule-'+str(i),'source_sgts':'staff','dest_sgts':'servers'} for i in range(60)],
        'nat_rules':[{'policy_id':'nat','name':'source-nat','translated_source':'public-object'}]}
    report = build_html.FMCReport(tmp_path, tmp_path/'html', snap)
    report.page_device_detail(dev)
    html = (tmp_path/'html/devices/synthetic.html').read_text()
    assert 'rule-59' in html and 'Src SGT' in html and 'staff' in html
    assert 'source-nat' in html and 'public-object' in html
    assert 'first 50' not in html
    assert 'IKE/IPsec object catalogs alone' in html
