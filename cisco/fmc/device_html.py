"""Identity-scoped device report helpers (no name-based policy assignment)."""
import hashlib
import json
import uuid
from html import escape


def identity(value):
    value = str(value or '')
    try:
        return str(uuid.UUID(value))
    except ValueError:
        return value


def device_slug(name, domain_id, device_id):
    # Full identity hash avoids duplicate-name and truncated UUID collisions.
    return 'device-' + hashlib.sha256(json.dumps([domain_id, device_id]).encode()).hexdigest()[:24]


def policy_refs(device, assignments):
    result = {}
    kinds = {'AccessPolicy': ('access', 'accessPolicy'), 'FTDNatPolicy': ('nat', 'natPolicy')}
    ids = [(identity(device.get('id')), device.get('type'))]
    meta = device.get('metadata') or {}
    container = meta.get('containerDetails') or {}
    if meta.get('isPartOfContainer') is True and container.get('type') == 'DeviceHAPair':
        ids.append((identity(container.get('id')), 'DeviceHAPair'))
    for kind, (prefix, field) in kinds.items():
        refs = []
        direct = device.get(field)
        if isinstance(direct, dict) and direct.get('id'):
            refs.append(direct)
        for assignment in assignments:
            pol = assignment.get('policy') or {}
            if pol.get('type') != kind:
                continue
            if any(identity(t.get('id')) == uid and t.get('type', device.get('type')) == typ
                   for t in assignment.get('targets', []) for uid, typ in ids if uid):
                refs.append(pol)
        unique = {identity(r.get('id')) for r in refs if r.get('id')}
        result[prefix + '_policy_id'] = next(iter(unique)) if len(unique) == 1 else ''
        result[prefix + '_policy'] = refs[0].get('name', '') if len(unique) == 1 else ''
        result[prefix + '_assignment_note'] = '' if len(unique) == 1 else 'Policy assignment missing or conflicting; no name-based inference.'
    return result


def policy_rows(snap, device, family):
    pid = identity(device.get(family + '_policy_id'))
    domain = identity(device.get('domain_uuid') or snap.get('domain_uuid'))
    if not pid or not domain:
        return []
    return [row for row in snap.get(family + '_rules', [])
            if identity(row.get('policy_id')) == pid
            and identity(row.get('domain_uuid') or snap.get('domain_uuid')) == domain]


def policy_sections(report, device):
    output = []
    for family, title, columns in (
        ('access', 'Access rules', [('Rule','name'),('Action','action'),('Src zone','source_zones'),('Dst zone','dest_zones'),('Src net','source_networks'),('Dst net','dest_networks'),('Src SGT','source_sgts'),('Dst SGT','dest_sgts'),('Src port','source_ports'),('Dst port','dest_ports'),('Applications','applications'),('URLs','urls')]),
        ('nat', 'NAT rules', [('Rule','name'),('Section','section_label'),('Type','type'),('Enabled','enabled'),('Src interface','source_zones'),('Dst interface','dest_zones'),('Original source','source_networks'),('Original destination','dest_networks'),('Translated source','translated_source'),('Translated destination','translated_dest'),('Original service','original_services'),('Translated service','translated_services')]),
    ):
        rows = policy_rows(report.snap, device, family)
        output.append(f'<div class="section-title">{title} — {escape(str(device.get(family + "_policy") or "Unresolved assignment"))} ({len(rows)})</div>')
        output.append('<div class="note">All captured rules for this assigned policy and domain. Empty cells mean no captured value; they do not establish Any or complete enforcement.</div>')
        if device.get(family + '_assignment_note'):
            output.append('<div class="note-warn">' + escape(device[family + '_assignment_note']) + '</div>')
        table_id = family + '_' + device['slug']
        rendered = ['<tr>' + ''.join('<td>' + escape(str(row.get(key, ''))) + '</td>' for _, key in columns) + '</tr>' for row in rows]
        output.append(report.site.searchbox(table_id, table_id + '_count'))
        output.append(report.site.table(table_id, [label for label, _ in columns], rendered))
    output.append('<div class="section-title">VPN capture coverage</div><div class="note-warn">IKE/IPsec object catalogs alone do not establish tunnel configuration. See the domain VPN capture evidence below; device assignment and target migration require separate validation.</div>')
    for row in device.get('_vpn_coverage', []):
        output.append('<div class="note">' + escape(str(row['family'])) + ': ' + escape(str(row['status'])) + ', captured topologies: ' + str(row['count']) + '</div>')
    return ''.join(output)
