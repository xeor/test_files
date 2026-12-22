# /// script
# requires-python = ">=3.13"
# dependencies = ["stix2==3.0.2", "stix2-validator==3.3.2", "pymisp==3.0.0"]
# ///
"""The cloud_native/log incident as threat intel: STIX 2.1 bundle, MISP event, OpenIOC 1.1, ATT&CK Navigator layer, TAXII 2.1 responses.
Fixed ids and timestamps, so the output is reproducible. Run: cd cloud_native/threat_intel/_script && uv run threat_intel.py"""
import json
import sys
import uuid
from datetime import datetime
from pathlib import Path
from xml.etree import ElementTree

import stix2
from pymisp import MISPEvent
from stix2validator import ValidationOptions, validate_string

out = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(out.parent / 'log' / '_script'))
from incident import ATTACKER, INJECTION, LOG4SHELL, POD, at, iso  # noqa: E402

NAMESPACE = uuid.UUID('5d0f6a2e-8c1b-4e7a-9f3d-2b6c8a1e4f70')
CREATED = '2026-12-18T09:00:00.000Z'
EPOCH = str(int(datetime.fromisoformat(CREATED).timestamp()))
C2_DOMAIN = 'c2.test-files.example'
AWS_KEY = 'AKIAIOSFODNN7EXAMPLE'
TLP_CLEAR = 'marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487'
ATTACK_VERSION = '20.1'
# ATT&CK Enterprise 20.1 (ids checked against enterprise-attack-20.1.json); Clear Windows Event Logs moved from T1070.001 (revoked) to T1685.005
TECHNIQUES = [
    ('T1595.002', 'Vulnerability Scanning', 'attack-pattern--5502c4e9-24ef-4d5f-8ee9-9e906c2f82c4', 'reconnaissance', 'sqlmap probes against countryinfo'),
    ('T1190', 'Exploit Public-Facing Application', 'attack-pattern--3f886f2a-874f-4333-b794-aa6075009b1c', 'initial-access', 'command injection in /ping'),
    ('T1059.004', 'Unix Shell', 'attack-pattern--a9d4b653-6915-42af-98b2-5758c4ceee56', 'execution', 'sh -i spawned by nginx'),
    ('T1095', 'Non-Application Layer Protocol', 'attack-pattern--c21d5a77-d422-4a69-acd7-2c53c1faa34b', 'command-and-control',
     f'reverse shell to {ATTACKER}:4444'),
    ('T1528', 'Steal Application Access Token', 'attack-pattern--890c9858-598c-401d-a4d5-c67ebcdd703a', 'credential-access', 'service account token read'),
    ('T1613', 'Container and Resource Discovery', 'attack-pattern--0470e792-32f8-46b0-a351-652bc35e9336', 'discovery', 'list secrets (denied)'),
    ('T1552.007', 'Container API', 'attack-pattern--f8ef3a62-3f44-40a4-abca-761ab235c436', 'credential-access', 'get secret countryinfo-db'),
    ('T1609', 'Container Administration Command', 'attack-pattern--7b50a1d3-4ca7-45d1-989d-a6503f04bfe1', 'execution', f'pods/exec into {POD}'),
    ('T1078.004', 'Cloud Accounts', 'attack-pattern--f232fa7a-025c-4d43-abc7-318e81a73d65', 'initial-access', f'leaked key {AWS_KEY} used'),
    ('T1496', 'Resource Hijacking', 'attack-pattern--cd25c1b4-935c-4f0e-ba8d-552f28bc4783', 'impact', 'p5.48xlarge RunInstances (denied)'),
    ('T1021.001', 'Remote Desktop Protocol', 'attack-pattern--eb062747-2193-45de-8fa2-e62549c37ddf', 'lateral-movement', 'RDP to WS-ADMIN'),
    ('T1059.001', 'PowerShell', 'attack-pattern--970a3432-3237-47ad-bcca-7d8cbb217736', 'execution', 'powershell -EncodedCommand'),
    ('T1071.001', 'Web Protocols', 'attack-pattern--df8b2a25-8bdf-4856-953c-a04372b1c161', 'command-and-control', f'HTTPS to {C2_DOMAIN}'),
    ('T1136.001', 'Local Account', 'attack-pattern--635cbe30-392d-4e27-978e-66774357c762', 'persistence', 'backup-admin created'),
    ('T1098', 'Account Manipulation', 'attack-pattern--a10641f4-87b4-45a3-a906-92a149cb2c27', 'persistence', 'backup-admin added to Administrators'),
    ('T1547.001', 'Registry Run Keys / Startup Folder', 'attack-pattern--9efb1ea7-c37b-4595-9640-b7680cd84279', 'persistence', 'Run key set'),
    ('T1685.005', 'Clear Windows Event Logs', 'attack-pattern--75b9a4d2-d4e2-4ca1-9aab-1badd9e05fd0', 'defense-impairment', 'Security log cleared (1102)'),
]


STIX_SCO_NAMESPACE = uuid.UUID('00abedb4-aa42-466c-9c01-fed23315a9b7')


def sid(kind, name):
    """Deterministic UUIDv4-form id for SDOs/SROs (the version bits are set on a UUIDv5 digest)."""
    return f'{kind}--{uuid.UUID(bytes=uuid.uuid5(NAMESPACE, kind + ":" + name).bytes, version=4)}'


def sco_id(kind, value):
    """STIX 2.1 SCO id: UUIDv5 over the canonical JSON of the id contributing properties."""
    return f'{kind}--{uuid.uuid5(STIX_SCO_NAMESPACE, json.dumps({"value": value}, separators=(",", ":"), sort_keys=True))}'


def common(kind, name):
    return {'type': kind, 'spec_version': '2.1', 'id': sid(kind, name), 'created': CREATED, 'modified': CREATED, 'created_by_ref': IDENTITY,
            'object_marking_refs': [TLP_CLEAR]}


IDENTITY = sid('identity', 'test_files')


def stix_bundle():
    objects = [{'type': 'identity', 'spec_version': '2.1', 'id': IDENTITY, 'created': CREATED, 'modified': CREATED, 'name': 'test_files',
                'identity_class': 'organization', 'contact_information': 'security@test-files.example', 'object_marking_refs': [TLP_CLEAR]}]
    intrusion_set = common('intrusion-set', 'TF-1') | {'name': 'TF-1', 'description': 'Fictional actor of the test_files incident.',
                                                     'first_seen': iso(at(8, 10)), 'resource_level': 'individual', 'primary_motivation': 'personal-gain'}
    campaign = common('campaign', 'countryinfo') | {'name': 'countryinfo compromise 2026-12-17', 'first_seen': iso(at(8, 10)), 'last_seen': iso(at(8, 35, 20)),
                                                   'objective': 'Steal cloud credentials and run GPU instances'}
    infrastructure = common('infrastructure', 'c2') | {'name': 'TF-1 command and control', 'infrastructure_types': ['command-and-control'],
                                                      'first_seen': iso(at(8, 12, 6))}
    tool = common('tool', 'sqlmap') | {'name': 'sqlmap', 'tool_types': ['vulnerability-scanning'], 'tool_version': '1.9'}
    ip = {'type': 'ipv4-addr', 'spec_version': '2.1', 'id': sco_id('ipv4-addr', ATTACKER), 'value': ATTACKER}
    domain = {'type': 'domain-name', 'spec_version': '2.1', 'id': sco_id('domain-name', C2_DOMAIN), 'value': C2_DOMAIN, 'resolves_to_refs': [ip['id']]}
    indicators = [
        ('attacker address', f"[ipv4-addr:value = '{ATTACKER}']", 'malicious-activity'),
        ('C2 domain', f"[domain-name:value = '{C2_DOMAIN}']", 'malicious-activity'),
        ('reverse shell', f"[network-traffic:dst_ref.type = 'ipv4-addr' AND network-traffic:dst_ref.value = '{ATTACKER}' AND network-traffic:dst_port = 4444]",
         'malicious-activity'),
        ('command injection', "[url:value MATCHES '/ping\\\\?host=.*;sh']", 'attribution'),
        ('Log4Shell probe', "[network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' MATCHES '\\\\$\\\\{jndi:']", 'anomalous-activity'),
        ('leaked AWS key', f"[user-account:account_login = '{AWS_KEY}']", 'compromised'),
    ]
    indicator_objects = [common('indicator', name) | {'name': name, 'description': f'{name} seen in the cloud_native/log incident', 'indicator_types': [kind],
                                                       'pattern': pattern, 'pattern_type': 'stix', 'valid_from': iso(at(8, 10))}
                         for name, pattern, kind in indicators]
    patterns = [{'type': 'attack-pattern', 'spec_version': '2.1', 'id': stix_id, 'created': '2017-05-31T21:30:00.000Z', 'modified': CREATED,
                 'name': name, 'external_references': [{'source_name': 'mitre-attack', 'external_id': tid,
                                                        'url': f'https://attack.mitre.org/techniques/{tid.replace(".", "/")}/'}],
                 'kill_chain_phases': [{'kill_chain_name': 'mitre-attack', 'phase_name': tactic}]} for tid, name, stix_id, tactic, _ in TECHNIQUES]
    relationships = [common('relationship', f'{source}-{kind}-{target}') | {'relationship_type': kind, 'source_ref': source, 'target_ref': target}
                     for source, kind, target in [(campaign['id'], 'attributed-to', intrusion_set['id']), (intrusion_set['id'], 'uses', tool['id']),
                                                  (intrusion_set['id'], 'uses', infrastructure['id']), (infrastructure['id'], 'consists-of', ip['id']),
                                                  (infrastructure['id'], 'consists-of', domain['id']),
                                                  *[(i['id'], 'indicates', campaign['id']) for i in indicator_objects],
                                                  *[(campaign['id'], 'uses', p['id']) for p in patterns]]]
    observed = common('observed-data', 'shell') | {'first_observed': iso(at(8, 12, 6)), 'last_observed': iso(at(8, 12, 6)), 'number_observed': 1,
                                                  'object_refs': [ip['id']]}
    sighting = common('sighting', 'attacker address') | {'sighting_of_ref': indicator_objects[0]['id'], 'first_seen': iso(at(8, 10)),
                                                        'last_seen': iso(at(8, 35, 20)), 'count': 23, 'observed_data_refs': [observed['id']],
                                                        'where_sighted_refs': [IDENTITY]}
    action = common('course-of-action', 'rotate') | {'name': 'Rotate countryinfo-db and the AWS key, remove default SA token automount',
                                                    'description': 'Revoke the leaked credentials and stop mounting service account tokens.'}
    mitigates = common('relationship', 'rotate-mitigates') | {'relationship_type': 'mitigates', 'source_ref': action['id'], 'target_ref': patterns[4]['id']}
    body = [intrusion_set, campaign, infrastructure, tool, ip, domain, *indicator_objects, *patterns, *relationships, observed, sighting, action, mitigates]
    report = common('report', 'incident') | {'name': 'test_files incident 2026-12-17', 'report_types': ['campaign', 'attack-pattern'],
                                            'published': CREATED, 'description': 'Command injection in countryinfo, token theft, cloud key misuse, RDP.',
                                            'object_refs': [o['id'] for o in body]}
    objects += [*body, report]
    return {'type': 'bundle', 'id': sid('bundle', 'incident'), 'objects': objects}


def misp_event(bundle):
    def uid(name):
        return str(uuid.uuid5(NAMESPACE, 'misp:' + name))
    attributes = [
        ('ip-dst|port', 'Network activity', f'{ATTACKER}|4444', True, 'reverse shell'),
        ('ip-src', 'Network activity', ATTACKER, True, 'scanner and RDP source'),
        ('domain', 'Network activity', C2_DOMAIN, True, 'C2'),
        ('url', 'Network activity', f'https://{C2_DOMAIN}/hook', True, 'GitHub webhook target (denied)'),
        ('user-agent', 'Network activity', 'sqlmap/1.9#stable (https://sqlmap.org)', False, 'scanner'),
        ('text', 'Payload delivery', LOG4SHELL, False, 'Log4Shell probe in User-Agent'),
        ('text', 'Payload delivery', INJECTION, False, 'command injection payload'),
        ('text', 'Artifacts dropped', AWS_KEY, False, 'leaked AWS access key id (AWS documentation example)'),
        ('target-user', 'Targeting data', 'countryinfo', False, 'reused credentials'),
        ('target-machine', 'Targeting data', 'WS-ADMIN', False, 'RDP target'),
    ]
    tags = [{'name': 'tlp:clear'}, *[{'name': f'misp-galaxy:mitre-attack-pattern="{name} - {tid}"'} for tid, name, *_ in TECHNIQUES]]
    event = {'Event': {
        'uuid': uid('event'), 'info': 'test_files incident 2026-12-17: countryinfo command injection, token theft, cloud key misuse',
        'date': '2026-12-17', 'timestamp': EPOCH, 'publish_timestamp': EPOCH, 'published': True, 'threat_level_id': '2',
        'analysis': '2', 'distribution': '1', 'Orgc': {'name': 'test_files', 'uuid': uid('org')}, 'Tag': tags,
        'Attribute': [{'uuid': uid(f'attr:{i}'), 'type': kind, 'category': category, 'value': value, 'to_ids': ids, 'comment': comment,
                       'timestamp': EPOCH, 'distribution': '5'} for i, (kind, category, value, ids, comment) in enumerate(attributes)],
        'Object': [{'uuid': uid('object:ip-port'), 'name': 'ip-port', 'meta-category': 'network', 'template_uuid': '9f8cea74-16fe-4968-a2b4-026676949ac6',
                    'template_version': '9', 'timestamp': EPOCH, 'distribution': '5',
                    'Attribute': [{'uuid': uid('object:ip'), 'object_relation': 'ip-dst', 'type': 'ip-dst', 'category': 'Network activity', 'value': ATTACKER,
                                   'to_ids': True, 'timestamp': EPOCH},
                                  {'uuid': uid('object:port'), 'object_relation': 'dst-port', 'type': 'port', 'category': 'Network activity',
                                   'value': '4444', 'to_ids': False, 'timestamp': EPOCH}]}],
        'EventReport': [{'uuid': uid('report'), 'name': 'STIX 2.1 report id', 'content': next(o['id'] for o in bundle['objects'] if o['type'] == 'report'),
                         'distribution': '5', 'timestamp': EPOCH}],
    }}
    return event


def openioc():
    ns = 'http://openioc.org/schemas/OpenIOC_1.1'
    ElementTree.register_namespace('', ns)
    ioc = ElementTree.Element(f'{{{ns}}}OpenIOC', {'id': str(uuid.uuid5(NAMESPACE, 'openioc')), 'last-modified': CREATED[:19], 'published-date': CREATED[:19]})
    metadata = ElementTree.SubElement(ioc, f'{{{ns}}}metadata')
    for tag, text in (('short_description', 'test_files incident 2026-12-17'), ('description', 'Indicators of the countryinfo compromise (fictional).'),
                      ('authored_by', 'test_files'), ('authored_date', CREATED[:19])):
        ElementTree.SubElement(metadata, f'{{{ns}}}{tag}').text = text
    ElementTree.SubElement(metadata, f'{{{ns}}}links')
    criteria = ElementTree.SubElement(ioc, f'{{{ns}}}criteria')
    top = ElementTree.SubElement(criteria, f'{{{ns}}}Indicator', {'id': str(uuid.uuid5(NAMESPACE, 'ioc:or')), 'operator': 'OR'})
    items = [('PortItem', 'PortItem/remoteIP', 'IP', ATTACKER), ('DnsEntryItem', 'DnsEntryItem/RecordName', 'string', C2_DOMAIN),
             ('UrlHistoryItem', 'UrlHistoryItem/URL', 'string', f'https://{C2_DOMAIN}/hook'),
             ('ProcessItem', 'ProcessItem/arguments', 'string', f'/dev/tcp/{ATTACKER}/4444'),
             ('FileItem', 'FileItem/FullPath', 'string', '/var/run/secrets/kubernetes.io/serviceaccount/token'),
             ('RegistryItem', 'RegistryItem/KeyPath', 'string', 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run'),
             ('EventLogItem', 'EventLogItem/EID', 'int', '1102')]
    for i, (document, search, kind, value) in enumerate(items):
        condition = 'contains' if kind == 'string' and '/' in value and document != 'DnsEntryItem' else 'is'
        item = ElementTree.SubElement(top, f'{{{ns}}}IndicatorItem', {'id': str(uuid.uuid5(NAMESPACE, f'ioc:{i}')), 'condition': condition})
        ElementTree.SubElement(item, f'{{{ns}}}Context', {'document': document, 'search': search, 'type': 'mir'})
        ElementTree.SubElement(item, f'{{{ns}}}Content', {'type': kind}).text = value
    both = ElementTree.SubElement(top, f'{{{ns}}}Indicator', {'id': str(uuid.uuid5(NAMESPACE, 'ioc:and')), 'operator': 'AND'})
    for i, (search, value) in enumerate((('ProcessItem/name', 'sh'), ('ProcessItem/parentname', 'nginx'))):
        item = ElementTree.SubElement(both, f'{{{ns}}}IndicatorItem', {'id': str(uuid.uuid5(NAMESPACE, f'ioc:and:{i}')), 'condition': 'is'})
        ElementTree.SubElement(item, f'{{{ns}}}Context', {'document': 'ProcessItem', 'search': search, 'type': 'mir'})
        ElementTree.SubElement(item, f'{{{ns}}}Content', {'type': 'string'}).text = value
    ElementTree.indent(ioc)
    return '<?xml version="1.0" encoding="utf-8"?>\n' + ElementTree.tostring(ioc, encoding='unicode') + '\n'


def navigator_layer():
    return {'name': 'test_files incident 2026-12-17', 'versions': {'attack': ATTACK_VERSION, 'navigator': '5.3.2', 'layer': '4.5'}, 'domain': 'enterprise-attack',
            'description': 'Techniques seen in the cloud_native/log incident; score = order of first use.',
            'sorting': 0, 'layout': {'layout': 'side', 'showID': True, 'showName': True}, 'hideDisabled': False,
            'techniques': [{'techniqueID': tid, 'tactic': tactic, 'score': n + 1, 'color': '', 'comment': comment, 'enabled': True,
                            'metadata': [{'name': 'first seen', 'value': first}], 'showSubtechniques': '.' in tid}
                           for n, ((tid, _, _, tactic, comment), first) in enumerate(zip(TECHNIQUES, FIRST_SEEN))],
            'gradient': {'colors': ['#ffe766ff', '#ff6666ff'], 'minValue': 1, 'maxValue': len(TECHNIQUES)},
            'legendItems': [{'label': 'Kubernetes and cloud', 'color': '#ff6666'}], 'metadata': [{'name': 'source', 'value': 'cloud_native/log'}],
            'showTacticRowBackground': False, 'selectTechniquesAcrossTactics': True, 'selectSubtechniquesWithParent': False}


FIRST_SEEN = [iso(t) for t in (at(8, 10), at(8, 12, 5), at(8, 12, 6), at(8, 12, 6), at(8, 13, 1), at(8, 15, 2), at(8, 15, 9), at(8, 15, 40), at(8, 21),
                               at(8, 22, 30), at(8, 25, 20), at(8, 26), at(8, 26, 2), at(8, 27), at(8, 27, 5), at(8, 26, 40), at(8, 30))]


def taxii(bundle):
    api = 'https://taxii.test-files.example/api1/'
    collection = str(uuid.uuid5(NAMESPACE, 'taxii:collection'))
    objects = bundle['objects']
    return {
        'discovery.json': {'title': 'test_files TAXII', 'description': 'Fictional TAXII 2.1 server', 'contact': 'security@test-files.example',
                           'default': api, 'api_roots': [api]},
        'api_root.json': {'title': 'test_files incidents', 'versions': ['application/taxii+json;version=2.1'], 'max_content_length': 10485760},
        'collections.json': {'collections': [{'id': collection, 'title': 'Incidents', 'can_read': True, 'can_write': False,
                                              'media_types': ['application/stix+json;version=2.1']}]},
        'collection_objects_page1.json': {'more': True, 'next': '2', 'objects': objects[:20]},
        'collection_objects_page2.json': {'more': False, 'objects': objects[20:]},
        'manifest.json': {'more': False, 'objects': [{'id': o['id'], 'date_added': CREATED, 'version': o.get('modified', CREATED),
                                                      'media_type': 'application/stix+json;version=2.1'} for o in objects]},
        'status.json': {'id': str(uuid.uuid5(NAMESPACE, 'taxii:status')), 'status': 'complete', 'request_timestamp': CREATED, 'total_count': 2,
                        'success_count': 1, 'failure_count': 1, 'pending_count': 0,
                        'successes': [{'id': objects[1]['id'], 'version': CREATED}],
                        'failures': [{'id': 'indicator--00000000-0000-4000-8000-000000000000', 'version': CREATED, 'message': 'pattern does not parse'}]},
        'error.json': {'title': 'Unauthorized', 'description': 'collection is not readable with this token', 'http_status': '403'},
    }


def write_json(name, data):
    (out / name).parent.mkdir(parents=True, exist_ok=True)
    (out / name).write_text(json.dumps(data, indent=1, ensure_ascii=False) + '\n')


def main():
    bundle = stix_bundle()
    write_json('incident_stix21_bundle.json', bundle)
    event = misp_event(bundle)
    write_json('incident_misp_event.json', event)
    (out / 'incident_openioc_1.1.ioc').write_text(openioc())
    write_json('incident_attack_navigator_layer.json', navigator_layer())
    for name, data in taxii(bundle).items():
        write_json(f'taxii21/{name}', data)
    stix_text = (out / 'incident_stix21_bundle.json').read_text()
    validations = {mode: validate_string(stix_text, ValidationOptions(strict=strict)) for mode, strict in (('default', False), ('strict', True))}
    parsed = stix2.parse((out / 'incident_stix21_bundle.json').read_text(), allow_custom=False)
    misp = MISPEvent()
    misp.load(json.loads((out / 'incident_misp_event.json').read_text()))
    ElementTree.parse(out / 'incident_openioc_1.1.ioc')
    expected = {
        **{f'stix2-validator ({mode})': {'valid': result.is_valid, 'errors': sorted({str(e).split(': ', 1)[1] for e in result.errors}),
                                         'warnings': sorted({str(w).split(': ', 1)[1] for w in result.warnings})} for mode, result in validations.items()},
        'stix2 parse': {'objects': len(parsed.objects), 'types': sorted({o.type for o in parsed.objects})},
        'pymisp load': {'attributes': len(misp.attributes), 'objects': len(misp.objects), 'tags': len(misp.tags)},
        'attack': {'version': ATTACK_VERSION, 'techniques': [tid for tid, *_ in TECHNIQUES],
                   'note': 'Clear Windows Event Logs is T1685.005 (Defense Impairment) in 20.x; T1070.001 is revoked'},
    }
    write_json('expected.json', expected)
    print(json.dumps(expected, indent=1))


if __name__ == '__main__':
    main()
