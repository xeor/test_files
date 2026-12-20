#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["pycef"]
# ///
# The incident (incident.TIMELINE and incident.requests) in SIEM and web formats, written to siem/:
# Apache vhost_combined, CEF (syslog-wrapped, with = | \ and newline escaping), LEEF 1.0 (tab) and 2.0 (caret delimiter), GELF 1.1 (JSON lines and one
# zlib-compressed message), logfmt, ECS 8 (NDJSON), OCSF 1.4 (HTTP Activity, Process Activity, File System Activity, API Activity).
# CEF lines are re-parsed with pycef; the others with the checks below.
import json
import zlib
from datetime import timezone
from importlib.metadata import version

import pycef

from incident import ATTACKER, INJECTION, NODE, POD, TIMELINE, iso, out, requests

siem = out / 'siem'
VENDOR, PRODUCT, VERSION = 'Test Files', 'countryinfo-sensor', '1.0'
ECS_VERSION, OCSF_VERSION = '8.17.0', '1.4.0'


def epoch_ms(t):
    return int(t.timestamp() * 1000)


def apache():
    lines = []
    for t, ip, method, path, status, size, agent in requests:
        agent = agent.replace('\\', '\\\\').replace('"', '\\"')
        lines.append(f'countryinfo.test-files.example:443 {ip} - - [{t.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "{method} {path} HTTP/1.1" {status} '
                     f'{size or "-"} "-" "{agent}"')
    return lines


def cef_header(value):
    return str(value).replace('\\', '\\\\').replace('|', '\\|')


def cef_value(value):
    return str(value).replace('\\', '\\\\').replace('=', '\\=').replace('\r', '\\r').replace('\n', '\\n')


def extension(event):
    fields = {'rt': epoch_ms(event['t']), 'src': event['src'], 'act': event['action'], 'outcome': event['outcome'], 'cat': event['category']}
    if event['dst'][0].isdigit():
        fields['dst'] = event['dst']
    else:
        fields['dhost'] = event['dst']
    detail = event['detail']
    for key, cef_key in (('path', 'request'), ('user_agent', 'requestClientApplication'), ('query', 'cs1'), ('process', 'sproc'), ('file', 'fname'),
                         ('user', 'suser'), ('pod', 'cs2'), ('access_key', 'cs3')):
        if key in detail:
            fields[cef_key] = detail[key]
    labels = {'cs1': 'query', 'cs2': 'pod', 'cs3': 'accessKeyId'}
    fields |= {f'{key}Label': label for key, label in labels.items() if key in fields}
    return fields


def cef():
    lines = []
    for event in TIMELINE:
        header = '|'.join(cef_header(v) for v in ('CEF:0', VENDOR, PRODUCT, VERSION, event['id'], event['name'], event['severity']))
        body = ' '.join(f'{key}={cef_value(value)}' for key, value in extension(event).items())
        lines.append(f'<134>{event["t"].strftime("%b %d %H:%M:%S")} {NODE} {header}|{body}')
    lines.append(f'<134>{TIMELINE[0]["t"].strftime("%b %d %H:%M:%S")} {NODE} CEF:0|{VENDOR}|{PRODUCT}|{VERSION}|escape-test|Pipe \\| and backslash \\\\ in '
                 f'header|3|msg=line one\\nline two equals\\=sign backslash\\\\ end cs1Label=raw cs1=a|b')
    for line in lines[:-1]:
        parsed = pycef.parse(line)
        if not parsed or parsed.get('DeviceEventClassID') not in {e['id'] for e in TIMELINE}:
            raise ValueError(f'pycef could not parse: {line}')
    return lines


def cef_differential(lines):
    """pycef's view of the two lines with escapes, next to what the CEF spec says they contain."""
    injection = next(line for line in lines if '|cmd-injection|' in line)
    return {'cmd-injection cs1 (query)': {'spec': 'host=' + INJECTION, 'pycef': pycef.parse(injection).get('query')},
            'escape-test line': {'spec': {'Name': 'Pipe | and backslash \\ in header', 'msg': 'line one\nline two equals=sign backslash\\ end', 'raw': 'a|b'},
                                 'pycef': pycef.parse(lines[-1])}}


def leef(version):
    lines = []
    for event in TIMELINE:
        fields = {'devTime': event['t'].strftime('%b %d %Y %H:%M:%S.%f')[:-3] + ' UTC', 'devTimeFormat': 'MMM dd yyyy HH:mm:ss.SSS z',
                  'src': event['src'], 'sev': event['severity'], 'cat': event['category'], 'action': event['action'], 'outcome': event['outcome']}
        if event['dst'][0].isdigit():
            fields['dst'] = event['dst']
        fields |= {('usrName' if key == 'user' else key): value for key, value in event['detail'].items()}
        if version == '1.0':
            lines.append(f'LEEF:1.0|{VENDOR}|{PRODUCT}|{VERSION}|{event["id"]}|' + '\t'.join(f'{k}={v}' for k, v in fields.items()))
        else:
            lines.append(f'LEEF:2.0|{VENDOR}|{PRODUCT}|{VERSION}|{event["id"]}|^|' + '^'.join(f'{k}={v}' for k, v in fields.items()))
    for line in lines:
        parse_leef(line)
    return lines


def parse_leef(line):
    parts = line.split('|', 6 if line.startswith('LEEF:2.0') else 5)
    delimiter = '\t' if parts[0] == 'LEEF:1.0' else parts[5]
    attributes = parts[-1]
    pairs = dict(item.split('=', 1) for item in attributes.split(delimiter))
    if 'devTime' not in pairs or 'src' not in pairs:
        raise ValueError(f'LEEF attributes missing: {line}')
    return pairs


SYSLOG_LEVEL = {range(0, 4): 6, range(4, 7): 4, range(7, 9): 3, range(9, 11): 2}


def gelf():
    messages = []
    for event in TIMELINE:
        level = next(level for severities, level in SYSLOG_LEVEL.items() if event['severity'] in severities)
        message = {'version': '1.1', 'host': NODE, 'short_message': event['name'], 'timestamp': round(event['t'].timestamp(), 3), 'level': level,
                   '_event_id': event['id'], '_src_ip': event['src'], '_action': event['action'], '_outcome': str(event['outcome'])}
        message |= {f'_{key}': value for key, value in event['detail'].items()}
        if event['id'] == 'cmd-injection':
            message['full_message'] = f'GET /ping?{event["detail"]["query"]}\nfrom {ATTACKER}\nstatus 200'
        assert all(key == 'version' or key in ('host', 'short_message', 'full_message', 'timestamp', 'level') or (key.startswith('_') and key != '_id')
                   for key in message), message
        messages.append(message)
    return messages


def logfmt_value(value):
    text = str(value)
    if text and all(c not in text for c in ' ="\\') and text.isprintable():
        return text
    return '"' + text.replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n') + '"'


def logfmt():
    lines = []
    for event in TIMELINE:
        fields = {'time': iso(event['t']), 'level': 'error' if event['severity'] >= 7 else 'warn' if event['severity'] >= 4 else 'info',
                  'msg': event['name'], 'event': event['id'], 'src': event['src'], 'action': event['action'], 'outcome': event['outcome']} | event['detail']
        lines.append(' '.join(f'{key}={logfmt_value(value)}' for key, value in fields.items()))
    return lines


ECS_CATEGORY = {'web': (['web', 'network'], ['access']), 'process': (['process'], ['start']), 'file': (['file'], ['access']),
                'k8s_api': (['iam', 'configuration'], ['info']), 'cloud_api': (['iam'], ['info'])}


def ecs():
    documents = []
    for event in TIMELINE:
        category, kind = ECS_CATEGORY[event['category']]
        outcome = 'failure' if str(event['outcome']).isdigit() and int(event['outcome']) >= 400 or event['outcome'] == 'UnauthorizedOperation' else 'success'
        document = {'@timestamp': iso(event['t']), 'ecs': {'version': ECS_VERSION}, 'message': event['name'],
                    'event': {'kind': 'alert' if event['severity'] >= 7 else 'event', 'category': category, 'type': kind, 'action': event['id'],
                              'outcome': outcome, 'severity': event['severity'], 'dataset': 'test_files.incident'},
                    'source': {'ip': event['src']}, 'host': {'name': NODE}}
        if event['dst'][0].isdigit():
            document['destination'] = {'ip': event['dst']}
        detail = event['detail']
        if event['category'] == 'web':
            document |= {'http': {'request': {'method': event['action']}, 'response': {'status_code': event['outcome']}},
                         'url': {'path': detail['path'], **({'query': detail['query']} if 'query' in detail else {})},
                         'user_agent': {'original': detail['user_agent']}}
        if 'process' in detail:
            document['process'] = {'command_line': detail['process'], **({'parent': {'name': detail['parent']}} if 'parent' in detail else {})}
        if 'file' in detail:
            document['file'] = {'path': detail['file']}
        if 'user' in detail:
            document['user'] = {'name': detail['user']}
        if 'pod' in detail:
            document['orchestrator'] = {'type': 'kubernetes', 'namespace': 'test-files', 'resource': {'type': 'pod', 'name': detail['pod']}}
        if 'access_key' in detail:
            document['cloud'] = {'provider': 'aws', 'region': 'eu-north-1', 'account': {'id': '123456789012'}}
        documents.append(document)
    return documents


OCSF_CLASS = {'web': (4002, 'HTTP Activity', 4), 'process': (1007, 'Process Activity', 1), 'file': (1001, 'File System Activity', 1),
              'k8s_api': (6003, 'API Activity', 6), 'cloud_api': (6003, 'API Activity', 6)}


def ocsf():
    events = []
    for event in TIMELINE:
        class_uid, class_name, category_uid = OCSF_CLASS[event['category']]
        activity_id = {'web': 3 if event['action'] == 'GET' else 0, 'process': 1, 'file': 2,
                       'k8s_api': {'get': 2, 'list': 2, 'create': 1, 'delete': 4}.get(event['action'], 99), 'cloud_api': 2 if event['action'].startswith('Get') else 1}[
            event['category']]
        status_id = 2 if str(event['outcome']).isdigit() and int(event['outcome']) >= 400 or event['outcome'] == 'UnauthorizedOperation' else 1
        record = {'class_uid': class_uid, 'class_name': class_name, 'category_uid': category_uid, 'activity_id': activity_id,
                  'type_uid': class_uid * 100 + activity_id, 'severity_id': min(6, max(1, event['severity'] // 2)), 'status_id': status_id,
                  'time': epoch_ms(event['t']), 'message': event['name'],
                  'metadata': {'version': OCSF_VERSION, 'product': {'name': PRODUCT, 'vendor_name': VENDOR}, 'uid': f'{event["id"]}-{epoch_ms(event["t"])}'},
                  'src_endpoint': {'ip': event['src']}}
        detail = event['detail']
        if event['category'] == 'web':
            record |= {'http_request': {'http_method': event['action'], 'url': {'path': detail['path'], 'query_string': detail.get('query', '')},
                                        'user_agent': detail['user_agent']}, 'http_response': {'code': event['outcome']}, 'dst_endpoint': {'ip': event['dst']}}
        elif event['category'] == 'process':
            record |= {'process': {'cmd_line': detail['process'], 'parent_process': {'name': detail['parent']}, 'user': {'name': detail['user']}},
                       'actor': {'process': {'name': detail['parent']}}, 'device': {'hostname': NODE}}
        elif event['category'] == 'file':
            record |= {'file': {'path': detail['file'], 'name': detail['file'].rsplit('/', 1)[1], 'type_id': 1}, 'actor': {'process': {'cmd_line': detail['process']}},
                       'device': {'hostname': NODE}}
        else:
            record |= {'api': {'operation': event['action'], 'service': {'name': event['dst']}},
                       'actor': {'user': {'name': detail['user'], **({'credential_uid': detail['access_key']} if 'access_key' in detail else {})}}}
            if 'resource' in detail:
                record['resources'] = [{'type': detail['resource'], 'name': detail.get('name', ''), 'namespace': 'test-files'}]
        for required in ('class_uid', 'activity_id', 'type_uid', 'severity_id', 'time', 'metadata'):
            assert required in record
        events.append(record)
    return events


def write_lines(name, lines):
    (siem / name).write_text(''.join(line + '\n' for line in lines))


def write_jsonl(name, records):
    write_lines(name, [json.dumps(record, separators=(',', ':')) for record in records])


if __name__ == '__main__':
    siem.mkdir(exist_ok=True)
    assert all(e['t'].tzinfo == timezone.utc for e in TIMELINE)
    write_lines('apache_vhost_combined.log', apache())
    cef_lines = cef()
    write_lines('cef.log', cef_lines)
    write_lines('leef_1.0.log', leef('1.0'))
    write_lines('leef_2.0.log', leef('2.0'))
    messages = gelf()
    write_jsonl('gelf.jsonl', messages)
    (siem / 'gelf_zlib.bin').write_bytes(zlib.compress(json.dumps(messages[7], separators=(',', ':')).encode(), 9))  # one UDP payload, zlib
    assert json.loads(zlib.decompress((siem / 'gelf_zlib.bin').read_bytes()))['_event_id'] == 'cmd-injection'
    write_lines('logfmt.log', logfmt())
    write_jsonl('ecs.ndjson', ecs())
    write_jsonl('ocsf.jsonl', ocsf())
    expected = {'source': 'incident.TIMELINE (cloud_native/log/_script/incident.py), one record per event, pod ' + POD,
                'pycef ' + version('pycef'): cef_differential(cef_lines),
                'versions': {'ECS': ECS_VERSION, 'OCSF': OCSF_VERSION, 'GELF': '1.1'},
                'gelf_zlib.bin': 'one GELF message (cmd-injection) as a zlib-compressed UDP payload'}
    (siem / 'expected.json').write_text(json.dumps(expected, indent=1) + '\n')
    print('\n'.join(sorted(path.name for path in siem.iterdir())))
