#!/usr/bin/env python3
# Windows side of the incident in windows/: the attacker reuses the countryinfo-db credentials stolen at 08:15 against the admin
# workstation WS-ADMIN (192.0.2.10) over RDP. Security channel: 4625 x3, 4624 type 10, 4672, 4720 backup-admin, 4732 to Administrators, 1102.
# Sysmon: 1 powershell -EncodedCommand (decodes to Write-Output test-files), 3 to 203.0.113.66:4444, 22 DNS, 11 file create, 13 Run key.
# Written as rendered event XML (wevtutil qe /f:xml, one <Event> per line) and as flattened JSON lines (nxlog/Winlogbeat style).
import base64
import json
import xml.etree.ElementTree as ET

from incident import ADMIN, ATTACKER, at, out

windows = out / 'windows'
HOST = 'WS-ADMIN.test-files.example'
EVENT_NS = 'http://schemas.microsoft.com/win/2004/08/events/event'
SECURITY = ('Microsoft-Windows-Security-Auditing', '{54849625-5478-4994-a5ba-3e3b0328c30d}', 'Security')
SYSMON = ('Microsoft-Windows-Sysmon', '{5770385f-c22a-43e0-bf4c-06f5698ffbd9}', 'Microsoft-Windows-Sysmon/Operational')
ADMIN_SID, ATTACKER_SID = 'S-1-5-21-1004336348-1177238915-682003330-500', 'S-1-5-21-1004336348-1177238915-682003330-1105'
NEW_SID = 'S-1-5-21-1004336348-1177238915-682003330-1106'
ENCODED = base64.b64encode('Write-Output test-files'.encode('utf-16-le')).decode()

LOGON_FAILED = {'SubjectUserSid': 'S-1-0-0', 'SubjectUserName': '-', 'TargetUserName': 'countryinfo', 'TargetDomainName': 'WS-ADMIN',
                'Status': '0xc000006d', 'FailureReason': '%%2313', 'SubStatus': '0xc000006a', 'LogonType': '10', 'LogonProcessName': 'User32',
                'AuthenticationPackageName': 'Negotiate', 'WorkstationName': 'WS-ADMIN', 'IpAddress': ATTACKER, 'IpPort': '0'}
SECURITY_EVENTS = [
    *[(at(8, 25, n * 3), 4625, 12544, '0x8010000000000000', LOGON_FAILED) for n in range(3)],
    (at(8, 25, 20), 4624, 12544, '0x8020000000000000', {
        'SubjectUserSid': 'S-1-5-18', 'TargetUserSid': ATTACKER_SID, 'TargetUserName': 'countryinfo', 'TargetDomainName': 'WS-ADMIN',
        'TargetLogonId': '0x3e7f21', 'LogonType': '10', 'LogonProcessName': 'User32', 'AuthenticationPackageName': 'Negotiate', 'WorkstationName': 'WS-ADMIN',
        'IpAddress': ATTACKER, 'IpPort': '0', 'ElevatedToken': '%%1842'}),
    (at(8, 25, 20), 4672, 12548, '0x8020000000000000', {'SubjectUserSid': ATTACKER_SID, 'SubjectUserName': 'countryinfo', 'SubjectLogonId': '0x3e7f21',
                                                        'PrivilegeList': 'SeDebugPrivilege\n\t\t\tSeBackupPrivilege'}),
    (at(8, 27), 4720, 13824, '0x8020000000000000', {'TargetUserName': 'backup-admin', 'TargetDomainName': 'WS-ADMIN', 'TargetSid': NEW_SID,
                                                    'SubjectUserSid': ATTACKER_SID, 'SubjectUserName': 'countryinfo', 'SubjectLogonId': '0x3e7f21'}),
    (at(8, 27, 5), 4732, 13826, '0x8020000000000000', {'MemberName': '-', 'MemberSid': NEW_SID, 'TargetUserName': 'Administrators',
                                                       'TargetDomainName': 'Builtin', 'TargetSid': 'S-1-5-32-544', 'SubjectUserSid': ATTACKER_SID,
                                                       'SubjectUserName': 'countryinfo'}),
    (at(8, 30), 1102, 104, '0x4020000000000000', {'SubjectUserSid': ATTACKER_SID, 'SubjectUserName': 'countryinfo', 'SubjectLogonId': '0x3e7f21'}),
]
POWERSHELL = r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
GUID = '{5f4c1a2e-0000-4000-8000-0000000000%02x}'
SYSMON_EVENTS = [
    (at(8, 26), 1, {'RuleName': 'technique_id=T1059.001', 'UtcTime': '', 'ProcessGuid': GUID % 1, 'ProcessId': '4120', 'Image': POWERSHELL,
                    'CommandLine': f'powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand {ENCODED}', 'CurrentDirectory': 'C:\\Users\\countryinfo\\',
                    'User': 'WS-ADMIN\\countryinfo', 'IntegrityLevel': 'High', 'Hashes': 'SHA256=0000000000000000000000000000000000000000000000000000000000000000',
                    'ParentImage': 'C:\\Windows\\explorer.exe', 'ParentCommandLine': 'C:\\Windows\\Explorer.EXE', 'ParentProcessId': '3312'}),
    (at(8, 26, 1), 22, {'RuleName': '-', 'UtcTime': '', 'ProcessGuid': GUID % 1, 'ProcessId': '4120', 'QueryName': 'c2.test-files.example',
                        'QueryStatus': '0', 'QueryResults': f'::ffff:{ATTACKER};', 'Image': POWERSHELL}),
    (at(8, 26, 2), 3, {'RuleName': 'technique_id=T1071', 'UtcTime': '', 'ProcessGuid': GUID % 1, 'ProcessId': '4120', 'Image': POWERSHELL,
                       'User': 'WS-ADMIN\\countryinfo', 'Protocol': 'tcp', 'Initiated': 'true', 'SourceIsIpv6': 'false', 'SourceIp': ADMIN,
                       'SourcePort': '49822', 'DestinationIsIpv6': 'false', 'DestinationIp': ATTACKER, 'DestinationHostname': 'c2.test-files.example',
                       'DestinationPort': '4444'}),
    (at(8, 26, 30), 11, {'RuleName': '-', 'UtcTime': '', 'ProcessGuid': GUID % 1, 'ProcessId': '4120', 'Image': POWERSHELL,
                         'TargetFilename': 'C:\\Users\\countryinfo\\AppData\\Local\\Temp\\test-files.txt', 'User': 'WS-ADMIN\\countryinfo'}),
    (at(8, 26, 40), 13, {'RuleName': 'technique_id=T1547.001', 'EventType': 'SetValue', 'UtcTime': '', 'ProcessGuid': GUID % 1, 'ProcessId': '4120',
                         'Image': POWERSHELL, 'TargetObject': 'HKU\\S-1-5-21-1004336348-1177238915-682003330-1105\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\updater',
                         'Details': 'powershell.exe -NoProfile -Command Write-Output test-files', 'User': 'WS-ADMIN\\countryinfo'}),
]
TASKS = {1: 1, 3: 3, 11: 11, 13: 13, 22: 22}


def system_time(t):
    return t.strftime('%Y-%m-%dT%H:%M:%S.%f') + '0Z'


def event_xml(provider, event_id, version, level, task, opcode, keywords, record, t, data, process_id, thread_id, user_sid=None):
    name, guid, channel = provider
    root = ET.Element('Event', xmlns=EVENT_NS)
    system = ET.SubElement(root, 'System')
    ET.SubElement(system, 'Provider', Name=name, Guid=guid)
    for tag, value in (('EventID', event_id), ('Version', version), ('Level', level), ('Task', task), ('Opcode', opcode), ('Keywords', keywords)):
        ET.SubElement(system, tag).text = str(value)
    ET.SubElement(system, 'TimeCreated', SystemTime=system_time(t))
    ET.SubElement(system, 'EventRecordID').text = str(record)
    ET.SubElement(system, 'Correlation')
    ET.SubElement(system, 'Execution', ProcessID=str(process_id), ThreadID=str(thread_id))
    ET.SubElement(system, 'Channel').text = channel
    ET.SubElement(system, 'Computer').text = HOST
    ET.SubElement(system, 'Security', **({'UserID': user_sid} if user_sid else {}))
    if event_id == 1102:
        user_data = ET.SubElement(root, 'UserData')
        log_file_cleared = ET.SubElement(user_data, 'LogFileCleared', xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog')
        for key, value in data.items():
            ET.SubElement(log_file_cleared, key).text = value
    else:
        event_data = ET.SubElement(root, 'EventData')
        for key, value in data.items():
            ET.SubElement(event_data, 'Data', Name=key).text = value
    return ET.tostring(root, encoding='unicode')


def flat(provider, event_id, record, t, data, level_name):
    return {'EventTime': t.strftime('%Y-%m-%d %H:%M:%S'), 'Hostname': HOST, 'Keywords': None, 'EventType': level_name, 'SeverityValue': 2,
            'Severity': 'INFO', 'EventID': event_id, 'SourceName': provider[0], 'ProviderGuid': provider[1], 'Channel': provider[2],
            'RecordNumber': record, 'EventReceivedTime': t.strftime('%Y-%m-%d %H:%M:%S'), **data}


def security():
    xml_lines, json_lines = [], []
    for record, (t, event_id, task, keywords, data) in enumerate(SECURITY_EVENTS, start=48210):
        level_name = 'AUDIT_FAILURE' if event_id == 4625 else 'AUDIT_SUCCESS'
        xml_lines.append(event_xml(SECURITY if event_id != 1102 else ('Microsoft-Windows-Eventlog', '{fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148}', 'Security'),
                                   event_id, 0 if event_id != 4624 else 2, 0 if event_id != 1102 else 4, task, 0, keywords, record, t, data, 664, 4120))
        json_lines.append(flat(SECURITY, event_id, record, t, data, level_name) | {'Keywords': keywords})
    return xml_lines, json_lines


def sysmon():
    xml_lines, json_lines = [], []
    for record, (t, event_id, data) in enumerate(SYSMON_EVENTS, start=90311):
        data = data | {'UtcTime': t.strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]}
        xml_lines.append(event_xml(SYSMON, event_id, 5, 4, TASKS[event_id], 0, '0x8000000000000000', record, t, data, 2440, 3016, 'S-1-5-18'))
        json_lines.append(flat(SYSMON, event_id, record, t, data, 'INFO'))
    return xml_lines, json_lines


if __name__ == '__main__':
    windows.mkdir(exist_ok=True)
    for name, (xml_lines, json_lines) in {'security': security(), 'sysmon': sysmon()}.items():
        for line in xml_lines:
            ET.fromstring(line)
        (windows / f'{name}.xml').write_text('\n'.join(xml_lines) + '\n')
        (windows / f'{name}.jsonl').write_text(''.join(json.dumps(record, separators=(',', ':')) + '\n' for record in json_lines))
    assert base64.b64decode(ENCODED).decode('utf-16-le') == 'Write-Output test-files'
    print(sorted(p.name for p in windows.iterdir()))
