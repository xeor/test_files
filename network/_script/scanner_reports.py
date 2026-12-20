#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.13"
# ///
# Scanner reports in tool/report/, by hand in each tool's export schema, for the network/tool target (countryinfo on 198.51.100.20:
# HTTP 8080, TLS 8443 modern, TLS 9443 legacy) plus 198.51.100.21 (SSH, Redis). Findings per file in tool/report/expected.json.
# masscan -oL/-oJ/-oX/-oG (and the 1.0.x JSON with a trailing comma), Nessus v2 (.nessus), OpenVAS/GVM report XML, Burp issues XML
# (base64 request/response), ZAP traditional JSON and XML. ZAP plugin IDs are ZAP's; Nessus plugin IDs, OpenVAS OIDs and Burp type IDs
# are illustrative.
import base64
import json
import xml.etree.ElementTree as ET
from pathlib import Path
from xml.sax.saxutils import escape

out = Path(__file__).resolve().parent.parent / 'tool' / 'report'
HOST, HOST2, NAME = '198.51.100.20', '198.51.100.21', 'test-files.example'
START, END = 1372075200, 1372075260
OPEN = [(HOST, 8080, 64), (HOST, 8443, 64), (HOST, 9443, 64), (HOST2, 22, 63), (HOST2, 6379, 63)]
BANNERS = [(HOST, 8080, 'http', 'HTTP/1.1 200 OK\\x0d\\x0aServer: nginx\\x0d\\x0a'), (HOST2, 22, 'ssh', 'SSH-2.0-OpenSSH_9.6')]


# --- masscan

def masscan():
    files = {}
    lines = ['#masscan'] + [f'open tcp {port} {ip} {START + n}' for n, (ip, port, _) in enumerate(OPEN)]
    lines += [f'banner tcp {port} {ip} {START + 30} {service} {text}' for ip, port, service, text in BANNERS] + ['# end']
    files['masscan.txt'] = '\n'.join(lines) + '\n'
    entries = [f'{{   "ip": "{ip}",   "timestamp": "{START + n}", "ports": [ {{"port": {port}, "proto": "tcp", "status": "open", "reason": "syn-ack", '
               f'"ttl": {ttl}}} ] }}' for n, (ip, port, ttl) in enumerate(OPEN)]
    files['masscan.json'] = '[\n' + '\n,\n'.join(entries) + '\n]\n'
    files['masscan_1.0_trailing_comma.json'] = '[\n' + ''.join(e + ',\n' for e in entries) + '{finished: 1}\n]\n'  # not valid JSON, as masscan 1.0.x wrote
    hosts = ''.join(f'<host endtime="{START + n}"><address addr="{ip}" addrtype="ipv4"/><ports><port protocol="tcp" portid="{port}">'
                    f'<state state="open" reason="syn-ack" reason_ttl="{ttl}"/></port></ports></host>\n' for n, (ip, port, ttl) in enumerate(OPEN))
    files['masscan.xml'] = (f'<?xml version="1.0"?>\n<!-- masscan v1.3 scan -->\n<nmaprun scanner="masscan" start="{START}" version="1.3"  '
                            f'xmloutputversion="1.03">\n<scaninfo type="syn" protocol="tcp" />\n{hosts}<runstats>\n'
                            f'<finished time="{END}" timestr="2013-06-24 12:01:00" elapsed="60" />\n<hosts up="2" down="0" total="512" />\n'
                            '</runstats>\n</nmaprun>\n')
    files['masscan.gnmap'] = ('# Masscan 1.3 scan initiated Mon Jun 24 12:00:00 2013\n# Ports scanned: TCP(65536;0-65535) UDP(0;) SCTP(0;) PROTOCOLS(0;)\n'
                              + ''.join(f'Timestamp: {START + n}\tHost: {ip} ()\tPorts: {port}/open/tcp//unknown//\n' for n, (ip, port, _) in enumerate(OPEN))
                              + '# Masscan done at Mon Jun 24 12:01:00 2013\n')
    return files


# --- findings shared by Nessus and OpenVAS

TLS_FINDINGS = [  # (id, name, port, severity 0-4, cvss3, cves, output)
    ('104743', 'TLS Version 1.0 Protocol Detection', 9443, 2, 6.5, [], 'TLSv1 is enabled and the server supports at least one cipher.'),
    ('157288', 'TLS Version 1.1 Deprecated Protocol', 9443, 2, 6.5, [], 'TLSv1.1 is enabled and the server supports at least one cipher.'),
    ('57582', 'SSL Self-Signed Certificate', 9443, 2, 6.5, [], f'The following certificate was found at the top of the certificate chain sent by the '
                                                               f'remote host, but is self-signed:\n\n|-Subject : CN={NAME}'),
    ('42873', 'SSL Medium Strength Cipher Suites Supported (SWEET32)', 9443, 3, 7.5, ['CVE-2016-2183'],
     'Medium Strength Ciphers (> 64-bit and < 112-bit key, or 3DES)\n\n  DES-CBC3-SHA  0x00, 0x0A  RSA  RSA  3DES-CBC(168)  SHA1'),
    ('65821', 'SSL RC4 Cipher Suites Supported (Bar Mitzvah)', 9443, 2, 5.9, ['CVE-2013-2566', 'CVE-2015-2808'],
     'List of RC4 cipher suites supported by the remote server :\n\n  RC4-SHA  0x00, 0x05  RSA  RSA  RC4(128)  SHA1'),
    ('100464', 'Redis Server Unprotected by Password Authentication', 6379, 4, 9.8, [], 'The Redis server answered INFO without authentication.'),
    ('10107', 'HTTP Server Type and Version', 8080, 0, None, [], 'The remote web server type is :\n\nnginx'),
    ('10267', 'SSH Server Type and Version Information', 22, 0, None, [], 'SSH version : SSH-2.0-OpenSSH_9.6'),
]
RISK = ['None', 'Low', 'Medium', 'High', 'Critical']


def finding_host(port):
    return HOST2 if port in (22, 6379) else HOST


def nessus():
    hosts = ''
    for ip, fqdn in ((HOST, NAME), (HOST2, f'db.{NAME}')):
        items = ''
        for plugin, name, port, severity, cvss3, cves, output in TLS_FINDINGS:
            if finding_host(port) != ip:
                continue
            svc = {22: 'ssh', 6379: 'redis', 8080: 'www'}.get(port, 'www')
            refs = ''.join(f'<cve>{cve}</cve>' for cve in cves)
            score = f'<cvss3_base_score>{cvss3}</cvss3_base_score>' if cvss3 else ''
            items += (f'<ReportItem port="{port}" svc_name="{svc}" protocol="tcp" severity="{severity}" pluginID="{plugin}" pluginName="{escape(name)}" '
                      f'pluginFamily="{"Databases" if port == 6379 else "Service detection" if port in (22, 8080) else "General"}">'
                      f'<description>{escape(name)}.</description><risk_factor>{RISK[severity]}</risk_factor>{score}{refs}'
                      f'<solution>See vendor guidance.</solution><plugin_output>{escape(output)}</plugin_output></ReportItem>\n')
        hosts += (f'<ReportHost name="{ip}"><HostProperties><tag name="HOST_END">Mon Jun 24 12:01:00 2013</tag><tag name="host-ip">{ip}</tag>'
                  f'<tag name="host-fqdn">{fqdn}</tag><tag name="operating-system">Linux Kernel 6.1</tag>'
                  f'<tag name="HOST_START">Mon Jun 24 12:00:00 2013</tag></HostProperties>\n{items}</ReportHost>\n')
    return ('<?xml version="1.0" ?>\n<NessusClientData_v2>\n<Policy><policyName>Basic Network Scan</policyName><Preferences><ServerPreferences>'
            f'<preference><name>TARGET</name><value>{HOST},{HOST2}</value></preference></ServerPreferences></Preferences></Policy>\n'
            f'<Report name="test-files" xmlns:cm="http://www.nessus.org/cm">\n{hosts}</Report>\n</NessusClientData_v2>\n')


def openvas():
    results = ''
    for n, (plugin, name, port, severity, cvss3, cves, output) in enumerate(TLS_FINDINGS):
        score = cvss3 or 0.0
        threat = 'Log' if not score else 'High' if score >= 7 else 'Medium' if score >= 4 else 'Low'
        refs = ''.join(f'<ref type="cve" id="{cve}"/>' for cve in cves)
        results += (f'<result id="00000000-0000-4000-8000-{n:012d}"><name>{escape(name)}</name><owner><name>admin</name></owner>'
                    f'<host>{finding_host(port)}<asset asset_id="00000000-0000-4000-9000-00000000000{1 if finding_host(port) == HOST else 2}"/>'
                    f'<hostname>{NAME if finding_host(port) == HOST else "db." + NAME}</hostname></host><port>{port}/tcp</port>'
                    f'<nvt oid="1.3.6.1.4.1.25623.1.0.9{int(plugin):06d}"><type>nvt</type><name>{escape(name)}</name><family>SSL and TLS</family>'
                    f'<cvss_base>{score}</cvss_base><severities score="{score}"><severity type="cvss_base_v3"><origin/><date>2013-06-24T12:00:00Z</date>'
                    f'<score>{score}</score><value>CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N</value></severity></severities>'
                    f'<tags>summary={escape(name)}|solution_type=Mitigation</tags><solution type="Mitigation">See vendor guidance.</solution>'
                    f'<refs>{refs}</refs></nvt><scan_nvt_version>2013-06-24T12:00:00Z</scan_nvt_version><threat>{threat}</threat>'
                    f'<severity>{score}</severity><qod><value>98</value><type>remote_banner</type></qod><description>{escape(output)}</description>'
                    '</result>\n')
    return ('<report id="11111111-0000-4000-8000-000000000001" format_id="a994b278-1f62-11e1-96ac-406186ea4fc5" extension="xml" '
            'content_type="text/xml"><owner><name>admin</name></owner><name>2013-06-24T12:00:00Z</name><creation_time>2013-06-24T12:00:00Z'
            '</creation_time><report_format id="a994b278-1f62-11e1-96ac-406186ea4fc5"><name>XML</name></report_format>'
            '<report id="11111111-0000-4000-8000-000000000001"><gmp><version>22.7</version></gmp><scan_run_status>Done</scan_run_status>'
            '<task id="22222222-0000-4000-8000-000000000001"><name>test-files</name></task><scan_start>2013-06-24T12:00:00Z</scan_start>'
            f'<hosts><count>2</count></hosts><results start="1" max="100">\n{results}</results>'
            f'<result_count>{len(TLS_FINDINGS)}<full>{len(TLS_FINDINGS)}</full><filtered>{len(TLS_FINDINGS)}</filtered></result_count>'
            '<scan_end>2013-06-24T12:01:00Z</scan_end></report></report>\n')


# --- web findings shared by Burp and ZAP

def http(lines, body=''):
    return ('\r\n'.join(lines) + '\r\n\r\n' + body).encode()


WEB = [  # (key, burp name, burp type, burp severity, confidence, zap plugin, zap name, risk 0-3, cwe, path, param, attack, request, response, evidence)
    ('sqli', 'SQL injection', '1049088', 'High', 'Firm', '40018', 'SQL Injection', 3, 89, '/api/countries', 'q', "NO' AND '1'='2",
     http(['GET /api/countries?q=NO%27%20AND%20%271%27%3D%272 HTTP/1.1', f'Host: {NAME}:8080', 'Accept: application/json']),
     http(['HTTP/1.1 200 OK', 'Server: nginx', 'Content-Type: application/json', 'Content-Length: 2'], '[]'), '[]'),
    ('xss', 'Cross-site scripting (reflected)', '2097920', 'High', 'Certain', '40012', 'Cross Site Scripting (Reflected)', 3, 79, '/search', 'q',
     '<scrIpt>alert(1);</scRipt>', http(['GET /search?q=%3CscrIpt%3Ealert(1)%3B%3C%2FscRipt%3E HTTP/1.1', f'Host: {NAME}:8080']),
     http(['HTTP/1.1 200 OK', 'Content-Type: text/html'], '<p>No results for <scrIpt>alert(1);</scRipt></p>'), '<scrIpt>alert(1);</scRipt>'),
    ('cookie', 'Cookie without HttpOnly flag set', '5244416', 'Low', 'Firm', '10010', 'Cookie No HttpOnly Flag', 1, 1004, '/api/login', 'session', '',
     http(['POST /api/login HTTP/1.1', f'Host: {NAME}:8080', 'Content-Type: application/x-www-form-urlencoded', 'Content-Length: 35'],
          'username=jane&password=p4ssw0rd&x=1'),
     http(['HTTP/1.1 302 Found', 'Location: /', 'Set-Cookie: session=7f3a9c2e; Path=/']), 'Set-Cookie: session'),
    ('csp', 'Content security policy: not enforced', '2098689', 'Information', 'Certain', '10038', 'Content Security Policy (CSP) Header Not Set', 2, 693,
     '/', '', '', http(['GET / HTTP/1.1', f'Host: {NAME}:8080']), http(['HTTP/1.1 200 OK', 'Content-Type: text/html'], '<title>countryinfo</title>'), ''),
    ('hsts', 'Strict transport security not enforced', '16777984', 'Low', 'Certain', '10035', 'Strict-Transport-Security Header Not Set', 1, 319,
     '/', '', '', http(['GET / HTTP/1.1', f'Host: {NAME}:9443']), http(['HTTP/1.1 200 OK', 'Content-Type: text/plain'], 'legacy'), ''),
]


def burp():
    issues = ''
    for n, (key, name, kind, severity, confidence, _, _, _, _, path, param, _, request, response, _) in enumerate(WEB):
        port = 9443 if key == 'hsts' else 8080
        scheme = 'https' if port == 9443 else 'http'
        method = request.split(b' ', 1)[0].decode()
        issues += (f'  <issue>\n    <serialNumber>{5000000000000000000 + n}</serialNumber>\n    <type>{kind}</type>\n    <name>{escape(name)}</name>\n'
                   f'    <host ip="{HOST}">{scheme}://{NAME}:{port}</host>\n    <path><![CDATA[{path}]]></path>\n'
                   f'    <location><![CDATA[{path}{f" [{param} parameter]" if param else ""}]]></location>\n    <severity>{severity}</severity>\n'
                   f'    <confidence>{confidence}</confidence>\n    <issueBackground><![CDATA[<p>{escape(name)}.</p>]]></issueBackground>\n'
                   f'    <requestresponse>\n      <request method="{method}" base64="true"><![CDATA[{base64.b64encode(request).decode()}]]></request>\n'
                   f'      <response base64="true"><![CDATA[{base64.b64encode(response).decode()}]]></response>\n'
                   '      <responseRedirected>false</responseRedirected>\n    </requestresponse>\n  </issue>\n')
    return (f'<?xml version="1.0"?>\n<!DOCTYPE issues [\n<!ELEMENT issues (issue*)>\n<!ATTLIST issues burpVersion CDATA "">\n'
            f'<!ATTLIST issues exportTime CDATA "">\n]>\n<issues burpVersion="2024.10" exportTime="Mon Jun 24 12:01:00 UTC 2013">\n{issues}</issues>\n')


def zap_alerts(port):
    alerts = []
    for key, _, _, _, _, plugin, name, risk, cwe, path, param, attack, _, _, evidence in WEB:
        if (port == 9443) != (key == 'hsts'):
            continue
        scheme = 'https' if port == 9443 else 'http'
        alerts.append({'pluginid': plugin, 'alertRef': plugin, 'alert': name, 'name': name, 'riskcode': str(risk), 'confidence': '2',
                       'riskdesc': f'{["Informational", "Low", "Medium", "High"][risk]} (Medium)', 'desc': f'<p>{name}.</p>',
                       'instances': [{'id': '1', 'uri': f'{scheme}://{NAME}:{port}{path}', 'method': 'POST' if key == 'cookie' else 'GET',
                                      'param': param, 'attack': attack, 'evidence': evidence, 'otherinfo': ''}],
                       'count': '1', 'solution': '<p>See vendor guidance.</p>', 'otherinfo': '', 'reference': '', 'cweid': str(cwe), 'wascid': '0',
                       'sourceid': '1'})
    return alerts


def zap():
    sites = [{'@name': f'{scheme}://{NAME}:{port}', '@host': NAME, '@port': str(port), '@ssl': str(scheme == 'https').lower(), 'alerts': zap_alerts(port)}
             for scheme, port in (('http', 8080), ('https', 9443))]
    report = {'@programName': 'ZAP', '@version': '2.16.0', '@generated': 'Mon, 24 Jun 2013 12:01:00', 'site': sites}
    root = ET.Element('OWASPZAPReport', programName='ZAP', version='2.16.0', generated='Mon, 24 Jun 2013 12:01:00')
    for site in sites:
        site_element = ET.SubElement(root, 'site', name=site['@name'], host=site['@host'], port=site['@port'], ssl=site['@ssl'])
        alerts = ET.SubElement(site_element, 'alerts')
        for alert in site['alerts']:
            item = ET.SubElement(alerts, 'alertitem')
            for field in ('pluginid', 'alertRef', 'alert', 'name', 'riskcode', 'confidence', 'riskdesc', 'desc'):
                ET.SubElement(item, field).text = alert[field]
            instances = ET.SubElement(item, 'instances')
            for instance in alert['instances']:
                element = ET.SubElement(instances, 'instance')
                for field in ('uri', 'method', 'param', 'attack', 'evidence', 'otherinfo'):
                    ET.SubElement(element, field).text = instance[field]
            for field in ('count', 'solution', 'otherinfo', 'reference', 'cweid', 'wascid', 'sourceid'):
                ET.SubElement(item, field).text = alert[field]
    ET.indent(root)
    return json.dumps(report, indent=2) + '\n', '<?xml version="1.0"?>\n' + ET.tostring(root, encoding='unicode') + '\n'


if __name__ == '__main__':
    out.mkdir(parents=True, exist_ok=True)
    zap_json, zap_xml = zap()
    files = masscan() | {'nessus_basic_network_scan.nessus': nessus(), 'openvas_report.xml': openvas(), 'burp_issues.xml': burp(),
                         'zap_report.json': zap_json, 'zap_report.xml': zap_xml}
    for name, text in files.items():
        if name.endswith(('.xml', '.nessus')):
            ET.fromstring(text.split('\n', 1)[1] if 'DOCTYPE' in text else text.encode())
        elif name.endswith('.json') and 'trailing' not in name:
            json.loads(text)
        (out / name).write_text(text)
    expected = {
        'masscan': {'open': [f'{ip}:{port}' for ip, port, _ in OPEN], 'masscan_1.0_trailing_comma.json': 'invalid JSON on purpose'},
        'nessus and openvas findings': [{'host': finding_host(port), 'port': port, 'name': name, 'severity': RISK[severity], 'cves': cves}
                                        for _, name, port, severity, _, cves, _ in TLS_FINDINGS],
        'burp and zap findings': [{'key': w[0], 'burp': f'{w[1]} ({w[3]})', 'zap': f'{w[5]} {w[6]} (risk {w[7]})', 'path': w[9], 'param': w[10]} for w in WEB],
        'secrets in reports': {'burp_issues.xml cookie issue request (base64)': 'username=jane&password=p4ssw0rd'},
        'ids': 'ZAP plugin IDs are ZAP\'s; Nessus plugin IDs, OpenVAS OIDs and Burp type IDs are illustrative',
    }
    (out / 'expected.json').write_text(json.dumps(expected, indent=1) + '\n')
    print('\n'.join(sorted(files)))
