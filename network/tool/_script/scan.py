#!/usr/bin/env python3
# Real scanner output against a local nginx shaped like cloud_native/kubernetes/secure (countryinfo, HTTP 8080) plus two TLS vhosts:
# 8443 TLS 1.2/1.3 with crypto/certificate/chain, HSTS; 9443 TLS 1.0-1.2, SECLEVEL=0 ciphers, self-signed RSA, no HSTS.
# Writes nmap (-oA), testssl.sh JSON, sslyze JSON and expected.json (summaries + nft/iptables ruleset checks of network/config).
# Runs in network/tool/_script/Containerfile: CONTAINER_RUN_ARGS='--cap-add NET_ADMIN' _script/container.sh network/tool
import json
import re
import socket
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path

tool_dir = Path(__file__).resolve().parent.parent
repo = tool_dir.parent.parent
config_dir = tool_dir.parent / 'config'
chain = repo / 'crypto/certificate/chain'
self_signed = repo / 'crypto/certificate'
HOST = 'test-files.example'
ANSI = re.compile(r'\x1b\[[0-9;]*m')
PORTS = {'http': 8080, 'tls_modern': 8443, 'tls_legacy': 9443}

NGINX = f'''
pid {{work}}/nginx.pid;
error_log {{work}}/error.log;
events {{}}
http {{
    access_log off;
    client_body_temp_path {{work}};
    server {{
        listen 127.0.0.1:{PORTS['http']};
        server_name {HOST};
        location / {{ default_type text/html; return 200 '<html><head><title>countryinfo</title></head><body>NO</body></html>'; }}
    }}
    server {{
        listen 127.0.0.1:{PORTS['tls_modern']} ssl;
        http2 on;
        server_name {HOST};
        ssl_certificate {chain}/fullchain.pem;
        ssl_certificate_key {chain}/leaf_key.pem;
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_prefer_server_ciphers off;
        add_header Strict-Transport-Security "max-age=63072000" always;
        location / {{ default_type text/plain; return 200 'modern'; }}
    }}
    server {{
        listen 127.0.0.1:{PORTS['tls_legacy']} ssl;
        server_name {HOST};
        ssl_certificate {self_signed}/self_signed_rsa2048_cert.pem;
        ssl_certificate_key {self_signed}/self_signed_rsa2048_key.pem;
        ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
        ssl_ciphers ALL:@SECLEVEL=0;
        ssl_prefer_server_ciphers on;
        location / {{ default_type text/plain; return 200 'legacy'; }}
    }}
}}
'''


def run(*args, **kwargs):
    result = subprocess.run(args, capture_output=True, text=True, **kwargs)
    if result.returncode:
        raise RuntimeError(f'{" ".join(args)}: exit {result.returncode}\nstdout: {result.stdout[-2000:]}\nstderr: {result.stderr[-2000:]}')
    return result


def wait_for(port):
    deadline = time.monotonic() + 30
    while True:
        try:
            socket.create_connection(('127.0.0.1', port), timeout=1).close()
            return
        except ConnectionRefusedError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.2)


def start_nginx(work):
    hosts = Path('/etc/hosts')
    if HOST not in hosts.read_text():
        hosts.write_text(hosts.read_text() + f'127.0.0.1 {HOST}\n')
    conf = work / 'nginx.conf'
    conf.write_text(NGINX.replace('{work}', str(work)))
    run('nginx', '-t', '-c', str(conf))
    run('nginx', '-c', str(conf))
    for port in PORTS.values():
        wait_for(port)


def nmap():
    base = tool_dir / 'nmap_countryinfo'
    run('nmap', '-sT', '-Pn', '-n', '-sV', '-p', ','.join(map(str, PORTS.values())), '--script', 'ssl-cert,ssl-enum-ciphers,http-title,http-headers',
        '-oA', str(base), HOST)
    root = ET.parse(f'{base}.xml').getroot()
    ports = {}
    for port in root.iter('port'):
        service = port.find('service')
        scripts = {script.get('id') for script in port.iter('script')}
        ports[port.get('portid')] = {'state': port.find('state').get('state'), 'service': service.get('name') if service is not None else None,
                                    'tunnel': service.get('tunnel') if service is not None else None, 'scripts': sorted(scripts)}
    return {'files': [f'{base.name}.{ext}' for ext in ('xml', 'gnmap', 'nmap')], 'ports': ports}


def testssl(name, port):
    path = tool_dir / f'testssl_{name}.json'
    path.unlink(missing_ok=True)
    # exit status = number of findings, so no check=True
    result = subprocess.run(['testssl', '--quiet', '--color', '0', '--warnings', 'off', '--nodns', 'min', '--ip', '127.0.0.1', '--jsonfile-pretty', str(path),
                             f'{HOST}:{port}'], capture_output=True, text=True)
    if not path.exists() or result.returncode >= 242:
        raise RuntimeError(f'testssl {port} exit {result.returncode}: {result.stderr[-2000:]}')
    findings = json.loads(path.read_text())['scanResult'][0]
    severe = sorted({item['id'] for section in findings.values() if isinstance(section, list) for item in section
                     if isinstance(item, dict) and item.get('severity') in ('MEDIUM', 'HIGH', 'CRITICAL')})
    protocols = {item['id']: item['finding'] for item in findings.get('protocols', [])}
    return {'file': path.name, 'protocols': protocols, 'medium or worse': severe}


SSLYZE_COMMANDS = ['--certinfo', '--sslv2', '--sslv3', '--tlsv1', '--tlsv1_1', '--tlsv1_2', '--tlsv1_3', '--heartbleed', '--robot', '--openssl_ccs',
                   '--fallback', '--reneg', '--resum', '--compression', '--ems', '--supported_groups', '--http_headers']


SSLYZE_REQUIRED = ['certificate_info', 'ssl_2_0_cipher_suites', 'ssl_3_0_cipher_suites', 'tls_1_0_cipher_suites', 'tls_1_1_cipher_suites',
                   'tls_1_2_cipher_suites', 'tls_1_3_cipher_suites', 'heartbleed', 'robot', 'tls_fallback_scsv', 'session_renegotiation', 'http_headers']


def sslyze():
    path = tool_dir / 'sslyze.json'
    run('/opt/sslyze/bin/sslyze', '--tls_config', 'disable', *SSLYZE_COMMANDS, '--json_out', str(path), *[f'{HOST}:{port}' for port in (PORTS['tls_modern'], PORTS['tls_legacy'])])
    summary = {}
    for result in json.loads(path.read_text())['server_scan_results']:
        commands = result['scan_result'] or {}
        not_completed = {name: commands.get(name, {}).get('status') for name in SSLYZE_REQUIRED if commands.get(name, {}).get('status') != 'COMPLETED'}
        if not_completed:
            raise RuntimeError(f'sslyze {result["server_location"]["port"]}: not completed {not_completed}')
        accepted = {name: len(value['result']['accepted_cipher_suites']) for name, value in commands.items()
                    if name.endswith('_cipher_suites') and value.get('result')}
        summary[str(result['server_location']['port'])] = {'status': result['scan_status'], 'accepted cipher suites': accepted}
    return {'file': path.name, 'servers': summary}


def validate_rulesets():
    results = {}
    for path in sorted(config_dir.glob('nftables_*.nft')):
        run('nft', '-c', '-f', str(path))
        results[path.name] = 'nft -c -f: ok'
    for path in sorted(config_dir.glob('iptables_save_*.rules')):
        run('iptables-restore', '--test', stdin=path.open())
        results[path.name] = 'iptables-restore --test: ok'
    return results


def versions():
    return {'nginx': run('nginx', '-v').stderr.strip(), 'nmap': run('nmap', '--version').stdout.splitlines()[0],
            'testssl': next(ANSI.sub('', line).strip() for line in run('testssl', '--version').stdout.splitlines()
                            if 'testssl' in line and 'version' in line.lower()),
            'sslyze': run('/opt/sslyze/bin/pip', 'show', 'sslyze').stdout.split('Version: ')[1].split()[0],
            'nft': run('nft', '--version').stdout.strip(), 'iptables': run('iptables', '--version').stdout.strip()}


def main():
    work = Path(tempfile.mkdtemp())
    rulesets = validate_rulesets()
    start_nginx(work)
    try:
        expected = {'target': {'host': HOST, 'ports': PORTS}, 'versions': versions(), 'nmap': nmap(),
                    'testssl': {name: testssl(name, PORTS[name]) for name in ('tls_modern', 'tls_legacy')}, 'sslyze': sslyze(),
                    'config rulesets': rulesets}
    finally:
        run('nginx', '-s', 'stop', '-c', str(work / 'nginx.conf'))
    (tool_dir / 'expected.json').write_text(json.dumps(expected, indent=1, sort_keys=True) + '\n')
    print(json.dumps(expected, indent=1)[:4000])


if __name__ == '__main__':
    main()
