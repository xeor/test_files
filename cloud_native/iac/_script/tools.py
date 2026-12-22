#!/usr/bin/env python3
# Runs in _script/Containerfile: _script/container.sh cloud_native/iac
# Writes terraform/*/plan.json, pulumi/random/ (preview, stack), cdk/cdk.out/, provision/butane/*.ign, host/selinux/*.pp, host/ssh/ssh_audit_*.json,
# host/scap/ (SSG XCCDF TestResult and OVAL results with the secure and the insecure host config installed), scanner_report/ (checkov), expected.json.
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path

import jsonschema
import yaml

root = Path.cwd()
expected = {}
VARIANTS = ('secure', 'insecure')
FAKE_VPC = 'vpc-0123456789abcdef0'
PULUMI_PASSPHRASE = 'test-files'
SSG = Path('/usr/share/xml/scap/ssg/content/ssg-fedora-ds.xml')
SSG_RULES = ('sshd_disable_root_login', 'sshd_disable_empty_passwords', 'sshd_set_max_auth_tries', 'sshd_disable_x11_forwarding', 'sshd_disable_rhosts',
             'disable_host_auth', 'sshd_do_not_permit_user_env', 'sshd_enable_strictmodes', 'sshd_set_loglevel_verbose', 'sshd_disable_tcp_forwarding',
             'sshd_set_keepalive', 'sshd_set_idle_timeout', 'sudo_require_authentication', 'sudo_remove_nopasswd', 'sudo_remove_no_authenticate',
             'sudo_add_use_pty', 'sudo_add_logfile', 'sudo_require_reauthentication', 'no_empty_passwords', 'use_pam_wheel_for_su',
             'selinux_state', 'selinux_policytype')
XCCDF = 'http://checklists.nist.gov/xccdf/1.2'
TOFU_OVERRIDE = '''provider "aws" {
  access_key                  = "AKIAIOSFODNN7EXAMPLE"
  secret_key                  = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
}
'''
TOFU_BACKEND_OVERRIDE = 'terraform {\n  backend "local" {}\n}\n'


def run(*command, cwd=None, env=None):
    result = subprocess.run(command, cwd=cwd, env=None if env is None else {**os.environ, **env}, capture_output=True, text=True)
    return result.returncode, result.stdout, result.stderr


def tail(text, lines=8):
    text = text.replace(f'{root}/', '')
    return [line.rstrip()[:300] for line in text.strip().splitlines() if line.strip()][-lines:]


def outcome(code, out, err, lines=8):
    return {'exit code': code, 'output': tail(f'{out}\n{err}', lines)}


def write_json(path, data):
    Path(path).write_text(json.dumps(data, indent=1, ensure_ascii=False) + '\n')


def rel(path):
    return str(Path(path).relative_to(root))


def first_line(*command):
    code, out, err = run(*command)
    return (out or err).strip().splitlines()[0] if code == 0 else f'exit {code}: {err.strip()[:200]}'


def check_terraform():
    section = {}
    for directory in sorted(path for path in (root / 'terraform').iterdir() if path.is_dir()):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / directory.name
            shutil.copytree(directory, work, ignore=shutil.ignore_patterns('plan.json', '.terraform*', 'out'))
            source = (directory / 'main.tf').read_text()
            if 'provider "aws"' in source:
                (work / 'zz_override.tf').write_text(TOFU_OVERRIDE + (TOFU_BACKEND_OVERRIDE if 'backend "' in source else ''))
            variables = ['-var', f'vpc_id={FAKE_VPC}'] if 'variable "vpc_id"' in source else []
            entry = {'override': 'fake static credentials, skip_* checks, local backend' if 'provider "aws"' in source else None,
                     'variables': variables[1::2]}
            code, out, err = run('tofu', 'init', '-input=false', '-no-color', cwd=work)
            entry['init'] = {'exit code': code} if code == 0 else outcome(code, out, err)
            if code == 0:
                code, out, err = run('tofu', 'plan', '-input=false', '-no-color', '-refresh=false', '-lock=false', '-out=tfplan', *variables, cwd=work)
                entry['plan'] = {'exit code': code, 'summary': re.findall(r'^(?:Plan:|No changes).*', out, re.M),
                                 'warnings': sorted(set(re.findall(r'^Warning: (.*)', out + err, re.M)))} if code == 0 else outcome(code, out, err)
            if code == 0:
                code, out, err = run('tofu', 'show', '-json', '-no-color', 'tfplan', cwd=work)
                if code == 0:
                    plan = json.loads(out.replace(str(work), '.'))
                    write_json(directory / 'plan.json', plan)
                    entry['plan.json'] = {change['address']: change['change']['actions'] for change in plan.get('resource_changes', [])}
                else:
                    entry['show'] = outcome(code, out, err)
        section[rel(directory)] = entry
    expected['opentofu'] = section


def check_pulumi():
    project = root / 'pulumi/random'
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / 'random'
        state = Path(tmp) / 'state'
        state.mkdir()
        shutil.copytree(project, work, ignore=shutil.ignore_patterns('*.json', 'Pulumi.dev.yaml'))
        env = {'PULUMI_BACKEND_URL': f'file://{state}', 'PULUMI_CONFIG_PASSPHRASE': PULUMI_PASSPHRASE}
        entry = {'backend': 'file:// (local)', 'passphrase': PULUMI_PASSPHRASE}
        steps = [('stack init', ['stack', 'init', 'dev']), ('preview', ['preview', '--json']), ('up', ['up', '--yes', '--skip-preview']),
                 ('stack export', ['stack', 'export']), ('stack output', ['stack', 'output', '--json'])]
        outputs = {}
        for name, arguments in steps:
            code, out, err = run('pulumi', *arguments, '--non-interactive', cwd=work, env=env)
            outputs[name] = out
            entry[name] = outcome(code, out, err, 4)
            if code != 0:
                break
        else:
            write_json(project / 'preview.json', json.loads(outputs['preview']))
            write_json(project / 'stack_export.json', json.loads(outputs['stack export']))
            shutil.copy(work / 'Pulumi.dev.yaml', project / 'Pulumi.dev.yaml')
            entry['stack output'] = json.loads(outputs['stack output'])
            entry['preview'] = sorted(f"{step['op']} {step['urn'].rsplit('::', 2)[-2]} {step['urn'].rsplit('::', 1)[-1]}" for step in json.loads(outputs['preview']).get('steps', []))
    expected['pulumi'] = entry


def check_cdk():
    out_dir = root / 'cdk/cdk.out'
    if out_dir.exists():
        shutil.rmtree(out_dir)
    code, out, err = run('cdk', 'synth', '--no-notices', '--no-version-reporting', '--quiet', '--output', 'cdk.out', cwd=root / 'cdk')
    entry = outcome(code, out, err)
    if code == 0:
        entry['files'] = sorted(rel(path) for path in out_dir.rglob('*') if path.is_file())
        entry['resources'] = {path.name: sorted({resource['Type'] for resource in json.loads(path.read_text())['Resources'].values()})
                              for path in sorted(out_dir.glob('*.template.json'))}
    expected['cdk'] = entry


def check_packer():
    section = {}
    for directory in sorted(path for path in (root / 'packer').iterdir() if path.is_dir()):
        code, out, err = run('packer', 'validate', '.', cwd=directory)
        section[rel(directory)] = outcome(code, out, err)
    expected['packer validate'] = section


def check_provision():
    section = {}
    for path in sorted((root / 'provision/cloud_init').glob('*.yaml')) + sorted((root / 'provision/autoinstall').glob('*.yaml')):
        code, out, err = run('cloud-init', 'schema', '--config-file', str(path))
        section.setdefault('cloud-init schema', {})[rel(path)] = outcome(code, out, err, 6)

    butane_dir = root / 'provision/butane'
    for variant in VARIANTS:
        source = butane_dir / f'{variant}.bu'
        files_dir = ['--files-dir', '../../host/systemd']
        code, out, err = run('butane', '--strict', '--pretty', *files_dir, source.name, cwd=butane_dir)
        entry = {'butane --strict': outcome(code, '', err, 6)}
        if code != 0:
            code, out, err = run('butane', '--pretty', *files_dir, source.name, cwd=butane_dir)
            entry['butane'] = outcome(code, '', err, 6)
        if code == 0:
            ignition = butane_dir / f'{variant}.ign'
            ignition.write_text(out)
            code, out, err = run('ignition-validate', str(ignition))
            entry['ignition-validate'] = outcome(code, out, err, 6)
        section.setdefault('butane', {})[rel(source)] = entry

    for path in sorted((root / 'provision/kickstart').glob('*.ks')):
        code, out, err = run('ksvalidator', str(path))
        section.setdefault('ksvalidator', {})[rel(path)] = outcome(code, out, err, 8)

    schema = json.loads(Path('/opt/autoinstall-schema.json').read_text())
    validator = jsonschema.validators.validator_for(schema)(schema)
    for path in sorted((root / 'provision/autoinstall').glob('*.yaml')):
        document = yaml.safe_load(path.read_text())['autoinstall']
        errors = sorted(f'{"/".join(map(str, error.absolute_path)) or "(root)"}: {error.message}' for error in validator.iter_errors(document))
        section.setdefault('autoinstall schema (subiquity)', {})[rel(path)] = {'valid': not errors, 'errors': errors}

    for path in sorted((root / 'provision/vagrant').glob('*/Vagrantfile')):
        code, out, err = run('ruby', '-c', str(path))
        section.setdefault('ruby -c', {})[rel(path)] = outcome(code, out, err, 2)
    section['nixos'] = 'not evaluated: needs nixpkgs'
    expected['provision'] = section


def check_systemd():
    section = {}
    for path in sorted((root / 'host/systemd').iterdir()):
        entry = {}
        code, out, err = run('systemd-analyze', 'verify', '--man=no', str(path))
        entry['verify'] = outcome(code, out, err, 6)
        if path.suffix == '.service':
            code, out, err = run('systemd-analyze', 'security', '--offline=yes', '--no-pager', str(path))
            entry['security'] = {'exit code': code, 'overall': tail(out, 1), 'failed': len(re.findall('^✗', out, re.M))}
        section[rel(path)] = entry
    expected['systemd-analyze'] = section


def sshd_effective(config):
    code, out, err = run('/usr/sbin/sshd', '-T', '-f', str(config), '-C', 'user=ops,host=client.test-files.example,addr=192.0.2.10')
    if code != 0:
        return outcome(code, out, err)
    keys = ('permitrootlogin', 'passwordauthentication', 'permitemptypasswords', 'kexalgorithms', 'ciphers', 'macs', 'hostkeyalgorithms', 'maxauthtries')
    values = {key.lower(): value for key, value in (line.split(' ', 1) for line in out.splitlines() if ' ' in line)}
    return {key: values.get(key) for key in keys}


def ssh_audit(config, variant):
    sshd = subprocess.Popen(['/usr/sbin/sshd', '-D', '-e', '-f', str(config), '-p', '2222', '-o', 'ListenAddress=127.0.0.1'],
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    try:
        for _ in range(50):
            try:
                socket.create_connection(('127.0.0.1', 2222), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.2)
        code, out, err = run('ssh-audit', '-j', '-p', '2222', '127.0.0.1')
    finally:
        sshd.terminate()
        sshd_log = sshd.communicate(timeout=10)[1]
    if not out.strip().startswith('{'):
        return {**outcome(code, out, err), 'sshd': tail(sshd_log, 6)}
    report = json.loads(out)
    write_json(root / f'host/ssh/ssh_audit_{variant}.json', report)
    recommendations = report.get('recommendations', {})
    return {'exit code': code, 'recommendations': {level: sorted(f'{action} {kind}: {", ".join(item["name"] for item in items)}'
                                                                 for action, kinds in actions.items() for kind, items in kinds.items())
                                                   for level, actions in recommendations.items()}}


def check_ssh():
    run('ssh-keygen', '-A')
    section = {}
    for variant in VARIANTS:
        config = root / f'host/ssh/sshd_config_{variant}'
        code, out, err = run('/usr/sbin/sshd', '-t', '-f', str(config))
        section[rel(config)] = {'sshd -t': outcome(code, out, err, 6), 'sshd -T': sshd_effective(config), 'ssh-audit': ssh_audit(config, variant)}
    expected['sshd'] = section


def check_sudoers_pam():
    sudoers = {}
    for variant in VARIANTS:
        path = root / f'host/sudoers/sudoers_{variant}'
        code, out, err = run('visudo', '-c', '-s', '-f', str(path))
        sudoers[rel(path)] = outcome(code, out, err, 4)
    expected['visudo -c -s'] = sudoers
    pam = {}
    for path in sorted((root / 'host/pam').iterdir()):
        modules = sorted({match for match in re.findall(r'\b(pam_\w+\.so)\b', path.read_text())})
        pam[rel(path)] = {module: Path('/usr/lib64/security', module).exists() for module in modules}
    expected['pam modules installed'] = pam


def check_selinux():
    section = {}
    selinux = root / 'host/selinux'
    for module in sorted(path.stem for path in selinux.glob('*.te')):
        with tempfile.TemporaryDirectory() as tmp:
            for suffix in ('.te', '.fc', '.if'):
                if (selinux / f'{module}{suffix}').exists():
                    shutil.copy(selinux / f'{module}{suffix}', tmp)
            code, out, err = run('make', '-f', '/usr/share/selinux/devel/Makefile', f'{module}.pp', cwd=tmp)
            entry = {'make': outcome(code, out, err, 4)}
            if code == 0:
                shutil.copy(Path(tmp) / f'{module}.pp', selinux / f'{module}.pp')
        section[f'host/selinux/{module}.te'] = entry
    for path in sorted(selinux.glob('*.pp')) + sorted(selinux.glob('*.cil')):
        code, out, err = run('semodule', '-n', '-i', str(path))
        section.setdefault('semodule -n -i', {})[rel(path)] = outcome(code, out, err, 4)
    expected['selinux'] = section


def host_root(variant, base):
    # A copy of /etc, the RPM database and the files /etc links into /usr/lib (os-release, fedora-release) with the variant installed: oscap evaluates it offline (OSCAP_PROBE_ROOT), where SSG's
    # "machine" platform holds; in the container itself /run/.containerenv makes most rules notapplicable
    shutil.copytree('/etc', base / 'etc', symlinks=True)
    shutil.copytree('/usr/lib/sysimage/rpm', base / 'usr/lib/sysimage/rpm')
    shutil.copytree('/usr/lib/rpm', base / 'usr/lib/rpm', symlinks=True)
    for path in Path('/usr/lib').iterdir():
        if path.is_file():
            shutil.copy(path, base / 'usr/lib' / path.name, follow_symlinks=False)
    shutil.copy(root / f'host/ssh/sshd_config_{variant}', base / 'etc/ssh/sshd_config')
    shutil.copy(root / f'host/sudoers/sudoers_{variant}', base / 'etc/sudoers')
    os.chmod(base / 'etc/sudoers', 0o440)
    shutil.copy(root / f'host/pam/sshd_{variant}', base / 'etc/pam.d/sshd')
    shutil.copy(root / f'host/pam/su_{variant}', base / 'etc/pam.d/su')
    (base / 'etc/selinux/config').write_text(f'SELINUX={"enforcing" if variant == "secure" else "disabled"}\nSELINUXTYPE=targeted\n')


def tailoring(rules):
    selects = '\n'.join(f'    <xccdf:select idref="xccdf_org.ssgproject.content_rule_{rule}" selected="true"/>' for rule in rules)
    return f'''<?xml version="1.0" encoding="UTF-8"?>
<xccdf:Tailoring xmlns:xccdf="{XCCDF}" id="xccdf_example.test-files_tailoring_countryinfo">
  <xccdf:benchmark href="{SSG}"/>
  <xccdf:version time="2026-12-22T00:00:00">1</xccdf:version>
  <xccdf:Profile id="xccdf_example.test-files_profile_countryinfo">
    <xccdf:title>countryinfo host config</xccdf:title>
{selects}
  </xccdf:Profile>
</xccdf:Tailoring>
'''


def test_result_only(results_path, target):
    ET.register_namespace('xccdf', XCCDF)
    test_result = ET.parse(results_path).getroot().find(f'{{{XCCDF}}}TestResult')
    for rule_result in test_result.findall(f'{{{XCCDF}}}rule-result'):
        if rule_result.findtext(f'{{{XCCDF}}}result') == 'notselected':
            test_result.remove(rule_result)
    ET.ElementTree(test_result).write(target, encoding='UTF-8', xml_declaration=True)
    return {rule_result.get('idref').removeprefix('xccdf_org.ssgproject.content_rule_'): rule_result.findtext(f'{{{XCCDF}}}result')
            for rule_result in test_result.findall(f'{{{XCCDF}}}rule-result')}


def check_scap():
    scap = root / 'host/scap'
    datastream = SSG.read_text()
    rules = [rule for rule in SSG_RULES if f'xccdf_org.ssgproject.content_rule_{rule}"' in datastream]
    (scap / 'tailoring.xml').write_text(tailoring(rules))
    oval = scap / 'countryinfo_oval.xml'
    code, out, err = run('oscap', 'oval', 'validate', str(oval))
    section = {'datastream': str(SSG), 'rules missing from the datastream': sorted(set(SSG_RULES) - set(rules)),
               'oscap oval validate': outcome(code, out, err, 4),
               'evaluated': 'offline, OSCAP_PROBE_ROOT = copy of /etc, /usr/lib/os-release etc. and the RPM database with the variant installed'}
    for variant in VARIANTS:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / 'root'
            host_root(variant, base)
            probe_root = {'OSCAP_PROBE_ROOT': str(base)}
            results = Path(tmp) / 'results.xml'
            rule_args = [argument for rule in rules for argument in ('--rule', f'xccdf_org.ssgproject.content_rule_{rule}')]
            code, out, err = run('oscap', 'xccdf', 'eval', '--tailoring-file', str(scap / 'tailoring.xml'),
                                 '--profile', 'xccdf_example.test-files_profile_countryinfo', *rule_args, '--results', str(results), str(SSG), env=probe_root)
            entry = {'oscap xccdf eval': {'exit code': code, 'errors': tail(err, 6)}}
            if results.exists():
                entry['rule results'] = test_result_only(results, scap / f'{variant}_xccdf_testresult.xml')
            oval_results = scap / f'{variant}_oval_results.xml'
            code, out, err = run('oscap', 'oval', 'eval', '--results', str(oval_results), str(oval), env=probe_root)
            entry['oscap oval eval'] = {'exit code': code, 'definitions': dict(re.findall(r'Definition (oval:\S+): (\w+)', out)), 'errors': tail(err, 4)}
        section[variant] = entry
    section['notes'] = {
        'secure sshd_disable_x11_forwarding fail': "SSG also reads Fedora's /etc/ssh/sshd_config.d/50-redhat.conf (X11Forwarding yes); sshd_config_secure has no Include, so sshd does not",
        'secure no_empty_passwords fail': "nullok in Fedora's default system-auth/password-auth, which neither variant replaces",
    }
    expected['openscap'] = section


def checkov_summary(report):
    reports = report if isinstance(report, list) else [report]
    summary = {}
    for item in reports:
        failed = sorted({f'{check["file_path"].lstrip("/")}: {check["check_id"]}' for check in item['results'].get('failed_checks', [])})
        summary[item['check_type']] = {'passed': item['summary']['passed'], 'failed': item['summary']['failed'], 'failed checks': failed}
    return summary


def check_checkov():
    out_dir = root / 'scanner_report'
    out_dir.mkdir(exist_ok=True)
    common = ['--skip-download', '--quiet', '--compact', '--output', 'json']
    runs = {'checkov.json': ['-d', '.', '--skip-path', '_script', '--skip-path', 'scanner_report', '--skip-path', r'plan\.json$', '--skip-path', 'expected\\.json$'],
            'checkov_plan.json': ['--framework', 'terraform_plan', *[argument for path in sorted(root.glob('terraform/*/plan.json')) for argument in ('-f', rel(path))]]}
    section = {}
    for name, arguments in runs.items():
        code, out, err = run('checkov', *arguments, *common)
        if not out.strip().startswith(('{', '[')):
            section[name] = outcome(code, out, err)
            continue
        report = json.loads(out)
        write_json(out_dir / name, report)
        section[name] = {'exit code': code, 'results': checkov_summary(report)}
    expected['checkov'] = section


def versions():
    code, out, err = run('rpm', '-q', '--qf', '%{NAME} %{VERSION}\n', 'butane', 'cloud-init', 'ignition-validate', 'openscap-scanner', 'openssh-server',
                         'pykickstart', 'scap-security-guide', 'selinux-policy-devel', 'sudo', 'systemd', 'python3-jsonschema')
    packages = dict(line.split(' ', 1) for line in out.splitlines())
    return {**packages, 'tofu': first_line('tofu', 'version'), 'packer': first_line('packer', 'version'), 'pulumi': first_line('pulumi', 'version'),
            'cdk': first_line('cdk', '--version'), 'ruby': first_line('ruby', '--version'),
            **{package: first_line('/opt/venv/bin/python', '-c', f'import importlib.metadata; print(importlib.metadata.version("{package}"))')
               for package in ('checkov', 'ssh-audit')}}


def main():
    for step in (check_terraform, check_pulumi, check_cdk, check_packer, check_provision, check_systemd, check_ssh, check_sudoers_pam, check_selinux,
                 check_scap, check_checkov):
        step()
        write_json(root / 'expected.json', expected)
        print(f'{step.__name__}: done', flush=True)
    expected['versions'] = versions()
    write_json(root / 'expected.json', expected)


if __name__ == '__main__':
    main()
