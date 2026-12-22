#!/usr/bin/env python3
# Runs in _script/Containerfile: _script/container.sh cloud_native/kubernetes (after python3 _script/objects.py)
# Writes: expected.json (kubeconform over the tree), removed_api/expected.json (pluto, kubeconform), yaml_differential/expected.json
# (PyYAML, ruamel.yaml, json, kubeconform), secret_management/ (kubeseal), etcd/ (snapshot), scanner_report/ (trivy, kubescape, Polaris, kube-bench).
import base64
import json
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import yaml
from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError as RuamelError

root = Path.cwd()
KUBERNETES = '1.38.0'
SCHEMAS = ['-schema-location', '/opt/schemas/{{.NormalizedKubernetesVersion}}-standalone{{.StrictSuffix}}/{{.ResourceKind}}{{.KindSuffix}}.json',
           '-schema-location', '/opt/crds/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json']
SKIP_KUBECONFORM = ('_script/', 'helm/countryinfo/templates/', 'yaml_differential/', 'admission/', 'scanner_report/', 'etcd/', 'expected.json',
                    'debug/ephemeralcontainers_patch.json')


def run(*command, stdin=None, cwd=None):
    result = subprocess.run(command, input=stdin, capture_output=True, text=True, cwd=cwd)
    return result.returncode, result.stdout, result.stderr


def tail(text, lines=8):
    return [line for line in text.strip().splitlines() if line.strip()][-lines:]


def write_json(path, data):
    (root / path).write_text(json.dumps(data, indent=1, ensure_ascii=False) + '\n')


def rel(path):
    return str(path.relative_to(root))


def kubeconform(paths):
    code, out, err = run('kubeconform', '-strict', '-verbose', '-kubernetes-version', KUBERNETES, *SCHEMAS, '-output', 'json', *map(str, paths))
    if not out.strip().startswith('{'):
        raise SystemExit(f'kubeconform gave no JSON (exit {code}):\n{out}\n{err}')
    results = {}
    for resource in json.loads(out)['resources']:
        key = rel(Path(resource['filename']).resolve()) if Path(resource['filename']).is_absolute() else resource['filename']
        entry = {'kind': resource.get('kind'), 'name': resource.get('name'), 'status': resource['status'].removeprefix('status')}
        if resource.get('msg'):
            entry['message'] = resource['msg'][:300]
        results.setdefault(key, []).append(entry)
    return results


def check_tree():
    files = sorted(path for path in root.rglob('*') if path.suffix in ('.yaml', '.yml', '.json') and not rel(path).startswith(SKIP_KUBECONFORM)
                   and path.name not in ('kustomization.yaml', 'kubeconfig.yaml', 'Chart.yaml', 'values.yaml') and 'expected' not in path.name)
    write_json('expected.json', {'kubeconform': {'kubernetes': KUBERNETES, 'strict': True, 'results': kubeconform([rel(path) for path in files])}})


def check_removed_api():
    code, out, err = run('pluto', 'detect-files', '-d', 'removed_api', '-o', 'json', '--target-versions', f'k8s=v{KUBERNETES}')
    if not out.strip().startswith('{'):
        raise SystemExit(f'pluto gave no JSON (exit {code}):\n{out}\n{err}')
    pluto = [{'file': rel(Path(item['filePath'])), 'kind': item['api']['kind'], 'version': item['api']['version'], 'deprecated in': item['api'].get('deprecated-in'),
              'removed in': item['api'].get('removed-in'), 'replacement': item['api'].get('replacement-api'), 'removed': item.get('removed'),
              'deprecated': item.get('deprecated')} for item in json.loads(out).get('items', [])]
    files = sorted(rel(path) for path in (root / 'removed_api').glob('*.yaml'))
    write_json('removed_api/expected.json', {'pluto': {'target': f'k8s=v{KUBERNETES}', 'exit code': code, 'items': sorted(pluto, key=lambda i: i['file'])},
                                             'kubeconform': kubeconform(files)})


def summarise(value, limit=400):
    text = json.dumps(value, default=str, ensure_ascii=False)
    return text if len(text) <= limit else text[:limit] + '...'


CONTAINERS = ['spec', 'template', 'spec', 'containers']
FOCUS = {'duplicate_key_image.yaml': CONTAINERS, 'duplicate_key_privileged.yaml': CONTAINERS, 'anchors_merge_keys.yaml': CONTAINERS,
         'duplicate_key_metadata_namespace.yaml': ['metadata'], 'yaml11_norway_problem.yaml': ['data']}


def focus(name, documents):
    value = documents if len(documents) > 1 else documents[0] if documents else None
    for key in FOCUS.get(name, []):
        value = value[key]
    return value


def parse_with(name, loader, text):
    try:
        documents = [doc for doc in loader(text) if doc is not None]
    except (yaml.YAMLError, RuamelError, ValueError) as error:
        return {'error': f'{type(error).__name__}: {" ".join(str(error).split())[:240]}'}
    if any('x8' in doc for doc in documents if isinstance(doc, dict)):
        payload = next(doc for doc in documents if 'x8' in doc)['data']['payload']
        return {'loaded': f'{len(documents)} document(s); aliases kept as shared references, payload is a list of {len(payload)} lists (not expanded)'}
    return {'documents': len(documents), '.'.join(FOCUS.get(name, [])) or 'value': summarise(focus(name, documents))}


def ruamel_loader(text):
    return list(YAML(typ='safe', pure=True).load_all(text))


def json_loader(text):
    duplicates = []

    def hook(items):
        keys = [key for key, _ in items]
        duplicates.extend(sorted({key for key in keys if keys.count(key) > 1}))
        return dict(items)
    parsed = json.loads(text, object_pairs_hook=hook)
    return [dict(parsed, **{'duplicate keys (object_pairs_hook)': duplicates})]


def check_yaml_differential():
    cases = json.loads((root / 'yaml_differential/cases.json').read_text())
    results = {}
    for name, note in cases.items():
        path = root / 'yaml_differential' / name
        text = path.read_text(encoding='utf-8-sig' if name == 'utf8_bom.yaml' else 'utf-8')
        loaders = {'json (Python)': json_loader} if name.endswith('.json') else {}
        loaders.update({'PyYAML safe_load_all (YAML 1.1)': lambda t: list(yaml.safe_load_all(t)), 'ruamel.yaml safe (YAML 1.2)': ruamel_loader})
        entry = {'note': note}
        for label, loader in loaders.items():
            entry[label] = parse_with(name, loader, path.read_text() if label.startswith('PyYAML') and name == 'utf8_bom.yaml' else text)
        entry['kubeconform (Go, sigs.k8s.io/yaml)'] = kubeconform([rel(path)]).get(rel(path), [{'status': 'no resource found'}])
        results[name] = entry
    write_json('yaml_differential/expected.json', results)


# ---------------------------------------------------------------- kubeseal

def check_sealed_secrets():
    folder = root / 'secret_management'
    key, cert = folder / 'sealed_secrets_controller_key.pem', folder / 'sealed_secrets_controller_cert.pem'
    if not key.exists():
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:4096', '-nodes', '-days', '36500', '-subj', '/O=sealed-secret/CN=sealed-secret',
                        '-keyout', str(key), '-out', str(cert)], check=True, capture_output=True)
    source = (folder / 'secret_to_seal.yaml').read_text()
    outputs = {}
    for name, scope in (('sealedsecret_strict.yaml', 'strict'), ('sealedsecret_namespace_wide.yaml', 'namespace-wide'),
                        ('sealedsecret_cluster_wide.yaml', 'cluster-wide')):
        code, out, err = run('kubeseal', '--cert', str(cert), '--scope', scope, '--format', 'yaml', stdin=source)
        if code:
            raise SystemExit(f'kubeseal --scope {scope} failed:\n{err}')
        out = out.removeprefix('---\n')
        (folder / name).write_text(f'# kubeseal --scope {scope} with sealed_secrets_controller_cert.pem (test key next to it)\n{out}')
        outputs[name] = out
    sealed = yaml.safe_load(outputs['sealedsecret_strict.yaml'])
    ciphertext = bytearray(base64.b64decode(sealed['spec']['encryptedData']['password']))
    ciphertext[len(ciphertext) // 2] ^= 0x01
    tampered = outputs['sealedsecret_strict.yaml'].replace(sealed['spec']['encryptedData']['password'], base64.b64encode(bytes(ciphertext)).decode())
    (folder / 'sealedsecret_tampered.yaml').write_text('# sealedsecret_strict.yaml with one bit flipped in the password ciphertext\n' + tampered)
    moved = outputs['sealedsecret_strict.yaml'].replace('namespace: test-files', 'namespace: kube-system')
    (folder / 'sealedsecret_strict_moved_namespace.yaml').write_text('# sealedsecret_strict.yaml moved to kube-system: the label no longer matches\n' + moved)
    results = {}
    for name in ('sealedsecret_strict.yaml', 'sealedsecret_namespace_wide.yaml', 'sealedsecret_cluster_wide.yaml', 'sealedsecret_tampered.yaml',
                 'sealedsecret_strict_moved_namespace.yaml'):
        code, out, err = run('kubeseal', '--recovery-unseal', '--recovery-private-key', str(key), '-o', 'yaml', stdin=(folder / name).read_text())
        if code:
            results[name] = {'unsealed': False, 'error': tail(err, 3)}
        else:
            secret = yaml.safe_load(out)
            results[name] = {'unsealed': True, 'namespace': secret['metadata'].get('namespace'),
                             'data': {k: base64.b64decode(v).decode() for k, v in secret.get('data', {}).items()}}
    write_json('secret_management/expected.json', {'kubeseal': run('kubeseal', '--version')[1].strip(), 'recovery-unseal': results})


# ---------------------------------------------------------------- etcd

def check_etcd():
    folder = root / 'etcd'
    folder.mkdir(exist_ok=True)
    secret = yaml.safe_load((root / 'config/secret.yaml').read_text().split('---')[0])
    secret['data'] = {**secret.get('data', {}), **{k: base64.b64encode(v.encode()).decode() for k, v in secret.pop('stringData').items()}}
    objects = {
        '/registry/namespaces/test-files': yaml.safe_load((root / 'namespace.yaml').read_text()),
        '/registry/secrets/test-files/countryinfo-db': secret,
        '/registry/pods/test-files/countryinfo-7d9f8b6c5d-x2k4p': json.loads((root / 'debug/pod_with_privileged_ephemeral_container.json').read_text()),
        '/registry/clusterrolebindings/test-files-default-cluster-admin': next(yaml.safe_load_all((root / 'insecure/rbac_cluster_admin.yaml').read_text())),
        '/registry/events/test-files/countryinfo-db.18f00000000000ff': json.loads((root / 'events/core_v1_eventlist.json').read_text())['items'][-1],
    }
    data = Path(tempfile.mkdtemp())
    etcd = subprocess.Popen(['etcd', '--data-dir', str(data / 'member'), '--listen-client-urls', 'http://127.0.0.1:2379',
                             '--advertise-client-urls', 'http://127.0.0.1:2379', '--listen-peer-urls', 'http://127.0.0.1:2380', '--name', 'test-files'],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            if run('etcdctl', 'endpoint', 'health')[0] == 0:
                break
            time.sleep(0.1)
        else:
            raise SystemExit('etcd did not become healthy')
        for key, value in objects.items():
            subprocess.run(['etcdctl', 'put', key], input=json.dumps(value, separators=(',', ':')), text=True, check=True, capture_output=True)
        snapshot = folder / 'snapshot.db'
        snapshot.unlink(missing_ok=True)
        subprocess.run(['etcdctl', 'snapshot', 'save', str(snapshot)], check=True, capture_output=True)
        keys = run('etcdctl', 'get', '/registry/', '--prefix', '--keys-only')[1].split()
    finally:
        etcd.terminate()
        etcd.wait()
        shutil.rmtree(data)
    status = json.loads(run('etcdutl', 'snapshot', 'status', str(folder / 'snapshot.db'), '-w', 'json')[1])
    restore = Path(tempfile.mkdtemp())
    code, _, err = run('etcdutl', 'snapshot', 'restore', str(folder / 'snapshot.db'), '--data-dir', str(restore / 'restored'))
    shutil.rmtree(restore)
    write_json('etcd/expected.json', {'etcd': run('etcd', '--version')[1].splitlines()[0], 'values': 'JSON (the API server writes protobuf with a k8s\\x00 prefix)',
                                      'keys': keys, 'snapshot status': {k: status[k] for k in ('revision', 'totalKey')},
                                      'restore': {'exit code': code, 'error': tail(err, 3) if code else None}})


# ---------------------------------------------------------------- scanners on insecure/

def check_scanners():
    folder = root / 'scanner_report'
    folder.mkdir(exist_ok=True)
    scans = {
        'trivy_config.json': ['trivy', 'config', '--skip-check-update', '--cache-dir', '/tmp/trivy', '--format', 'json', 'insecure'],
        'trivy_config.sarif': ['trivy', 'config', '--skip-check-update', '--cache-dir', '/tmp/trivy', '--format', 'sarif', 'insecure'],
        'kubescape_nsa_mitre.json': ['kubescape', 'scan', 'framework', 'nsa,mitre', 'insecure', '--use-artifacts-from', '/opt/kubescape', '--format', 'json',
                                     '--output', str(folder / 'kubescape_nsa_mitre.json')],
        'polaris_audit.json': ['polaris', 'audit', '--audit-path', 'insecure', '--format', 'json'],
        'kube_bench_node_cis-2.0.json': ['/opt/kube-bench/kube-bench', 'run', '--targets', 'node,policies', '--benchmark', 'cis-2.0', '--config-dir', '/opt/kube-bench/cfg',
                                         '--json'],
    }
    results = {}
    for name, command in scans.items():
        code, out, err = run(*command)
        if '--output' not in command and out.strip():
            (folder / name).write_text(out if out.endswith('\n') else out + '\n')
        written = (folder / name).exists() and (folder / name).stat().st_size > 0
        results[name] = {'command': ' '.join(command).replace(str(root) + '/', ''), 'exit code': code, 'written': written}
        if not written or code not in (0, 1):
            results[name]['stderr'] = tail(err)
    for report in folder.iterdir():
        report.chmod(0o644)
    def version(command):
        code, out, err = run(*command)
        lines = [line for line in (out + err).splitlines() if 'version' in line.lower()] or (out + err).splitlines()
        return lines[0].strip()
    results['versions'] = {tool: version(command) for tool, command in {
        'trivy': ['trivy', '--version'], 'kubescape': ['kubescape', 'version'], 'polaris': ['polaris', 'version'], 'kube-bench': ['/opt/kube-bench/kube-bench', 'version']}.items()}
    results['note'] = 'kube-bench ran in the generator container, not on a node: the node checks report what a missing kubelet looks like'
    write_json('scanner_report/expected.json', results)


def main():
    steps = [check_sealed_secrets, check_tree, check_removed_api, check_yaml_differential, check_etcd, check_scanners]
    for step in steps:
        step()
        print(f'{step.__name__}: done')
    for name in ('expected.json', 'removed_api/expected.json', 'yaml_differential/expected.json', 'secret_management/expected.json', 'etcd/expected.json',
                 'scanner_report/expected.json'):
        print(f'== {name}\n{(root / name).read_text()[:2500]}')


if __name__ == '__main__':
    main()
