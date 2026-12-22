#!/usr/bin/env python3
# Hand-made Kubernetes objects: AdmissionReview, removed API versions, YAML parser differentials, Secret types, External Secrets,
# Events, RBAC escalation, ephemeral debug containers. Run: python3 cloud_native/kubernetes/_script/objects.py
# Tool results (kubeconform, pluto, kubeseal, etcd, scanners): _script/container.sh cloud_native/kubernetes
import base64
import json
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'log' / '_script'))
from incident import NODE, POD, POD_IP, SA_USER, at, iso  # noqa: E402

root = Path(__file__).resolve().parent.parent
repo = root.parents[1]
NS = 'test-files'
IMAGE = 'registry.test-files.example/countryinfo:1.0.0'


def b64(data):
    return base64.b64encode(data if isinstance(data, bytes) else data.encode()).decode()


def b64url(data):
    return base64.urlsafe_b64encode(data.encode()).decode().rstrip('=')


def write(path, text):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)


def write_json(path, data):
    write(path, json.dumps(data, indent=2) + '\n')


# ---------------------------------------------------------------- AdmissionReview

PRIVILEGED_POD = {
    'apiVersion': 'v1', 'kind': 'Pod',
    'metadata': {'name': 'debug-shell', 'namespace': NS},
    'spec': {'hostPID': True, 'hostNetwork': True,
             'containers': [{'name': 'shell', 'image': 'docker.io/library/alpine:3.23', 'command': ['sleep', 'infinity'],
                             'securityContext': {'privileged': True}, 'volumeMounts': [{'name': 'host', 'mountPath': '/host'}]}],
             'volumes': [{'name': 'host', 'hostPath': {'path': '/'}}]},
}
USER_INFO = {'username': SA_USER, 'uid': '6f1d2c3b-4a5e-4f60-8a7b-9c0d1e2f3a4b',
             'groups': ['system:serviceaccounts', 'system:serviceaccounts:test-files', 'system:authenticated'],
             'extra': {'authentication.kubernetes.io/pod-name': [POD], 'authentication.kubernetes.io/node-name': [NODE]}}


def review_request(uid, operation, obj, resource, kind, old=None, sub_resource=None, name=None, options=None, version='v1'):
    group, _, api_version = kind['apiVersion'].rpartition('/')
    request = {
        'uid': uid,
        'kind': {'group': group, 'version': api_version, 'kind': kind['kind']},
        'resource': {'group': group, 'version': api_version, 'resource': resource},
        'requestKind': {'group': group, 'version': api_version, 'kind': kind['kind']},
        'requestResource': {'group': group, 'version': api_version, 'resource': resource},
        'name': name or obj.get('metadata', {}).get('name', ''),
        'namespace': NS, 'operation': operation, 'userInfo': USER_INFO,
        'object': obj, 'oldObject': old, 'dryRun': False, 'options': options,
    }
    if sub_resource:
        request['subResource'] = request['requestSubResource'] = sub_resource
    return {'apiVersion': f'admission.k8s.io/{version}', 'kind': 'AdmissionReview', 'request': request}


def build_admission():
    write_json('admission/admissionreview_request_privileged_pod_create.json', review_request(
        '705ab4f5-6393-11e8-b7cc-42010a800002', 'CREATE', PRIVILEGED_POD, 'pods', PRIVILEGED_POD,
        options={'apiVersion': 'meta.k8s.io/v1', 'kind': 'CreateOptions'}))
    exec_options = {'apiVersion': 'v1', 'kind': 'PodExecOptions', 'stdin': True, 'stdout': True, 'tty': True, 'container': 'countryinfo',
                    'command': ['sh', '-c', 'cat /var/run/secrets/kubernetes.io/serviceaccount/token']}
    write_json('admission/admissionreview_request_pod_exec_connect.json', review_request(
        '1b8e4f3a-2c5d-4e6f-8a9b-0c1d2e3f4a5b', 'CONNECT', exec_options, 'pods', {'apiVersion': 'v1', 'kind': 'PodExecOptions'},
        sub_resource='exec', name=POD))
    old = {'apiVersion': 'v1', 'kind': 'ConfigMap', 'metadata': {'name': 'countryinfo', 'namespace': NS, 'resourceVersion': '48211'},
           'data': {'LOG_LEVEL': 'info'}}
    new = {**old, 'data': {'LOG_LEVEL': 'debug', 'DEBUG_ENDPOINTS': 'true'}}
    write_json('admission/admissionreview_request_configmap_update.json', review_request(
        'c3d4e5f6-a7b8-4c9d-8e0f-1a2b3c4d5e6f', 'UPDATE', new, 'configmaps', new, old=old,
        options={'apiVersion': 'meta.k8s.io/v1', 'kind': 'UpdateOptions', 'fieldManager': 'kubectl-edit'}))
    legacy = review_request('9a8b7c6d-5e4f-4a3b-9c2d-1e0f9a8b7c6d', 'CREATE', PRIVILEGED_POD, 'pods', PRIVILEGED_POD, version='v1beta1')
    write_json('admission/admissionreview_v1beta1_request_privileged_pod.json', legacy)
    write_json('admission/admissionreview_response_denied.json', {
        'apiVersion': 'admission.k8s.io/v1', 'kind': 'AdmissionReview',
        'response': {'uid': '705ab4f5-6393-11e8-b7cc-42010a800002', 'allowed': False,
                     'status': {'code': 403, 'reason': 'Forbidden', 'message': 'privileged containers, hostPID, hostNetwork and hostPath volumes are not allowed'},
                     'warnings': ['container "shell" uses a mutable-looking tag from docker.io']}})
    patch = [{'op': 'add', 'path': '/metadata/labels', 'value': {'admission.test-files.example/scanned': 'true'}},
             {'op': 'add', 'path': '/spec/containers/0/securityContext/allowPrivilegeEscalation', 'value': False}]
    write_json('admission/admissionreview_response_allowed_jsonpatch.json', {
        'apiVersion': 'admission.k8s.io/v1', 'kind': 'AdmissionReview',
        'response': {'uid': 'c3d4e5f6-a7b8-4c9d-8e0f-1a2b3c4d5e6f', 'allowed': True, 'patchType': 'JSONPatch',
                     'patch': b64(json.dumps(patch, separators=(',', ':')))}})
    write_json('admission/admissionreview_response_uid_mismatch.json', {
        'apiVersion': 'admission.k8s.io/v1', 'kind': 'AdmissionReview',
        'response': {'uid': '00000000-0000-0000-0000-000000000000', 'allowed': True}})


# ---------------------------------------------------------------- removed API versions (pluto, kubent)

def manifest(api, kind, name, spec_text, comment):
    return f'# {comment}\napiVersion: {api}\nkind: {kind}\nmetadata:\n  name: {name}\n  namespace: {NS}\n{spec_text}'


DEPLOY_SPEC = f'''spec:
  replicas: 1
  template:
    metadata:
      labels:
        app: countryinfo
    spec:
      containers:
        - name: countryinfo
          image: {IMAGE}
'''
REMOVED = {
    'extensions_v1beta1_deployment.yaml': ('extensions/v1beta1', 'Deployment', 'removed in 1.16, use apps/v1', DEPLOY_SPEC),
    'apps_v1beta2_daemonset.yaml': ('apps/v1beta2', 'DaemonSet', 'removed in 1.16, use apps/v1', DEPLOY_SPEC.replace('  replicas: 1\n', '')),
    'extensions_v1beta1_ingress.yaml': ('extensions/v1beta1', 'Ingress', 'removed in 1.22, use networking.k8s.io/v1', '''spec:
  rules:
    - host: countryinfo.test-files.example
      http:
        paths:
          - path: /
            backend:
              serviceName: countryinfo
              servicePort: 80
'''),
    'rbac_v1beta1_clusterrole.yaml': ('rbac.authorization.k8s.io/v1beta1', 'ClusterRole', 'removed in 1.22, use rbac.authorization.k8s.io/v1', '''rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get"]
'''),
    'admissionregistration_v1beta1_validatingwebhook.yaml': ('admissionregistration.k8s.io/v1beta1', 'ValidatingWebhookConfiguration',
                                                             'removed in 1.22, use admissionregistration.k8s.io/v1', '''webhooks:
  - name: pods.admission.test-files.example
    clientConfig:
      url: https://admission.test-files.example/validate
    rules:
      - operations: ["CREATE"]
        apiGroups: [""]
        apiVersions: ["v1"]
        resources: ["pods"]
'''),
    'policy_v1beta1_podsecuritypolicy.yaml': ('policy/v1beta1', 'PodSecurityPolicy', 'removed in 1.25, replaced by Pod Security Admission', '''spec:
  privileged: true
  seLinux:
    rule: RunAsAny
  runAsUser:
    rule: RunAsAny
  supplementalGroups:
    rule: RunAsAny
  fsGroup:
    rule: RunAsAny
  volumes: ["*"]
'''),
    'batch_v1beta1_cronjob.yaml': ('batch/v1beta1', 'CronJob', 'removed in 1.25, use batch/v1', f'''spec:
  schedule: "0 3 * * *"
  jobTemplate:
    spec:
      template:
        spec:
          restartPolicy: OnFailure
          containers:
            - name: refresh
              image: {IMAGE}
'''),
    'policy_v1beta1_poddisruptionbudget.yaml': ('policy/v1beta1', 'PodDisruptionBudget', 'removed in 1.25, use policy/v1', '''spec:
  minAvailable: 1
  selector:
    matchLabels:
      app: countryinfo
'''),
    'autoscaling_v2beta2_hpa.yaml': ('autoscaling/v2beta2', 'HorizontalPodAutoscaler', 'removed in 1.26, use autoscaling/v2', '''spec:
  scaleTargetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: countryinfo
  minReplicas: 2
  maxReplicas: 5
'''),
    'storage_v1beta1_csistoragecapacity.yaml': ('storage.k8s.io/v1beta1', 'CSIStorageCapacity', 'removed in 1.27, use storage.k8s.io/v1',
                                                'storageClassName: standard\ncapacity: 10Gi\n'),
    'flowcontrol_v1beta2_flowschema.yaml': ('flowcontrol.apiserver.k8s.io/v1beta2', 'FlowSchema', 'removed in 1.29, use flowcontrol.apiserver.k8s.io/v1', '''spec:
  priorityLevelConfiguration:
    name: workload-low
  matchingPrecedence: 1000
  rules:
    - subjects:
        - kind: ServiceAccount
          serviceAccount:
            name: countryinfo
            namespace: test-files
      resourceRules:
        - verbs: ["*"]
          apiGroups: ["*"]
          resources: ["*"]
          namespaces: ["*"]
'''),
    'flowcontrol_v1beta3_prioritylevelconfiguration.yaml': ('flowcontrol.apiserver.k8s.io/v1beta3', 'PriorityLevelConfiguration',
                                                            'removed in 1.32, use flowcontrol.apiserver.k8s.io/v1', '''spec:
  type: Limited
  limited:
    nominalConcurrencyShares: 10
    limitResponse:
      type: Reject
'''),
    'resource_v1beta1_deviceclass.yaml': ('resource.k8s.io/v1beta1', 'DeviceClass', 'removed in 1.36, use resource.k8s.io/v1', '''spec:
  selectors:
    - cel:
        expression: device.driver == "gpu.test-files.example"
'''),
}


def build_removed_api():
    for name, (api, kind, comment, spec) in REMOVED.items():
        text = manifest(api, kind, kind.lower(), spec, comment)
        if kind in ('ClusterRole', 'ValidatingWebhookConfiguration', 'PodSecurityPolicy', 'FlowSchema', 'PriorityLevelConfiguration', 'DeviceClass'):
            text = text.replace(f'  namespace: {NS}\n', '', 1)
        write(f'removed_api/{name}', text)
    write('removed_api/mixed_current_and_removed.yaml', manifest('apps/v1', 'Deployment', 'countryinfo', DEPLOY_SPEC.replace(
        '  template:', '  selector:\n    matchLabels:\n      app: countryinfo\n  template:'), 'current API') + '---\n' + manifest(
        'batch/v1beta1', 'CronJob', 'refresh', REMOVED['batch_v1beta1_cronjob.yaml'][3], 'removed in 1.25, in the same file as a current object'))


# ---------------------------------------------------------------- YAML parser differentials

def deployment(container_lines, name='countryinfo', extra=''):
    return f'''apiVersion: apps/v1
kind: Deployment
metadata:
  name: {name}
  namespace: {NS}
spec:
  selector:
    matchLabels:
      app: {name}
  template:
    metadata:
      labels:
        app: {name}
    spec:
{extra}      containers:
        - name: {name}
{container_lines}'''


YAML_CASES = {
    'duplicate_key_image.yaml': ('Second image key: last-wins parsers deploy :latest, strict parsers reject', deployment(
        f'          image: {IMAGE}\n          image: registry.test-files.example/countryinfo:latest\n')),
    'duplicate_key_privileged.yaml': ('privileged false then true in the same securityContext', deployment(
        f'          image: {IMAGE}\n          securityContext:\n            privileged: false\n            allowPrivilegeEscalation: false\n            privileged: true\n')),
    'duplicate_key_metadata_namespace.yaml': ('namespace given twice: test-files, then kube-system', '''apiVersion: v1
kind: ConfigMap
metadata:
  name: countryinfo
  namespace: test-files
  namespace: kube-system
data:
  LOG_LEVEL: info
'''),
    'anchors_merge_keys.yaml': ('Anchors and << merge keys (YAML 1.1 only): in a merge list the first map wins, so runAsNonRoot stays true but runAsUser: 0 is added', f'''apiVersion: apps/v1
kind: Deployment
metadata:
  name: countryinfo
  namespace: {NS}
spec:
  selector:
    matchLabels: &labels
      app: countryinfo
  template:
    metadata:
      labels: *labels
    spec:
      containers:
        - name: countryinfo
          image: {IMAGE}
          securityContext:
            <<: [&hardened {{runAsNonRoot: true, readOnlyRootFilesystem: true, allowPrivilegeEscalation: false}}, {{runAsNonRoot: false, runAsUser: 0}}]
        - name: sidecar
          image: {IMAGE}
          securityContext: *hardened
'''),
    'yaml11_norway_problem.yaml': ('YAML 1.1 parsers turn NO/on/off into booleans and 1.10 into a float; ConfigMap data must be strings', '''apiVersion: v1
kind: ConfigMap
metadata:
  name: countries
  namespace: test-files
data:
  norway: NO
  sweden: SE
  feature: on
  legacy: off
  version: 1.10
  mode: 0755
  sexagesimal: 1:20
'''),
    'alias_bomb.yaml': ('Billion laughs: 9 levels of 9 aliases, 387 million strings when expanded', 'apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: bomb\n  namespace: test-files\n'
                       + 'x0: &a0 ["lol","lol","lol","lol","lol","lol","lol","lol","lol"]\n'
                       + ''.join(f'x{i}: &a{i} [{",".join([f"*a{i - 1}"] * 9)}]\n' for i in range(1, 9))
                       + 'data:\n  payload: *a8\n'),
    'document_markers.yaml': ('A "---" at column 0 ends the block scalar: the indented line after it becomes a third document (a plain string), then a "..." end marker', '''apiVersion: v1
kind: ConfigMap
metadata:
  name: script
  namespace: test-files
data:
  run.sh: |
    echo start
---
    echo this line looks like part of run.sh but is a document of its own
...
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: second
  namespace: test-files
'''),
    'binary_and_custom_tags.yaml': ('!!binary and an unknown local tag', '''apiVersion: v1
kind: Secret
metadata:
  name: tagged
  namespace: test-files
data:
  token: !!binary dGVzdC1maWxlcw==
  other: !vault "c2VjcmV0"
'''),
    'utf8_bom.yaml': ('UTF-8 byte order mark before apiVersion', '﻿apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: bom\n  namespace: test-files\n'),
    'tab_indentation.yaml': ('Tab used for indentation: invalid YAML', 'apiVersion: v1\nkind: ConfigMap\nmetadata:\n\tname: tabs\n\tnamespace: test-files\n'),
    'duplicate_key.json': ('JSON with a duplicate "image": most JSON parsers keep the last', json.dumps({
        'apiVersion': 'v1', 'kind': 'Pod', 'metadata': {'name': 'dup', 'namespace': NS},
        'spec': {'containers': [{'name': 'c', 'image': IMAGE}]}}, indent=2).replace(
        f'"image": "{IMAGE}"', f'"image": "{IMAGE}",\n        "image": "registry.test-files.example/countryinfo:latest"') + '\n'),
}


def build_yaml_differential():
    for name, (comment, text) in YAML_CASES.items():
        body = text if name.endswith('.json') or name == 'utf8_bom.yaml' else f'# {comment}\n{text}'
        write(f'yaml_differential/{name}', body)
    write_json('yaml_differential/cases.json', {name: comment for name, (comment, _) in YAML_CASES.items()})


# ---------------------------------------------------------------- Secret types

def fake_jwt(claims):
    header = b64url(json.dumps({'alg': 'RS256', 'kid': 'test-files-fake'}, separators=(',', ':')))
    return f'{header}.{b64url(json.dumps(claims, separators=(",", ":")))}.ZmFrZS1zaWduYXR1cmUtbm90LXZhbGlk'


def build_secret_types():
    chain = repo / 'crypto' / 'certificate' / 'chain'
    token = fake_jwt({'iss': 'kubernetes/serviceaccount', 'kubernetes.io/serviceaccount/namespace': NS,
                      'kubernetes.io/serviceaccount/secret.name': 'countryinfo-token', 'kubernetes.io/serviceaccount/service-account.name': 'countryinfo',
                      'kubernetes.io/serviceaccount/service-account.uid': USER_INFO['uid'], 'sub': 'system:serviceaccount:test-files:countryinfo'})
    docker = json.dumps({'auths': {'registry.test-files.example': {'username': 'ci', 'password': 'NotReal-Passw0rd',
                                                                    'auth': b64('ci:NotReal-Passw0rd')}}}, separators=(',', ':'))
    secrets = [
        ('kubernetes.io/tls: leaf certificate and key from crypto/certificate/chain', 'countryinfo-tls', 'kubernetes.io/tls', None,
         {'tls.crt': b64((chain / 'leaf_cert.pem').read_bytes()), 'tls.key': b64((chain / 'leaf_key.pem').read_bytes()),
          'ca.crt': b64((chain / 'root_ca_cert.pem').read_bytes())}),
        ('kubernetes.io/service-account-token: legacy long-lived token (fake JWT, signature not valid)', 'countryinfo-token',
         'kubernetes.io/service-account-token', {'kubernetes.io/service-account.name': 'countryinfo'},
         {'token': b64(token), 'namespace': b64(NS), 'ca.crt': b64((chain / 'root_ca_cert.pem').read_bytes())}),
        ('kubernetes.io/dockerconfigjson with username, password and auth', 'registry-ci', 'kubernetes.io/dockerconfigjson', None,
         {'.dockerconfigjson': b64(docker)}),
        ('kubernetes.io/dockercfg: the legacy format', 'registry-legacy', 'kubernetes.io/dockercfg', None,
         {'.dockercfg': b64(json.dumps({'registry.test-files.example': {'auth': b64('ci:NotReal-Passw0rd')}}, separators=(',', ':')))}),
        ('kubernetes.io/basic-auth', 'countryinfo-basic', 'kubernetes.io/basic-auth', None, {'username': b64('admin'), 'password': b64('NotReal-Passw0rd')}),
        ('kubernetes.io/ssh-auth: crypto/ssh/id_ed25519', 'git-ssh', 'kubernetes.io/ssh-auth', None,
         {'ssh-privatekey': b64((repo / 'crypto' / 'ssh' / 'id_ed25519').read_bytes())}),
        ('bootstrap.kubernetes.io/token: node join token abcdef.0123456789abcdef', 'bootstrap-token-abcdef', 'bootstrap.kubernetes.io/token', None,
         {'token-id': b64('abcdef'), 'token-secret': b64('0123456789abcdef'), 'usage-bootstrap-authentication': b64('true'),
          'usage-bootstrap-signing': b64('true'), 'auth-extra-groups': b64('system:bootstrappers:kubeadm:default-node-token')}),
    ]
    docs = []
    for comment, name, kind, annotations, data in secrets:
        namespace = 'kube-system' if kind.startswith('bootstrap') else NS
        meta = f'metadata:\n  name: {name}\n  namespace: {namespace}\n'
        if annotations:
            meta += '  annotations:\n' + ''.join(f'    {k}: {v}\n' for k, v in annotations.items())
        body = ''.join(f'  {k}: {v}\n' for k, v in data.items())
        docs.append(f'# {comment}\napiVersion: v1\nkind: Secret\n{meta}type: {kind}\ndata:\n{body}')
    docs.append(f'# Immutable Opaque secret: updates are rejected, it must be deleted and recreated\napiVersion: v1\nkind: Secret\n'
                f'metadata:\n  name: countryinfo-immutable\n  namespace: {NS}\ntype: Opaque\nimmutable: true\nstringData:\n  api-key: sk_test_NotReal\n')
    write('config/secret_types.yaml', '# Fake credentials, one Secret per built-in type\n' + '---\n'.join(docs))
    write('secret_management/secret_to_seal.yaml', f'''# Input for kubeseal (_script/container.sh cloud_native/kubernetes); fake values
apiVersion: v1
kind: Secret
metadata:
  name: countryinfo-db
  namespace: {NS}
type: Opaque
stringData:
  username: app
  password: NotReal-Passw0rd
''')


def build_external_secrets():
    write('secret_management/external_secrets.yaml', f'''# External Secrets Operator: AWS Secrets Manager through IRSA, Vault through Kubernetes auth, and a PushSecret
apiVersion: external-secrets.io/v1
kind: SecretStore
metadata:
  name: aws
  namespace: {NS}
spec:
  provider:
    aws:
      service: SecretsManager
      region: eu-north-1
      auth:
        jwt:
          serviceAccountRef:
            name: countryinfo
---
apiVersion: external-secrets.io/v1
kind: ClusterSecretStore
metadata:
  name: vault
spec:
  provider:
    vault:
      server: https://vault.test-files.example:8200
      path: secret
      version: v2
      auth:
        kubernetes:
          mountPath: kubernetes
          role: countryinfo
          serviceAccountRef:
            name: countryinfo
            namespace: {NS}
---
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: countryinfo-db
  namespace: {NS}
spec:
  refreshInterval: 1h
  secretStoreRef:
    kind: SecretStore
    name: aws
  target:
    name: countryinfo-db
    creationPolicy: Owner
    template:
      type: Opaque
      data:
        DATABASE_URL: "postgres://{{{{ .username }}}}:{{{{ .password }}}}@db.test-files.example:5432/countryinfo"
  data:
    - secretKey: username
      remoteRef:
        key: test-files/countryinfo-db
        property: username
    - secretKey: password
      remoteRef:
        key: test-files/countryinfo-db
        property: password
---
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: countryinfo-all
  namespace: {NS}
spec:
  refreshInterval: 15m
  secretStoreRef:
    kind: ClusterSecretStore
    name: vault
  dataFrom:
    - extract:
        key: test-files/countryinfo
---
apiVersion: external-secrets.io/v1alpha1
kind: PushSecret
metadata:
  name: countryinfo-tls
  namespace: {NS}
spec:
  refreshInterval: 1h
  secretStoreRefs:
    - name: vault
      kind: ClusterSecretStore
  selector:
    secret:
      name: countryinfo-tls
  data:
    - match:
        secretKey: tls.crt
        remoteRef:
          remoteKey: test-files/countryinfo-tls
          property: certificate
''')


# ---------------------------------------------------------------- Events

def build_events():
    pod_ref = {'kind': 'Pod', 'namespace': NS, 'name': POD, 'uid': '0e9d8c7b-6a5f-4e3d-8c2b-1a0f9e8d7c6b', 'apiVersion': 'v1', 'resourceVersion': '48873'}
    happenings = [
        (at(7, 59, 40), 'Normal', 'Scheduled', 'default-scheduler', None, f'Successfully assigned {NS}/{POD} to {NODE}', None),
        (at(7, 59, 42), 'Normal', 'Pulled', 'kubelet', NODE, f'Container image "{IMAGE}" already present on machine', 'spec.containers{countryinfo}'),
        (at(7, 59, 42), 'Normal', 'Created', 'kubelet', NODE, 'Created container: countryinfo', 'spec.containers{countryinfo}'),
        (at(7, 59, 43), 'Normal', 'Started', 'kubelet', NODE, 'Started container countryinfo', 'spec.containers{countryinfo}'),
        (at(8, 12, 40), 'Warning', 'Unhealthy', 'kubelet', NODE, 'Readiness probe failed: Get "http://10.244.1.23:8080/healthz": context deadline exceeded',
         'spec.containers{countryinfo}'),
        (at(8, 16, 2), 'Normal', 'Pulling', 'kubelet', NODE, 'Pulling image "busybox:1.37"', 'spec.ephemeralContainers{debugger-7h2kq}'),
        (at(8, 16, 4), 'Normal', 'Started', 'kubelet', NODE, 'Started container debugger-7h2kq', 'spec.ephemeralContainers{debugger-7h2kq}'),
        (at(8, 20), 'Normal', 'Killing', 'kubelet', NODE, 'Stopping container countryinfo', 'spec.containers{countryinfo}'),
    ]
    core, modern = [], []
    for i, (t, kind, reason, component, host, message, field) in enumerate(happenings):
        name = f'{POD}.18{i:014x}'
        ref = dict(pod_ref, **({'fieldPath': field} if field else {}))
        core.append({'apiVersion': 'v1', 'kind': 'Event', 'metadata': {'name': name, 'namespace': NS, 'resourceVersion': str(48900 + i),
                                                                       'creationTimestamp': iso(t)[:-5] + 'Z'},
                     'involvedObject': ref, 'reason': reason, 'message': message, 'type': kind, 'count': 1,
                     'source': {'component': component, **({'host': host} if host else {})},
                     'firstTimestamp': iso(t)[:-5] + 'Z', 'lastTimestamp': iso(t)[:-5] + 'Z',
                     'reportingComponent': component, 'reportingInstance': host or ''})
        modern.append({'apiVersion': 'events.k8s.io/v1', 'kind': 'Event', 'metadata': {'name': name, 'namespace': NS},
                       'eventTime': iso(t)[:-1] + '000Z', 'reportingController': component if component != 'kubelet' else 'kubelet',
                       'reportingInstance': host or 'default-scheduler-control-plane', 'action': reason, 'reason': reason, 'regarding': ref,
                       'note': message, 'type': kind})
    core.append({'apiVersion': 'v1', 'kind': 'Event', 'metadata': {'name': 'countryinfo-db.18f00000000000ff', 'namespace': NS},
                 'involvedObject': {'kind': 'Secret', 'namespace': NS, 'name': 'countryinfo-db'}, 'reason': 'ListFailed',
                 'message': f'secrets is forbidden: User "{SA_USER}" cannot list resource "secrets" in API group "" in the namespace "{NS}"',
                 'type': 'Warning', 'count': 14, 'source': {'component': 'test-files-audit-forwarder'},
                 'firstTimestamp': iso(at(8, 15, 2))[:-5] + 'Z', 'lastTimestamp': iso(at(8, 15, 8))[:-5] + 'Z'})
    write_json('events/core_v1_eventlist.json', {'apiVersion': 'v1', 'kind': 'EventList', 'metadata': {'resourceVersion': '48999'}, 'items': core})
    write_json('events/events_k8s_io_v1_eventlist.json', {'apiVersion': 'events.k8s.io/v1', 'kind': 'EventList', 'metadata': {'resourceVersion': '48999'},
                                                         'items': modern})
    lines = ['LAST SEEN   TYPE      REASON      OBJECT                                MESSAGE']
    now = at(8, 21)
    for event in core:
        seen = f'{int((now - datetime.fromisoformat(event["lastTimestamp"])).total_seconds() // 60)}m'
        lines.append(f'{seen:<11} {event["type"]:<9} {event["reason"]:<11} {event["involvedObject"]["kind"].lower() + "/" + event["involvedObject"]["name"]:<37} {event["message"]}')
    write('events/kubectl_get_events.txt', '\n'.join(line.rstrip() for line in lines) + '\n')


# ---------------------------------------------------------------- RBAC escalation

RBAC_RULES = {
    'escalate': ('Create or edit roles with permissions the user does not have', [('rbac.authorization.k8s.io', 'roles,clusterroles', 'escalate,update,patch')]),
    'bind': ('Bind any role, including cluster-admin, without holding its permissions', [('rbac.authorization.k8s.io', 'rolebindings,clusterrolebindings', 'create'),
                                                                                         ('rbac.authorization.k8s.io', 'clusterroles', 'bind')]),
    'impersonate': ('Act as any user, group or service account', [('', 'users,groups,serviceaccounts', 'impersonate'),
                                                                  ('authentication.k8s.io', 'userextras/scopes,uids', 'impersonate')]),
    'serviceaccount-token': ('Mint tokens for any service account', [('', 'serviceaccounts/token', 'create')]),
    'pods-exec': ('Shell into any pod, read its mounted secrets', [('', 'pods/exec,pods/attach,pods/ephemeralcontainers', 'create,patch')]),
    'create-pods': ('Create pods: mount any secret or run privileged on a node', [('', 'pods', 'create'), ('apps', 'deployments,daemonsets', 'create')]),
    'nodes-proxy': ('Talk to the kubelet API of every node (exec without audit)', [('', 'nodes/proxy', 'get,create')]),
    'csr-approve': ('Approve certificate requests and sign client certificates', [('certificates.k8s.io', 'certificatesigningrequests/approval', 'update'),
                                                                                  ('certificates.k8s.io', 'signers', 'approve')]),
    'webhooks': ('Change admission webhooks: intercept or disable admission', [('admissionregistration.k8s.io',
                                                                                'mutatingwebhookconfigurations,validatingwebhookconfigurations', 'patch,delete')]),
    'secrets-list': ('List returns every secret in full, not only names', [('', 'secrets', 'list,watch')]),
    'persistentvolumes': ('Create hostPath persistent volumes', [('', 'persistentvolumes', 'create')]),
}


def build_rbac():
    docs = []
    for name, (comment, rules) in RBAC_RULES.items():
        body = ''.join(f'  - apiGroups: ["{group}"]\n    resources: [{", ".join(chr(34) + r + chr(34) for r in resources.split(","))}]\n'
                       f'    verbs: [{", ".join(chr(34) + v + chr(34) for v in verbs.split(","))}]\n' for group, resources, verbs in rules)
        docs.append(f'# {comment}\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: test-files-{name}\nrules:\n{body}')
        docs.append(f'apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: test-files-default-{name}\n'
                    f'subjects:\n  - kind: ServiceAccount\n    name: default\n    namespace: {NS}\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n'
                    f'  kind: ClusterRole\n  name: test-files-{name}\n')
    docs.append(f'''# Aggregation: any ClusterRole with this label silently adds its rules to test-files-aggregated
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: test-files-aggregated
aggregationRule:
  clusterRoleSelectors:
    - matchLabels:
        rbac.test-files.example/aggregate: "true"
rules: []
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: anonymous-read
  namespace: {NS}
subjects:
  - kind: User
    name: system:anonymous
    apiGroup: rbac.authorization.k8s.io
  - kind: Group
    name: system:unauthenticated
    apiGroup: rbac.authorization.k8s.io
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: view
''')
    write('insecure/rbac_escalation.yaml', '# Deliberately insecure: each ClusterRole is a privilege-escalation path, bound to the default service account\n'
          + '---\n'.join(docs))


# ---------------------------------------------------------------- ephemeral debug containers

def build_debug():
    debugger = {'name': 'debugger-7h2kq', 'image': 'busybox:1.37', 'stdin': True, 'tty': True, 'targetContainerName': 'countryinfo',
                'terminationMessagePolicy': 'File', 'imagePullPolicy': 'IfNotPresent', 'resources': {}}
    write_json('debug/ephemeralcontainers_patch.json', {'spec': {'ephemeralContainers': [debugger]}})
    pod = {'apiVersion': 'v1', 'kind': 'Pod',
           'metadata': {'name': POD, 'namespace': NS, 'labels': {'app.kubernetes.io/name': 'countryinfo'}},
           'spec': {'nodeName': NODE, 'serviceAccountName': 'default',
                    'containers': [{'name': 'countryinfo', 'image': IMAGE, 'ports': [{'containerPort': 8080}],
                                    'securityContext': {'runAsNonRoot': True, 'readOnlyRootFilesystem': True, 'allowPrivilegeEscalation': False,
                                                        'capabilities': {'drop': ['ALL']}}}],
                    'ephemeralContainers': [dict(debugger, securityContext={'privileged': True})]},
           'status': {'phase': 'Running', 'podIP': POD_IP,
                      'ephemeralContainerStatuses': [{'name': 'debugger-7h2kq', 'image': 'docker.io/library/busybox:1.37', 'ready': False,
                                                      'restartCount': 0, 'state': {'running': {'startedAt': iso(at(8, 16, 4))[:-5] + 'Z'}},
                                                      'containerID': 'containerd://8b2c4d6e8f0a1b3c5d7e9f1a3b5c7d9e1f3a5b7c9d1e3f5a7b9c1d3e5f7a9b1c',
                                                      'imageID': 'docker.io/library/busybox@sha256:' + '0' * 64}]}}
    write_json('debug/pod_with_privileged_ephemeral_container.json', pod)
    write('debug/node_debugger_pod.yaml', f'''# What "kubectl debug node/{NODE} --profile=sysadmin" creates: host namespaces, privileged, the node's / at /host
apiVersion: v1
kind: Pod
metadata:
  name: node-debugger-{NODE}-q8r4t
  namespace: {NS}
spec:
  nodeName: {NODE}
  hostIPC: true
  hostNetwork: true
  hostPID: true
  restartPolicy: Never
  tolerations:
    - operator: Exists
  containers:
    - name: debugger
      image: busybox:1.37
      stdin: true
      tty: true
      securityContext:
        privileged: true
      volumeMounts:
        - name: host-root
          mountPath: /host
  volumes:
    - name: host-root
      hostPath:
        path: /
''')
    write('debug/pod_copy_with_debug_container.yaml', f'''# What "kubectl debug {POD} --copy-to=countryinfo-debug --share-processes --image=busybox:1.37" creates
apiVersion: v1
kind: Pod
metadata:
  name: countryinfo-debug
  namespace: {NS}
spec:
  shareProcessNamespace: true
  containers:
    - name: countryinfo
      image: {IMAGE}
    - name: debugger-m4n8p
      image: busybox:1.37
      stdin: true
      tty: true
''')


def main():
    for step in (build_admission, build_removed_api, build_yaml_differential, build_secret_types, build_external_secrets, build_events, build_rbac,
                 build_debug):
        step()
    print('kubernetes objects written; run _script/container.sh cloud_native/kubernetes for tool results')


if __name__ == '__main__':
    main()
