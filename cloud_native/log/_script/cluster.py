#!/usr/bin/env python3
# Cluster components during the incident, in cluster/:
# - istio_envoy_access.log / .jsonl: Istio sidecar access log (default TEXT format and JSON encoding) for every web request
# - coredns.log: log plugin; ndots:5 search-path expansion of c2.test-files.example (NXDOMAIN x3, then NOERROR), apk mirror lookup
# - kubelet.log: klog lines, pod start, exec, readiness probe failure, SyncLoop DELETE, killing the container
# - containerd.log: logrus key=value lines for the exec, StopContainer, RemoveContainer
# - etcd.log: zap JSON, slow-request warnings that show the range read of /registry/secrets/test-files/countryinfo-db
# - docker_json_file.log: the nginx container's stdout as Docker's json-file driver writes it (<id>-json.log)
import json
import random
import uuid
from datetime import timedelta

from incident import ATTACKER, CONTAINER_ID, NODE, POD, POD_IP, SA_USER, at, combined, iso, out, requests

cluster = out / 'cluster'
FULL_ID = CONTAINER_ID + '0d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f70812'
UPSTREAM_CLUSTER = 'inbound|8080||'
rng = random.Random(1217)


def nanos(t, extra=0):
    return t.strftime('%Y-%m-%dT%H:%M:%S.') + f'{t.microsecond * 1000 + extra:09d}Z'


def envoy():
    text, docs = [], []
    for t, ip, method, path, status, size, agent in requests:
        request_id = str(uuid.UUID(int=rng.getrandbits(128), version=4))
        duration = rng.randint(1, 30)
        flags = '-' if status < 500 else 'URX'
        details = 'via_upstream'
        doc = {'start_time': iso(t), 'method': method, 'path': path, 'protocol': 'HTTP/1.1', 'response_code': status, 'response_flags': flags,
               'response_code_details': details, 'connection_termination_details': None, 'upstream_transport_failure_reason': None,
               'bytes_received': 0, 'bytes_sent': size, 'duration': duration, 'upstream_service_time': str(max(duration - 1, 0)), 'x_forwarded_for': ip,
               'user_agent': agent, 'request_id': request_id, 'authority': 'countryinfo.test-files.svc.cluster.local:80',
               'upstream_host': f'{POD_IP}:8080', 'upstream_cluster': UPSTREAM_CLUSTER, 'upstream_local_address': '127.0.0.6:43219',
               'downstream_local_address': f'{POD_IP}:8080', 'downstream_remote_address': f'{ip}:{rng.randint(30000, 65000)}',
               'requested_server_name': 'outbound_.80_._.countryinfo.test-files.svc.cluster.local', 'route_name': 'default'}
        docs.append(doc)
        text.append(f'[{doc["start_time"]}] "{method} {path} HTTP/1.1" {status} {flags} {details} - "-" 0 {size} {duration} {doc["upstream_service_time"]} '
                    f'"{ip}" "{agent}" "{request_id}" "{doc["authority"]}" "{doc["upstream_host"]}" {UPSTREAM_CLUSTER} {doc["upstream_local_address"]} '
                    f'{doc["downstream_local_address"]} {doc["downstream_remote_address"]} {doc["requested_server_name"]} default')
    return text, docs


def coredns():
    lines = []

    def query(t, name, qtype, rcode, flags, size, client=POD_IP, port=41000):
        query_id = rng.randint(1, 65535)
        lines.append(f'[INFO] {client}:{port} - {query_id} "{qtype} IN {name} udp {len(name) + 18} false 512" {rcode} {flags} {size} '
                     f'{rng.uniform(0.0001, 0.003):.9f}s')

    query(at(8, 0, 5), 'countryinfo-db.test-files.svc.cluster.local.', 'A', 'NOERROR', 'qr,aa,rd', 120)
    for n, suffix in enumerate(('test-files.svc.cluster.local.', 'svc.cluster.local.', 'cluster.local.')):
        query(at(8, 12, 6, n * 2), f'c2.test-files.example.{suffix}', 'A', 'NXDOMAIN', 'qr,aa,rd', 150, port=53012)
    query(at(8, 12, 6, 8), 'c2.test-files.example.', 'A', 'NOERROR', 'qr,rd,ra', 74, port=53012)
    query(at(8, 14, 19), 'dl-cdn.alpinelinux.org.', 'A', 'NOERROR', 'qr,rd,ra', 210, port=53300)
    query(at(8, 14, 19, 3), 'dl-cdn.alpinelinux.org.', 'AAAA', 'NOERROR', 'qr,rd,ra', 246, port=53300)
    query(at(8, 15, 1), 'kubernetes.default.svc.cluster.local.', 'A', 'NOERROR', 'qr,aa,rd', 106, port=53400)
    return lines


def klog(t, level, pid, source, message):
    return f'{level}{t.strftime("%m%d %H:%M:%S.%f")} {pid:7d} {source}] {message}'


def kubelet():
    pod = f'pods=["test-files/{POD}"]'
    return [
        klog(at(7, 59, 50), 'I', 812, 'kubelet.go:2398', f'"SyncLoop ADD" source="api" {pod}'),
        klog(at(7, 59, 52), 'I', 812, 'pod_startup_latency_tracker.go:104', f'"Observed pod startup duration" pod="test-files/{POD}" podStartSLOduration=2.1'),
        klog(at(8, 15, 40), 'I', 812, 'server.go:892', f'"Exec" pod="test-files/{POD}" container="nginx" command=["sh"] user="{SA_USER}"'),
        klog(at(8, 18, 10), 'W', 812, 'prober.go:104', f'"Probe failed" probeType="Readiness" pod="test-files/{POD}" containerName="nginx" '
                                                       'probeResult="failure" output="Get \\"http://10.244.1.23:8080/\\": context deadline exceeded"'),
        klog(at(8, 20), 'I', 812, 'kubelet.go:2412', f'"SyncLoop DELETE" source="api" {pod}'),
        klog(at(8, 20, 0, 50), 'I', 812, 'kuberuntime_container.go:779', f'"Killing container with a grace period" pod="test-files/{POD}" '
                                                                         f'containerName="nginx" containerID="containerd://{FULL_ID}" gracePeriod=30'),
        klog(at(8, 20, 2), 'I', 812, 'kubelet.go:2406', f'"SyncLoop REMOVE" source="api" {pod}'),
    ]


def containerd():
    exec_id = 'a1b2c3d4e5f60718293a4b5c6d7e8f9001a2b3c4d5e6f708192a3b4c5d6e7f80'
    entries = [
        (at(8, 15, 40), 'info', f'Exec process "{exec_id}" with command [sh] and terminal true', {}),
        (at(8, 15, 40, 20), 'info', f'TaskExec container "{FULL_ID}" exec "{exec_id}"', {}),
        (at(8, 19, 2), 'info', f'Exec process "{exec_id}" exits with exit code 0 and error <nil>', {}),
        (at(8, 20, 0, 60), 'info', f'StopContainer for "{FULL_ID}" with timeout 30 (s)', {}),
        (at(8, 20, 0, 70), 'info', f'Stop container "{FULL_ID}" with signal terminated', {}),
        (at(8, 20, 1), 'info', f'StopContainer for "{FULL_ID}" returns successfully', {}),
        (at(8, 20, 2), 'info', f'RemoveContainer for "{FULL_ID}"', {}),
        (at(8, 20, 2, 40), 'warning', 'cleanup warnings time="2026-12-17T08:20:02Z" level=warning msg="failed to remove runc container" error="runc did not '
                                      'terminate successfully: exit status 255: " runtime=io.containerd.runc.v2', {'namespace': 'k8s.io'}),
    ]

    def quote(value):
        return '"' + value.replace('\\', '\\\\').replace('"', '\\"') + '"'

    return [f'time="{nanos(t, rng.randint(0, 999))}" level={level} msg={quote(message)}' + ''.join(f' {k}={v}' for k, v in fields.items())
            for t, level, message, fields in entries]


def etcd():
    def warn(t, took, key, response):
        return {'level': 'warn', 'ts': nanos(t, 0)[:-4] + 'Z', 'caller': 'etcdserver/util.go:170', 'msg': 'apply request took too long',
                'took': took, 'expected-duration': '100ms', 'prefix': 'read-only range ', 'request': f'key:"{key}" ', 'response': response}

    def stats(t, key, count):
        return {'level': 'info', 'ts': nanos(t, 0)[:-4] + 'Z', 'caller': 'traceutil/trace.go:171', 'msg': 'trace[1932847561] range',
                'detail': f'{{range_begin:{key}; range_end:; response_count:{count}; response_revision:48211; }}', 'duration': '143.207ms',
                'start': iso(t), 'end': iso(t + timedelta(milliseconds=143)), 'steps': ['trace[1932847561] \'agreement among raft nodes before linearized '
                                                                                         'reading\'  (duration: 142.9ms)']}

    return [
        {'level': 'info', 'ts': nanos(at(7, 0), 0)[:-4] + 'Z', 'caller': 'embed/etcd.go:309', 'msg': 'starting an etcd server', 'etcd-version': '3.6.5',
         'name': 'control-plane-1', 'data-dir': '/var/lib/etcd', 'listen-client-urls': ['https://192.0.2.5:2379']},
        warn(at(8, 15, 2), '131.92ms', '/registry/secrets/test-files/', 'range_response_count:0 size:7'),
        warn(at(8, 15, 9), '142.95ms', '/registry/secrets/test-files/countryinfo-db', 'range_response_count:1 size:1412'),
        stats(at(8, 15, 9), '/registry/secrets/test-files/countryinfo-db', 1),
        {'level': 'info', 'ts': nanos(at(8, 20), 0)[:-4] + 'Z', 'caller': 'mvcc/kvstore_compaction.go:72', 'msg': 'finished scheduled compaction',
         'compact-revision': 48000, 'took': '3.812ms'},
    ]


def docker_json_file():
    return [{'log': combined(request) + '\n', 'stream': 'stdout', 'time': nanos(request[0], rng.randint(0, 999999))} for request in requests]


if __name__ == '__main__':
    cluster.mkdir(exist_ok=True)
    text, docs = envoy()
    files = {
        'istio_envoy_access.log': text, 'istio_envoy_access.jsonl': [json.dumps(d, separators=(',', ':')) for d in docs],
        'coredns.log': coredns(), 'kubelet.log': kubelet(), 'containerd.log': containerd(),
        'etcd.log': [json.dumps(e, separators=(',', ':')) for e in etcd()],
        f'docker_json_file/{FULL_ID}-json.log': [json.dumps(e, separators=(',', ':')) for e in docker_json_file()],
    }
    for name, lines in files.items():
        (cluster / name).parent.mkdir(parents=True, exist_ok=True)
        (cluster / name).write_text(''.join(line + '\n' for line in lines))
    assert any(ATTACKER in line for line in text) and NODE
    print('\n'.join(f'{name}: {len(lines)}' for name, lines in files.items()))
