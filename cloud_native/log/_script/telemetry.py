#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["opentelemetry-proto", "protobuf", "prometheus-client"]
# ///
# Telemetry of countryinfo during the incident, in telemetry/:
# - otlp_traces.json, otlp_metrics.json, otlp_logs.json: OTLP/HTTP JSON (ExportTrace/Metrics/LogsServiceRequest), parsed back with opentelemetry-proto
#   trace 1: the SQLi probe (db span with an error), trace 2: the command injection (/ping span -> exec span running the injected shell)
# - jaeger_traces.json (Jaeger query API JSON) and zipkin_v2.json: the same two traces
# - prometheus.txt (exposition format 0.0.4) and openmetrics.txt (with exemplars pointing at trace 2, _created, # EOF), parsed with prometheus_client
import hashlib
import json

from google.protobuf import json_format
from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest
from opentelemetry.proto.collector.metrics.v1.metrics_service_pb2 import ExportMetricsServiceRequest
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest
from prometheus_client.openmetrics.parser import text_string_to_metric_families as parse_openmetrics
from prometheus_client.parser import text_string_to_metric_families as parse_prometheus

from incident import ATTACKER, INJECTION, NODE, POD, POD_IP, at, out, requests

telemetry = out / 'telemetry'
SERVICE = 'countryinfo'
RESOURCE = {'service.name': SERVICE, 'service.version': '1.0.0', 'k8s.namespace.name': 'test-files', 'k8s.pod.name': POD, 'k8s.node.name': NODE,
            'host.name': POD}
SPAN_SERVER, SPAN_INTERNAL, SPAN_CLIENT = 2, 1, 3


def hex_id(label, length):
    return hashlib.sha256(label.encode()).hexdigest()[:length]


def ns(t, offset_ms=0):
    return int(t.timestamp() * 1e9) + offset_ms * 1_000_000


TRACES = [  # trace label, spans: (span label, parent label, name, kind, start, duration ms, attributes, error)
    ('sqli', [('sqli-server', None, 'GET /user', SPAN_SERVER, at(8, 10, 14), 18,
               {'http.request.method': 'GET', 'url.path': '/user', 'url.query': "name=' OR '1'='1", 'client.address': ATTACKER,
                'user_agent.original': 'sqlmap/1.9#stable (https://sqlmap.org)', 'http.response.status_code': 500}, True),
              ('sqli-db', 'sqli-server', 'SELECT countryinfo', SPAN_CLIENT, at(8, 10, 14, 2), 6,
               {'db.system.name': 'sqlite', 'db.query.text': "SELECT * FROM users WHERE name = '' OR '1'='1'", 'error.type': 'sqlite3.OperationalError'},
               True)]),
    ('injection', [('inj-server', None, 'GET /ping', SPAN_SERVER, at(8, 12, 5), 1200,
                    {'http.request.method': 'GET', 'url.path': '/ping', 'url.query': f'host={INJECTION}', 'client.address': ATTACKER,
                     'user_agent.original': 'curl/8.11.0', 'http.response.status_code': 200}, False),
                   ('inj-exec', 'inj-server', 'exec ping', SPAN_INTERNAL, at(8, 12, 5, 3), 1190,
                    {'process.executable.name': 'sh', 'process.command_line': f'ping -c 1 {INJECTION}', 'process.exit.code': 0}, False)]),
]


def attributes(values):
    result = []
    for key, value in values.items():
        kind = 'intValue' if isinstance(value, int) else 'stringValue'
        result.append({'key': key, 'value': {kind: str(value) if kind == 'intValue' else value}})
    return result


def otlp_traces():
    spans = []
    for trace, items in TRACES:
        for label, parent, name, kind, start, duration, attrs, error in items:
            span = {'traceId': hex_id(trace, 32), 'spanId': hex_id(label, 16), 'name': name, 'kind': kind, 'startTimeUnixNano': str(ns(start)),
                    'endTimeUnixNano': str(ns(start, duration)), 'attributes': attributes(attrs), 'status': {'code': 2 if error else 1}}
            if parent:
                span['parentSpanId'] = hex_id(parent, 16)
            if error:
                span['status']['message'] = attrs.get('error.type', 'HTTP 500')
            spans.append(span)
    return {'resourceSpans': [{'resource': {'attributes': attributes(RESOURCE)}, 'scopeSpans': [
        {'scope': {'name': 'opentelemetry.instrumentation.flask', 'version': '0.59b0'}, 'spans': spans}]}]}


def otlp_logs():
    records = [
        (at(8, 0), 9, 'INFO', 'server started', None, None),
        (at(8, 10, 14, 8), 17, 'ERROR', 'query failed: unrecognized token: "\'1\'=\'1\'"', 'sqli', 'sqli-db'),
        (at(8, 12, 5, 2), 9, 'INFO', f'ping host={INJECTION}', 'injection', 'inj-server'),
        (at(8, 20), 9, 'INFO', 'shutting down', None, None),
    ]
    log_records = []
    for t, severity, severity_text, message, trace, span in records:
        record = {'timeUnixNano': str(ns(t)), 'observedTimeUnixNano': str(ns(t, 1)), 'severityNumber': severity, 'severityText': severity_text,
                  'body': {'stringValue': message}, 'attributes': attributes({'client.address': ATTACKER} if trace else {})}
        if trace:
            record |= {'traceId': hex_id(trace, 32), 'spanId': hex_id(span, 16)}
        log_records.append(record)
    return {'resourceLogs': [{'resource': {'attributes': attributes(RESOURCE)}, 'scopeLogs': [{'scope': {'name': SERVICE}, 'logRecords': log_records}]}]}


def request_counts(until):
    counts = {}
    for t, _, _, _, status, _, _ in requests:
        if t <= until:
            counts[str(status)] = counts.get(str(status), 0) + 1
    return counts


def otlp_metrics():
    start, end = at(8, 0), at(8, 20)
    points = [{'attributes': attributes({'http.response.status_code': int(code)}), 'startTimeUnixNano': str(ns(start)), 'timeUnixNano': str(ns(end)),
               'asInt': str(count)} for code, count in sorted(request_counts(end).items())]
    transmit = [{'attributes': attributes({'network.io.direction': 'transmit'}), 'startTimeUnixNano': str(ns(start)), 'timeUnixNano': str(ns(at(8, 12 + n))),
                 'asInt': str(value)} for n, value in enumerate((84_000, 84_200, 160_000, 290_000, 396_200))]
    histogram = {'attributes': attributes({'http.route': '/ping'}), 'startTimeUnixNano': str(ns(start)), 'timeUnixNano': str(ns(end)), 'count': '1',
                 'sum': 1.2, 'bucketCounts': ['0', '0', '0', '1', '0'], 'explicitBounds': [0.05, 0.1, 0.5, 2.5],
                 'exemplars': [{'timeUnixNano': str(ns(at(8, 12, 5))), 'asDouble': 1.2, 'traceId': hex_id('injection', 32), 'spanId': hex_id('inj-server', 16)}]}
    metrics = [{'name': 'http.server.request.count', 'unit': '{request}', 'sum': {'dataPoints': points, 'aggregationTemporality': 2, 'isMonotonic': True}},
               {'name': 'k8s.pod.network.io', 'unit': 'By', 'sum': {'dataPoints': transmit, 'aggregationTemporality': 2, 'isMonotonic': True}},
               {'name': 'http.server.request.duration', 'unit': 's', 'histogram': {'dataPoints': [histogram], 'aggregationTemporality': 2}}]
    return {'resourceMetrics': [{'resource': {'attributes': attributes(RESOURCE)}, 'scopeMetrics': [{'scope': {'name': SERVICE}, 'metrics': metrics}]}]}


def jaeger():
    data = []
    for trace, items in TRACES:
        spans = []
        for label, parent, name, kind, start, duration, attrs, error in items:
            tags = [{'key': k, 'type': 'int64' if isinstance(v, int) else 'string', 'value': v} for k, v in attrs.items()]
            tags.append({'key': 'span.kind', 'type': 'string', 'value': {SPAN_SERVER: 'server', SPAN_CLIENT: 'client', SPAN_INTERNAL: 'internal'}[kind]})
            if error:
                tags.append({'key': 'error', 'type': 'bool', 'value': True})
            spans.append({'traceID': hex_id(trace, 32), 'spanID': hex_id(label, 16), 'operationName': name, 'flags': 1, 'startTime': ns(start) // 1000,
                          'duration': duration * 1000, 'tags': tags, 'logs': [], 'processID': 'p1', 'warnings': None,
                          'references': [{'refType': 'CHILD_OF', 'traceID': hex_id(trace, 32), 'spanID': hex_id(parent, 16)}] if parent else []})
        data.append({'traceID': hex_id(trace, 32), 'spans': spans, 'processes': {'p1': {'serviceName': SERVICE, 'tags': [
            {'key': k, 'type': 'string', 'value': v} for k, v in RESOURCE.items() if k != 'service.name']}}, 'warnings': None})
    return {'data': data, 'total': 0, 'limit': 0, 'offset': 0, 'errors': None}


def zipkin():
    spans = []
    for trace, items in TRACES:
        for label, parent, name, kind, start, duration, attrs, error in items:
            span = {'traceId': hex_id(trace, 32), 'id': hex_id(label, 16), 'name': name.lower(), 'timestamp': ns(start) // 1000, 'duration': duration * 1000,
                    'localEndpoint': {'serviceName': SERVICE, 'ipv4': POD_IP, 'port': 8080}, 'tags': {k: str(v) for k, v in attrs.items()}}
            if kind != SPAN_INTERNAL:
                span['kind'] = {SPAN_SERVER: 'SERVER', SPAN_CLIENT: 'CLIENT'}[kind]
            if kind == SPAN_SERVER:
                span['remoteEndpoint'] = {'ipv4': ATTACKER}
            if parent:
                span['parentId'] = hex_id(parent, 16)
            if error:
                span['tags']['error'] = attrs.get('error.type', '500')
            spans.append(span)
    return spans


def prometheus(openmetrics):
    """Prometheus text 0.0.4, or OpenMetrics 1.0 (family names without _total, _created per label set, exemplar, stateset, # EOF)."""
    end = at(8, 20)
    counter = 'http_requests' if openmetrics else 'http_requests_total'
    lines = [f'# HELP {counter} Requests handled by countryinfo.', f'# TYPE {counter} counter']
    for code, count in sorted(request_counts(end).items()):
        labels = f'{{code="{code}",method="GET",pod="{POD}"}}'
        lines.append(f'http_requests_total{labels} {count}')
        if openmetrics:
            lines.append(f'http_requests_created{labels} {at(8, 0).timestamp():.1f}')
    exemplar = f' # {{trace_id="{hex_id("injection", 32)}"}} 1.2 {at(8, 12, 5).timestamp():.3f}' if openmetrics else ''
    lines += ['# HELP http_request_duration_seconds Request latency.', '# TYPE http_request_duration_seconds histogram']
    for bound, count in (('0.05', 40), ('0.1', 45), ('0.5', 47), ('2.5', 48), ('+Inf', 48)):
        lines.append(f'http_request_duration_seconds_bucket{{le="{bound}"}} {count}' + (exemplar if bound == '2.5' else ''))
    transmit = 'container_network_transmit_bytes' if openmetrics else 'container_network_transmit_bytes_total'
    lines += ['http_request_duration_seconds_sum 3.71', 'http_request_duration_seconds_count 48',
              f'# HELP {transmit} Bytes sent by the pod.', f'# TYPE {transmit} counter',
              f'container_network_transmit_bytes_total{{namespace="test-files",pod="{POD}",interface="eth0"}} 396200',
              '# HELP process_open_fds Open file descriptors.', '# TYPE process_open_fds gauge', 'process_open_fds 23',
              '# HELP countryinfo_build_info Build information.', '# TYPE countryinfo_build_info gauge',
              'countryinfo_build_info{version="1.0.0",note="quote \\" backslash \\\\ newline \\n"} 1']
    if openmetrics:
        lines += ['# TYPE countryinfo_state stateset', '# HELP countryinfo_state Service state.', 'countryinfo_state{countryinfo_state="serving"} 0',
                  'countryinfo_state{countryinfo_state="compromised"} 1', '# EOF']
    return '\n'.join(lines) + '\n'


if __name__ == '__main__':
    telemetry.mkdir(exist_ok=True)
    otlp = {'otlp_traces.json': (otlp_traces(), ExportTraceServiceRequest), 'otlp_metrics.json': (otlp_metrics(), ExportMetricsServiceRequest),
            'otlp_logs.json': (otlp_logs(), ExportLogsServiceRequest)}
    for name, (document, message) in otlp.items():
        text = json.dumps(document, indent=1)
        json_format.Parse(text, message())
        (telemetry / name).write_text(text + '\n')
    (telemetry / 'jaeger_traces.json').write_text(json.dumps(jaeger(), indent=1) + '\n')
    (telemetry / 'zipkin_v2.json').write_text(json.dumps(zipkin(), indent=1) + '\n')
    for name, openmetrics, parse in (('prometheus.txt', False, parse_prometheus), ('openmetrics.txt', True, parse_openmetrics)):
        text = prometheus(openmetrics)
        families = {family.name: len(family.samples) for family in parse(text)}
        (telemetry / name).write_text(text)
        print(name, families)
