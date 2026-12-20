#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["cyclonedx-python-lib[json-validation]", "spdx-python-model", "cryptography"]
# ///
# Newer SBOM formats for countryinfo, in sbom/:
# - countryinfo.spdx3.json: SPDX 3.0.1 JSON-LD (core, software, security, build, ai, dataset profiles), checked with spdx-python-model
# - cbom.cdx.json: CycloneDX 1.6 CBOM of the crypto in this repo (chain leaf certificate, ECDSA P-256, PBKDF2/scrypt hashes from network/config,
#   deprecated MD5 and RSA PKCS#1 v1.5, TLS 1.2/1.3 cipher suites), validated with cyclonedx-python-lib's bundled 1.6 schema
# - mlbom.cdx.json: CycloneDX 1.6 ML-BOM: a log-anomaly model with model card, its training dataset, and the framework it depends on
import hashlib
import json
from pathlib import Path

import spdx_python_model
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

base = Path(__file__).resolve().parent.parent
repo = base.parent.parent
out = base / 'sbom'
CREATED = '2026-12-18T09:00:00Z'
NS = 'https://test-files.example/spdx/countryinfo/'
LEAF = repo / 'crypto/certificate/chain/leaf_cert.pem'


def spdx3():
    creation = '_:creation'
    ids = {name: NS + name for name in ('doc', 'tool', 'org', 'pkg', 'file-server', 'file-req', 'pkg-flask', 'vuln', 'vex', 'rel-contains',
                                        'rel-depends', 'build', 'rel-build', 'model', 'dataset', 'rel-trained', 'license')}
    server = (repo / 'cloud_native/log/_script/incident.py').read_bytes()
    graph = [
        {'type': 'CreationInfo', '@id': creation, 'specVersion': '3.0.1', 'created': CREATED, 'createdBy': [ids['org']], 'createdUsing': [ids['tool']]},
        {'type': 'Organization', 'spdxId': ids['org'], 'creationInfo': creation, 'name': 'Test Files'},
        {'type': 'Tool', 'spdxId': ids['tool'], 'creationInfo': creation, 'name': 'cloud_native/supply_chain/_script/sbom3.py'},
        {'type': 'SpdxDocument', 'spdxId': ids['doc'], 'creationInfo': creation, 'name': 'countryinfo 1.0.0',
         'profileConformance': ['core', 'software', 'security', 'build', 'ai', 'dataset', 'simpleLicensing'],
         'rootElement': [ids['pkg']], 'element': [v for k, v in ids.items() if k != 'doc']},
        {'type': 'software_Package', 'spdxId': ids['pkg'], 'creationInfo': creation, 'name': 'test-files-countryinfo', 'software_packageVersion': '1.0.0',
         'software_packageUrl': 'pkg:pypi/test-files-countryinfo@1.0.0', 'software_downloadLocation': 'https://test-files.example/countryinfo-1.0.0.tar.gz',
         'software_primaryPurpose': 'application', 'suppliedBy': ids['org'],
         'verifiedUsing': [{'type': 'Hash', 'algorithm': 'sha256', 'hashValue': hashlib.sha256(b'countryinfo-1.0.0').hexdigest()}]},
        {'type': 'software_File', 'spdxId': ids['file-server'], 'creationInfo': creation, 'name': 'server.py', 'software_primaryPurpose': 'source',
         'verifiedUsing': [{'type': 'Hash', 'algorithm': 'sha256', 'hashValue': hashlib.sha256(server).hexdigest()}]},
        {'type': 'software_File', 'spdxId': ids['file-req'], 'creationInfo': creation, 'name': 'requirements.txt', 'software_primaryPurpose': 'manifest'},
        {'type': 'software_Package', 'spdxId': ids['pkg-flask'], 'creationInfo': creation, 'name': 'flask', 'software_packageVersion': '3.1.2',
         'software_packageUrl': 'pkg:pypi/flask@3.1.2', 'software_primaryPurpose': 'library'},
        {'type': 'simplelicensing_LicenseExpression', 'spdxId': ids['license'], 'creationInfo': creation, 'simplelicensing_licenseExpression': 'MIT'},
        {'type': 'Relationship', 'spdxId': ids['rel-contains'], 'creationInfo': creation, 'from': ids['pkg'], 'relationshipType': 'contains',
         'to': [ids['file-server'], ids['file-req']], 'completeness': 'complete'},
        {'type': 'LifecycleScopedRelationship', 'spdxId': ids['rel-depends'], 'creationInfo': creation, 'from': ids['pkg'], 'relationshipType': 'dependsOn',
         'to': [ids['pkg-flask']], 'scope': 'runtime'},
        {'type': 'Relationship', 'spdxId': NS + 'rel-license', 'creationInfo': creation, 'from': ids['pkg'], 'relationshipType': 'hasConcludedLicense',
         'to': [ids['license']]},
        {'type': 'security_Vulnerability', 'spdxId': ids['vuln'], 'creationInfo': creation, 'name': 'CVE-2099-0001',
         'summary': 'Command injection in /ping', 'externalIdentifier': [{'type': 'ExternalIdentifier', 'externalIdentifierType': 'cve',
                                                                           'identifier': 'CVE-2099-0001'}],
         'security_publishedTime': '2026-12-18T09:00:00Z'},
        {'type': 'security_VexAffectedVulnAssessmentRelationship', 'spdxId': ids['vex'], 'creationInfo': creation, 'from': ids['vuln'],
         'relationshipType': 'affects', 'to': [ids['pkg']], 'security_assessedElement': ids['file-server'],
         'security_actionStatement': 'Upgrade to 1.0.1.', 'security_publishedTime': CREATED},
        {'type': 'build_Build', 'spdxId': ids['build'], 'creationInfo': creation, 'build_buildType': 'https://test-files.example/build/podman@v1',
         'build_buildId': 'countryinfo-1.0.0-1', 'build_buildStartTime': '2026-12-17T07:50:00Z', 'build_buildEndTime': '2026-12-17T07:52:00Z',
         'build_configSourceUri': ['https://github.test-files.example/test-files/countryinfo/blob/main/Containerfile']},
        {'type': 'Relationship', 'spdxId': ids['rel-build'], 'creationInfo': creation, 'from': ids['build'], 'relationshipType': 'hasOutput', 'to': [ids['pkg']]},
        {'type': 'ai_AIPackage', 'spdxId': ids['model'], 'creationInfo': creation, 'name': 'log-anomaly-detector', 'software_packageVersion': '0.3.0',
         'software_downloadLocation': 'https://test-files.example/models/log-anomaly-detector-0.3.0.onnx', 'software_primaryPurpose': 'model',
         'suppliedBy': ids['org'], 'releaseTime': CREATED, 'ai_typeOfModel': ['isolation forest'], 'ai_domain': ['security', 'log analysis'],
         'ai_informationAboutTraining': 'Trained on cloud_native/log access logs (normal traffic only).', 'ai_autonomyType': 'no',
         'ai_safetyRiskAssessment': 'low', 'ai_useSensitivePersonalInformation': 'no',
         'ai_metric': [{'type': 'DictionaryEntry', 'key': 'f1', 'value': '0.91'}]},
        {'type': 'dataset_DatasetPackage', 'spdxId': ids['dataset'], 'creationInfo': creation, 'name': 'countryinfo-access-logs',
         'software_downloadLocation': 'https://test-files.example/datasets/countryinfo-access-logs.jsonl', 'software_primaryPurpose': 'data',
         'releaseTime': CREATED, 'builtTime': CREATED, 'dataset_datasetType': ['text', 'timeseries'], 'dataset_datasetSize': 48,
         'dataset_confidentialityLevel': 'green', 'dataset_hasSensitivePersonalInformation': 'no', 'dataset_dataCollectionProcess': 'nginx access logs'},
        {'type': 'Relationship', 'spdxId': ids['rel-trained'], 'creationInfo': creation, 'from': ids['model'], 'relationshipType': 'trainedOn',
         'to': [ids['dataset']]},
    ]
    return {'@context': 'https://spdx.org/rdf/3.0.1/spdx-context.jsonld', '@graph': graph}


def validate_spdx3(path):
    """Offline check with the official spdx-python-model bindings: every element and property must deserialize, every reference must resolve.
    The full SHACL check (spdx3-validate) needs https://spdx.org/rdf/3.0.1/spdx-context.jsonld, which the sandbox does not allow."""
    model = spdx_python_model.v3_0_1
    objects = model.SHACLObjectSet()
    with path.open('rb') as f:
        model.JSONLDDeserializer().read(f, objects)
    missing = objects.link()
    if missing:
        raise ValueError(f'{path.name}: unresolved references {sorted(missing)}')
    return sorted(type(o).__name__ for o in objects.foreach())


def leaf_component():
    cert = x509.load_pem_x509_certificate(LEAF.read_bytes())
    fingerprint = cert.fingerprint(hashes.SHA256()).hex()
    der = cert.public_bytes(serialization.Encoding.DER)
    return {'type': 'cryptographic-asset', 'bom-ref': 'cert-leaf', 'name': cert.subject.rfc4514_string(),
            'hashes': [{'alg': 'SHA-256', 'content': hashlib.sha256(der).hexdigest()}],
            'cryptoProperties': {'assetType': 'certificate', 'certificateProperties': {
                'subjectName': cert.subject.rfc4514_string(), 'issuerName': cert.issuer.rfc4514_string(),
                'notValidBefore': cert.not_valid_before_utc.strftime('%Y-%m-%dT%H:%M:%SZ'), 'notValidAfter': cert.not_valid_after_utc.strftime('%Y-%m-%dT%H:%M:%SZ'),
                'signatureAlgorithmRef': 'alg-ecdsa-p256-sha256', 'subjectPublicKeyRef': 'key-leaf', 'certificateFormat': 'X.509',
                'certificateExtension': 'pem'}, 'oid': '2.5.4.3'},
            'properties': [{'name': 'test-files:path', 'value': 'crypto/certificate/chain/leaf_cert.pem'},
                           {'name': 'test-files:sha256-fingerprint', 'value': fingerprint}]}


def algorithm(ref, name, primitive, mode=None, curve=None, security=None, functions=(), oid=None, nist_level=None, padding=None, deprecated=False):
    properties = {'primitive': primitive, 'executionEnvironment': 'software-plain-ram', 'implementationPlatform': 'generic',
                  'cryptoFunctions': list(functions)}
    properties |= {k: v for k, v in {'mode': mode, 'curve': curve, 'classicalSecurityLevel': security, 'nistQuantumSecurityLevel': nist_level,
                                     'padding': padding}.items() if v is not None}
    component = {'type': 'cryptographic-asset', 'bom-ref': ref, 'name': name, 'cryptoProperties': {'assetType': 'algorithm', 'algorithmProperties': properties}}
    if oid:
        component['cryptoProperties']['oid'] = oid
    if deprecated:
        component['properties'] = [{'name': 'test-files:status', 'value': 'deprecated, do not use'}]
    return component


def cbom():
    components = [
        {'type': 'application', 'bom-ref': 'countryinfo', 'name': 'countryinfo', 'version': '1.0.0'},
        leaf_component(),
        {'type': 'cryptographic-asset', 'bom-ref': 'key-leaf', 'name': 'leaf public key', 'cryptoProperties': {
            'assetType': 'related-crypto-material', 'relatedCryptoMaterialProperties': {'type': 'public-key', 'algorithmRef': 'alg-ecdsa-p256-sha256',
                                                                                         'size': 256, 'format': 'PEM', 'state': 'active'}}},
        algorithm('alg-ecdsa-p256-sha256', 'ECDSA-P256-SHA256', 'signature', curve='secp256r1', security=128, functions=['sign', 'verify'],
                  oid='1.2.840.10045.4.3.2', nist_level=0),
        algorithm('alg-aes-256-gcm', 'AES-256-GCM', 'ae', mode='gcm', security=256, functions=['encrypt', 'decrypt'], oid='2.16.840.1.101.3.4.1.46', nist_level=1),
        algorithm('alg-chacha20-poly1305', 'ChaCha20-Poly1305', 'ae', security=256, functions=['encrypt', 'decrypt']),
        algorithm('alg-pbkdf2-sha256', 'PBKDF2-HMAC-SHA256 (Cisco type 8)', 'kdf', security=128, functions=['keyderive']),
        algorithm('alg-scrypt', 'scrypt N=16384 r=1 p=1 (Cisco type 9)', 'kdf', functions=['keyderive']),
        algorithm('alg-md5', 'MD5 (md5crypt, Cisco type 5)', 'hash', security=0, functions=['digest'], oid='1.2.840.113549.2.5', deprecated=True),
        algorithm('alg-rsa-pkcs1v15', 'RSA-2048 PKCS#1 v1.5 key transport', 'pke', security=112, functions=['encapsulate', 'decapsulate'],
                  oid='1.2.840.113549.1.1.1', padding='pkcs1v15', nist_level=0, deprecated=True),
        algorithm('alg-ml-kem-768', 'ML-KEM-768', 'kem', security=192, functions=['encapsulate', 'decapsulate'], oid='2.16.840.1.101.3.4.4.2', nist_level=3),
        {'type': 'cryptographic-asset', 'bom-ref': 'proto-tls13', 'name': 'TLS 1.3', 'cryptoProperties': {'assetType': 'protocol', 'protocolProperties': {
            'type': 'tls', 'version': '1.3', 'cipherSuites': [
                {'name': 'TLS_AES_256_GCM_SHA384', 'algorithms': ['alg-aes-256-gcm'], 'identifiers': ['0x13', '0x02']},
                {'name': 'TLS_CHACHA20_POLY1305_SHA256', 'algorithms': ['alg-chacha20-poly1305'], 'identifiers': ['0x13', '0x03']}],
            'cryptoRefArray': ['cert-leaf', 'alg-ml-kem-768']}}},
        {'type': 'cryptographic-asset', 'bom-ref': 'proto-tls12-rsa', 'name': 'TLS 1.2 RSA key exchange', 'cryptoProperties': {
            'assetType': 'protocol', 'protocolProperties': {'type': 'tls', 'version': '1.2', 'cipherSuites': [
                {'name': 'TLS_RSA_WITH_AES_128_GCM_SHA256', 'algorithms': ['alg-rsa-pkcs1v15'], 'identifiers': ['0x00', '0x9C']}]}},
         'properties': [{'name': 'test-files:capture', 'value': 'network/pcap/tls/'}]},
    ]
    dependencies = [{'ref': 'countryinfo', 'dependsOn': ['proto-tls13', 'proto-tls12-rsa', 'alg-pbkdf2-sha256', 'alg-scrypt', 'alg-md5']},
                    {'ref': 'proto-tls13', 'dependsOn': ['alg-aes-256-gcm', 'alg-chacha20-poly1305', 'cert-leaf', 'alg-ml-kem-768']},
                    {'ref': 'cert-leaf', 'dependsOn': ['alg-ecdsa-p256-sha256', 'key-leaf']}]
    return bom(components, dependencies, 'countryinfo')


def mlbom():
    components = [
        {'type': 'machine-learning-model', 'bom-ref': 'model', 'name': 'log-anomaly-detector', 'version': '0.3.0', 'purl': 'pkg:generic/log-anomaly-detector@0.3.0',
         'modelCard': {'modelParameters': {'approach': {'type': 'unsupervised'}, 'task': 'anomaly detection', 'architectureFamily': 'isolation forest',
                                           'modelArchitecture': 'IsolationForest(n_estimators=200)', 'datasets': [{'ref': 'dataset'}],
                                           'inputs': [{'format': 'nginx combined log line'}], 'outputs': [{'format': 'anomaly score 0..1'}]},
                       'quantitativeAnalysis': {'performanceMetrics': [{'type': 'f1', 'value': '0.91', 'slice': 'cloud_native/log incident'},
                                                                       {'type': 'false positive rate', 'value': '0.04'}]},
                       'considerations': {'users': ['SOC analysts'], 'useCases': ['flag unusual requests in access logs'],
                                          'technicalLimitations': ['trained on 48 requests; not for production'],
                                          'ethicalConsiderations': [{'name': 'client IPs are personal data', 'mitigationStrategy': 'documentation ranges only'}],
                                          'fairnessAssessments': [{'groupAtRisk': 'clients behind shared NAT', 'benefits': 'none',
                                                                   'harms': 'one bad client can flag the whole NAT', 'mitigationStrategy': 'score per request'}],
                                          'environmentalConsiderations': {'energyConsumptions': [{'activity': 'training', 'energyProviders': [
                                              {'organization': {'name': 'Test Files'}, 'energySource': 'hydropower', 'energyProvided': {'value': 0.002, 'unit': 'kWh'}}],
                                              'activityEnergyCost': {'value': 0.002, 'unit': 'kWh'}}]}}},
         'hashes': [{'alg': 'SHA-256', 'content': hashlib.sha256(b'log-anomaly-detector-0.3.0').hexdigest()}]},
        {'type': 'data', 'bom-ref': 'dataset', 'name': 'countryinfo-access-logs', 'data': [{'type': 'dataset', 'name': 'countryinfo-access-logs',
                                                                                          'classification': 'public', 'sensitiveData': ['client IP addresses'],
                                                                                          'governance': {'owners': [{'organization': {'name': 'Test Files'}}]},
                                                                                          'contents': {'url': 'https://test-files.example/datasets/countryinfo-access-logs.jsonl'}}]},
        {'type': 'framework', 'bom-ref': 'sklearn', 'name': 'scikit-learn', 'version': '1.8.0', 'purl': 'pkg:pypi/scikit-learn@1.8.0'},
    ]
    return bom(components, [{'ref': 'model', 'dependsOn': ['sklearn', 'dataset']}], 'model')


def bom(components, dependencies, root):
    serial = hashlib.sha256(json.dumps(components, sort_keys=True).encode()).hexdigest()
    document = {'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'serialNumber': f'urn:uuid:{serial[:8]}-{serial[8:12]}-4{serial[13:16]}-8{serial[17:20]}-{serial[20:32]}',
                'version': 1, 'metadata': {'timestamp': CREATED, 'tools': {'components': [{'type': 'application', 'name': 'sbom3.py'}]}},
                'components': [c for c in components if c['bom-ref'] != root], 'dependencies': dependencies}
    document['metadata']['component'] = next(c for c in components if c['bom-ref'] == root)
    return document


if __name__ == '__main__':
    out.mkdir(exist_ok=True)
    validator = JsonStrictValidator(SchemaVersion.V1_6)
    for name, document in {'cbom.cdx.json': cbom(), 'mlbom.cdx.json': mlbom()}.items():
        text = json.dumps(document, indent=2)
        error = validator.validate_str(text)
        if error:
            raise ValueError(f'{name}: {error}')
        (out / name).write_text(text + '\n')
    path = out / 'countryinfo.spdx3.json'
    path.write_text(json.dumps(spdx3(), indent=2) + '\n')
    validate_spdx3(path)
    print(sorted(p.name for p in out.iterdir()))
