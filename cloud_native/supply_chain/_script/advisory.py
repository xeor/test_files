#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["jsonschema", "referencing", "cvss", "packageurl-python"]
# ///
# Vulnerability data for one fictional bug (command injection in countryinfo's /ping, CWE-78, CVE-2099-0001, fixed in 1.0.1), in advisory/:
# osv.json, cve_record.json (CVE JSON 5), csaf_vex.json (CSAF 2.0 VEX); each validated against its official schema fetched from GitHub
# (first.org CVSS schemas resolved from the CVE schema repo's copies). cvss_vectors.json: valid and invalid v2/v3.0/v3.1/v4.0 vectors with scores
# or errors from the `cvss` library. purl.txt / cpe.txt: valid and invalid identifiers, results in expected.json.
import json
import re
import urllib.request
from importlib.metadata import version

import cvss
import referencing
from cvss.exceptions import CVSSError
from jsonschema.validators import validator_for
from packageurl import PackageURL
from pathlib import Path

out = Path(__file__).resolve().parent.parent / 'advisory'
CVE_SCHEMA_BASE = 'https://raw.githubusercontent.com/CVEProject/cve-schema/main/schema/'
SCHEMAS = {'osv.json': 'https://raw.githubusercontent.com/ossf/osv-schema/main/validation/schema.json',
           'cve_record.json': CVE_SCHEMA_BASE + 'CVE_Record_Format.json',
           'csaf_vex.json': 'https://raw.githubusercontent.com/oasis-tcs/csaf/master/csaf_2.0/json_schema/csaf_json_schema.json'}
PUBLISHED, MODIFIED = '2026-12-18T09:00:00Z', '2026-12-19T09:00:00Z'
CVE_ID = 'CVE-2099-0001'
PURL = 'pkg:pypi/test-files-countryinfo'
CVSS31 = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
CVSS40 = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'
SUMMARY = 'Command injection in the /ping endpoint of test-files-countryinfo'
DETAILS = ('The host parameter of GET /ping is passed to a shell. A remote attacker can run commands as the service user, for example '
           'host=127.0.0.1;id. Fictional advisory for test data.')


def fetch(url):
    with urllib.request.urlopen(url, timeout=30) as response:
        return json.loads(response.read())


def retrieve(uri):
    if uri.startswith('file:'):
        url = CVE_SCHEMA_BASE + uri[len('file:'):]
    elif uri.startswith('https://www.first.org/cvss/'):
        url = CVE_SCHEMA_BASE + 'imports/cvss/' + uri.rsplit('/', 1)[1]
    else:
        url = uri
    return referencing.Resource.from_contents(fetch(url), default_specification=referencing.jsonschema.DRAFT7)


def validate(name, document):
    schema = fetch(SCHEMAS[name])
    registry = referencing.Registry(retrieve=retrieve)
    validator = validator_for(schema)(schema, registry=registry)
    errors = sorted(validator.iter_errors(document), key=lambda e: list(e.absolute_path))
    if errors:
        raise ValueError(f'{name}: ' + '; '.join(f'{list(e.absolute_path)}: {e.message[:200]}' for e in errors[:5]))


def osv():
    return {'schema_version': '1.7.0', 'id': 'x_TEST-2099-0001', 'modified': MODIFIED, 'published': PUBLISHED, 'aliases': [CVE_ID], 'summary': SUMMARY,
            'details': DETAILS, 'severity': [{'type': 'CVSS_V3', 'score': CVSS31}, {'type': 'CVSS_V4', 'score': CVSS40}],
            'affected': [{'package': {'ecosystem': 'PyPI', 'name': 'test-files-countryinfo', 'purl': PURL},
                          'ranges': [{'type': 'ECOSYSTEM', 'events': [{'introduced': '0'}, {'fixed': '1.0.1'}]}], 'versions': ['1.0.0'],
                          'ecosystem_specific': {'endpoints': ['/ping']}},
                         {'package': {'ecosystem': 'GIT', 'name': 'https://github.test-files.example/test-files/countryinfo'}, 'ranges': [
                             {'type': 'GIT', 'repo': 'https://github.test-files.example/test-files/countryinfo',
                              'events': [{'introduced': '0'}, {'fixed': '0f1e2d3c4b5a69788796a5b4c3d2e1f0a9b8c7d6'}]}]}],
            'references': [{'type': 'ADVISORY', 'url': 'https://test-files.example/advisories/TEST-2099-0001'},
                           {'type': 'FIX', 'url': 'https://github.test-files.example/test-files/countryinfo/commit/0f1e2d3c4b5a69788796a5b4c3d2e1f0a9b8c7d6'}],
            'database_specific': {'cwe_ids': ['CWE-78'], 'source': 'test_files'}}


def cve_record():
    org = '00000000-0000-4000-8000-000000000a01'
    return {'dataType': 'CVE_RECORD', 'dataVersion': '5.1', 'cveMetadata': {
        'cveId': CVE_ID, 'assignerOrgId': org, 'assignerShortName': 'test-files', 'state': 'PUBLISHED', 'datePublished': PUBLISHED, 'dateUpdated': MODIFIED,
        'dateReserved': '2026-12-17T12:00:00Z'},
        'containers': {'cna': {
            'providerMetadata': {'orgId': org, 'shortName': 'test-files', 'dateUpdated': MODIFIED}, 'title': SUMMARY,
            'descriptions': [{'lang': 'en', 'value': DETAILS}],
            'affected': [{'vendor': 'Test Files', 'product': 'countryinfo', 'packageName': 'test-files-countryinfo', 'collectionURL': 'https://pypi.org',
                          'defaultStatus': 'unaffected', 'versions': [{'version': '0', 'lessThan': '1.0.1', 'versionType': 'semver', 'status': 'affected'}]}],
            'problemTypes': [{'descriptions': [{'lang': 'en', 'type': 'CWE', 'cweId': 'CWE-78',
                                                'description': 'CWE-78 Improper Neutralization of Special Elements used in an OS Command'}]}],
            'metrics': [{'cvssV3_1': {'version': '3.1', 'vectorString': CVSS31, 'baseScore': score(CVSS31), 'baseSeverity': 'CRITICAL',
                                      'attackVector': 'NETWORK', 'attackComplexity': 'LOW', 'privilegesRequired': 'NONE', 'userInteraction': 'NONE',
                                      'scope': 'UNCHANGED', 'confidentialityImpact': 'HIGH', 'integrityImpact': 'HIGH', 'availabilityImpact': 'HIGH'}},
                        {'cvssV4_0': {'version': '4.0', 'vectorString': CVSS40, 'baseScore': score(CVSS40), 'baseSeverity': 'CRITICAL'}}],
            'references': [{'url': 'https://test-files.example/advisories/TEST-2099-0001', 'tags': ['vendor-advisory']}]}}}


def csaf_vex():
    product = 'CSAFPID-0001'
    fixed = 'CSAFPID-0002'
    return {'document': {
        'category': 'csaf_vex', 'csaf_version': '2.0', 'title': SUMMARY, 'lang': 'en',
        'publisher': {'category': 'vendor', 'name': 'Test Files', 'namespace': 'https://test-files.example'},
        'notes': [{'category': 'summary', 'title': 'Summary', 'text': DETAILS}],
        'tracking': {'id': 'TEST-2099-0001', 'status': 'final', 'version': '2', 'initial_release_date': PUBLISHED, 'current_release_date': MODIFIED,
                     'revision_history': [{'date': PUBLISHED, 'number': '1', 'summary': 'Initial'}, {'date': MODIFIED, 'number': '2', 'summary': 'CVSS 4.0 added'}]}},
        'product_tree': {'branches': [{'category': 'vendor', 'name': 'Test Files', 'branches': [{'category': 'product_name', 'name': 'countryinfo', 'branches': [
            {'category': 'product_version', 'name': '1.0.0', 'product': {'product_id': product, 'name': 'countryinfo 1.0.0',
                                                                          'product_identification_helper': {'purl': f'{PURL}@1.0.0'}}},
            {'category': 'product_version', 'name': '1.0.1', 'product': {'product_id': fixed, 'name': 'countryinfo 1.0.1',
                                                                          'product_identification_helper': {'purl': f'{PURL}@1.0.1'}}}]}]}]},
        'vulnerabilities': [{'cve': CVE_ID, 'cwe': {'id': 'CWE-78', 'name': "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')"},
                             'notes': [{'category': 'description', 'text': DETAILS}],
                             'product_status': {'known_affected': [product], 'fixed': [fixed]},
                             'remediations': [{'category': 'vendor_fix', 'details': 'Upgrade to 1.0.1.', 'product_ids': [product]}],
                             'scores': [{'products': [product], 'cvss_v3': {'version': '3.1', 'vectorString': CVSS31, 'baseScore': score(CVSS31),
                                                                            'baseSeverity': 'CRITICAL'}}],
                             'threats': [{'category': 'impact', 'details': 'Remote command execution as the service user.', 'product_ids': [product]}]}]}


def score(vector):
    if vector.startswith('CVSS:4.0/'):
        return cvss.CVSS4(vector).base_score
    if vector.startswith('CVSS:3'):
        return float(cvss.CVSS3(vector).base_score)
    return float(cvss.CVSS2(vector).base_score)


VECTORS = {
    'valid': ['AV:N/AC:L/Au:N/C:C/I:C/A:C', 'AV:L/AC:H/Au:M/C:N/I:P/A:N/E:U/RL:OF/RC:C', 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
              CVSS31, 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H', 'CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N',
              'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C/CR:H/MAV:A', CVSS40,
              'CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:A/VC:H/VI:L/VA:N/SC:L/SI:N/SA:N/E:P', 'CVSS:4.0/AV:L/AC:H/AT:N/PR:H/UI:P/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N'],
    'invalid': ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H', 'CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
                'CVSS:3.2/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'cvss:3.1/av:n/ac:l/pr:n/ui:n/s:u/c:h/i:h/a:h', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/',
                'CVSS:4.0/AV:N/AC:L/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N', 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:Z',
                'AV:N/AC:L/Au:N/C:C/I:C', 'AV:N/AC:L/Au:N/C:C/I:C/A:X', '9.8', ''],
}


def classify(vector):
    try:
        if vector.startswith('CVSS:4.0/'):
            item = cvss.CVSS4(vector)
            return {'version': '4.0', 'score': item.base_score, 'severity': item.severity}
        if vector.startswith('CVSS:3'):
            item = cvss.CVSS3(vector)
            return {'version': vector[5:8], 'scores (base, temporal, environmental)': [None if s is None else float(s) for s in item.scores()],
                    'severities': list(item.severities())}
        item = cvss.CVSS2(vector)
        return {'version': '2.0', 'scores (base, temporal, environmental)': [None if s is None else float(s) for s in item.scores()]}
    except CVSSError as error:
        return {'error': f'{type(error).__name__}: {error}'}


PURLS = {'valid': ['pkg:pypi/test-files-countryinfo@1.0.0', 'pkg:npm/%40test-files/countryinfo@1.0.0', 'pkg:maven/com.testfiles/countryinfo@1.0.0?type=jar',
                   'pkg:golang/github.com/test-files/countryinfo@v1.0.0#cmd/server', 'pkg:deb/debian/nginx@1.26.3-3?arch=arm64&distro=trixie',
                   'pkg:oci/countryinfo@sha256%3A' + '0' * 64 + '?repository_url=registry.test-files.example/test-files',
                   'pkg:github/test-files/countryinfo@0f1e2d3c', 'pkg:generic/openssl@3.5.4?download_url=https://test-files.example/openssl.tar.gz',
                   'pkg:cargo/countryinfo@0.1.0', 'pkg:docker/library/nginx@1.29?arch=amd64'],
         'invalid': ['pypi/test-files-countryinfo@1.0.0', 'pkg:/countryinfo@1.0.0', 'pkg:pypi/@1.0.0', 'pkg:pypi', 'pkg:pypi/countryinfo@1.0.0?=x',
                     'pkg:maven/countryinfo@1.0.0', 'pkg:1pypi/countryinfo@1.0.0', 'pkg:pypi/count ryinfo@1.0.0']}

PURL_NOTES = {'pkg:pypi/countryinfo@1.0.0?=x': 'empty qualifier key', 'pkg:maven/countryinfo@1.0.0': 'maven requires a namespace (groupId)',
              'pkg:pypi/count ryinfo@1.0.0': 'space must be percent-encoded', 'pkg:1pypi/countryinfo@1.0.0': 'type must not start with a digit',
              'pkg:pypi': 'name required', 'pkg:pypi/@1.0.0': 'name required', 'pkg:/countryinfo@1.0.0': 'type required',
              'pypi/test-files-countryinfo@1.0.0': 'scheme pkg: required'}
assert set(PURL_NOTES) == set(PURLS['invalid'])

CPE23 = re.compile(r'''cpe:2\.3:[aho\*\-](:(((\?*|\*?)([a-zA-Z0-9\-\._]|(\\[\\\*\?!"#$%&'\(\)\+,/:;<=>@\[\]\^`\{\|}~]))+(\?*|\*?))|[\*\-])){5}'''
                   r'''(:(([a-zA-Z]{2,3}(-([a-zA-Z]{2}|[0-9]{3}))?)|[\*\-]))(:(((\?*|\*?)([a-zA-Z0-9\-\._]|(\\[\\\*\?!"#$%&'\(\)\+,/:;<=>@\[\]\^`\{\|}~]))+'''
                   r'''(\?*|\*?))|[\*\-])){4}''')
CPES = {'valid': ['cpe:2.3:a:test-files:countryinfo:1.0.0:*:*:*:*:python:*:*', 'cpe:2.3:a:f5:nginx:1.26.3:*:*:*:*:*:*:*',
                  'cpe:2.3:o:debian:debian_linux:13.0:*:*:*:*:*:*:*', 'cpe:2.3:h:test-files:sensor:-:*:*:*:*:*:*:*',
                  'cpe:2.3:a:test-files:count\\:ryinfo:1.0.0:*:*:en-us:*:*:*:*', 'cpe:2.3:a:test-files:countryinfo:1.0.*:*:*:*:*:*:*:*'],
        'invalid': ['cpe:2.3:x:test-files:countryinfo:1.0.0:*:*:*:*:*:*:*', 'cpe:2.3:a:test-files:countryinfo:1.0.0', 'cpe:/a:test-files:countryinfo:1.0.0',
                    'cpe:2.3:a:test files:countryinfo:1.0.0:*:*:*:*:*:*:*', 'cpe:2.2:a:test-files:countryinfo:1.0.0:*:*:*:*:*:*:*',
                    'cpe:2.3:a:test-files:countryinfo:1.0.0:*:*:english:*:*:*:*']}


def purl_result(value):
    try:
        return {'parsed': PackageURL.from_string(value).to_dict(encode=True)}
    except ValueError as error:
        return {'error': str(error)}


if __name__ == '__main__':
    out.mkdir(exist_ok=True)
    documents = {'osv.json': osv(), 'cve_record.json': cve_record(), 'csaf_vex.json': csaf_vex()}
    for name, document in documents.items():
        validate(name, document)
        (out / name).write_text(json.dumps(document, indent=2) + '\n')
    vectors = {kind: {vector: classify(vector) for vector in items} for kind, items in VECTORS.items()}
    mismatched = [v for v in VECTORS['valid'] if 'error' in vectors['valid'][v]] + [v for v in VECTORS['invalid'] if 'error' not in vectors['invalid'][v]]
    (out / 'cvss_vectors.json').write_text(json.dumps({'library': f'cvss {version("cvss")}', **vectors, 'not as labelled': mismatched}, indent=1) + '\n')
    (out / 'purl.txt').write_text(''.join(p + '\n' for kind in ('valid', 'invalid') for p in PURLS[kind]))
    (out / 'cpe.txt').write_text(''.join(c + '\n' for kind in ('valid', 'invalid') for c in CPES[kind]))
    expected = {'schemas': SCHEMAS, 'purl (packageurl-python ' + version('packageurl-python') + ')': {
        kind: {p: purl_result(p) for p in items} for kind, items in PURLS.items()},
        'cpe (CPE 2.3 formatted-string regex, NISTIR 7695)': {kind: {c: bool(CPE23.fullmatch(c)) for c in items} for kind, items in CPES.items()},
        'cvss not as labelled': mismatched}
    purls = expected['purl (packageurl-python ' + version('packageurl-python') + ')']
    expected['purl spec violations packageurl-python accepts'] = {p: PURL_NOTES[p] for p in PURLS['invalid'] if 'error' not in purls['invalid'][p]}
    (out / 'expected.json').write_text(json.dumps(expected, indent=1) + '\n')
    print(json.dumps({'cvss not as labelled': mismatched, 'purl': {k: [p for p, r in v.items() if ('error' in r) != (k == 'invalid')]
                                                                      for k, v in expected['purl (packageurl-python ' + version('packageurl-python') + ')'].items()},
                      'cpe': {k: [c for c, ok in v.items() if ok != (k == 'valid')]
                              for k, v in expected['cpe (CPE 2.3 formatted-string regex, NISTIR 7695)'].items()}}, indent=1))
