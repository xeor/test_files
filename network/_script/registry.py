#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.13"
# ///
# WHOIS (RFC 3912 text) and RDAP (RFC 9083 JSON) responses in registry/, by hand, documentation names/addresses/ASNs only:
# WHOIS: thin registry and thick registrar (GDPR redacted) domain records, RIPE RPSL inetnum + aut-num, ARIN NetRange, "No match".
# RDAP: domain (RFC 9537 redaction, secureDNS, nameservers), IP network, autnum, entity, nameserver, 404 error, help, domain search.
import json
from pathlib import Path

out = Path(__file__).resolve().parent.parent / 'registry'
DOMAIN = 'test-files.example'
CONFORMANCE = ['rdap_level_0', 'redacted', 'icann_rdap_response_profile_1', 'icann_rdap_technical_implementation_guide_1']
TERMS = {'title': 'Terms of Use', 'description': ['Test data. Service subject to the terms of use.'],
         'links': [{'value': 'https://rdap.test-files.example/help', 'rel': 'terms-of-service', 'href': 'https://rdap.test-files.example/terms', 'type': 'text/html'}]}
EVENTS = [{'eventAction': 'registration', 'eventDate': '2013-06-24T12:00:00Z'}, {'eventAction': 'expiration', 'eventDate': '2033-06-24T12:00:00Z'},
          {'eventAction': 'last changed', 'eventDate': '2026-01-01T00:00:00Z'}, {'eventAction': 'last update of RDAP database', 'eventDate': '2026-12-20T12:00:00Z'}]

WHOIS = {
    'whois_domain_registry_thin.txt': '''   Domain Name: TEST-FILES.EXAMPLE
   Registry Domain ID: 2013062401_DOMAIN_EXAMPLE-VRSN
   Registrar WHOIS Server: whois.registrar.test-files.example
   Registrar URL: http://www.registrar.test-files.example
   Updated Date: 2026-01-01T00:00:00Z
   Creation Date: 2013-06-24T12:00:00Z
   Registry Expiry Date: 2033-06-24T12:00:00Z
   Registrar: Test Files Registrar, Inc.
   Registrar IANA ID: 9999
   Registrar Abuse Contact Email: abuse@registrar.test-files.example
   Registrar Abuse Contact Phone: +47.00000000
   Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
   Domain Status: serverDeleteProhibited https://icann.org/epp#serverDeleteProhibited
   Name Server: NS1.TEST-FILES.EXAMPLE
   Name Server: NS2.TEST-FILES.EXAMPLE
   DNSSEC: signedDelegation
   DNSSEC DS Data: 12345 13 2 3A8F0E9C6B0C2A1D4E5F60718293A4B5C6D7E8F9011223344556677889900AAB
   URL of the ICANN Whois Inaccuracy Complaint Form: https://www.icann.org/wicf/
>>> Last update of whois database: 2026-12-20T12:00:00Z <<<

For more information on Whois status codes, please visit https://icann.org/epp

NOTICE: Test data. The expiration date displayed in this record is the date the
registrar's sponsorship of the domain name registration in the registry is
currently set to expire.
''',
    'whois_domain_registrar_redacted.txt': f'''Domain Name: {DOMAIN}
Registry Domain ID: 2013062401_DOMAIN_EXAMPLE-VRSN
Registrar WHOIS Server: whois.registrar.test-files.example
Registrar URL: http://www.registrar.test-files.example
Updated Date: 2026-01-01T00:00:00Z
Creation Date: 2013-06-24T12:00:00Z
Registrar Registration Expiration Date: 2033-06-24T12:00:00Z
Registrar: Test Files Registrar, Inc.
Registrar IANA ID: 9999
Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
Registry Registrant ID: REDACTED FOR PRIVACY
Registrant Name: REDACTED FOR PRIVACY
Registrant Organization: Test Files AS
Registrant Street: REDACTED FOR PRIVACY
Registrant City: REDACTED FOR PRIVACY
Registrant State/Province: Oslo
Registrant Postal Code: REDACTED FOR PRIVACY
Registrant Country: NO
Registrant Phone: REDACTED FOR PRIVACY
Registrant Email: Please query the RDDS service of the Registrar of Record identified in this output for information on how to contact the Registrant, Admin, or Tech contact of the queried domain name.
Registry Admin ID: REDACTED FOR PRIVACY
Admin Name: REDACTED FOR PRIVACY
Admin Email: REDACTED FOR PRIVACY
Registry Tech ID: REDACTED FOR PRIVACY
Tech Name: REDACTED FOR PRIVACY
Tech Email: REDACTED FOR PRIVACY
Name Server: ns1.{DOMAIN}
Name Server: ns2.{DOMAIN}
DNSSEC: signedDelegation
Registrar Abuse Contact Email: abuse@registrar.test-files.example
Registrar Abuse Contact Phone: +47.00000000
URL of the ICANN WHOIS Data Problem Reporting System: http://wdprs.internic.net/
>>> Last update of WHOIS database: 2026-12-20T12:00:00Z <<<
''',
    'whois_ip_ripe_inetnum.txt': '''% This is the RIPE Database query service.
% The objects are in RPSL format.
%
% The RIPE Database is subject to Terms and Conditions.
% See https://docs.db.ripe.net/terms-conditions.html

% Note: this output has been filtered.
%       To receive output for a database update, use the "-B" flag.

% Information related to '192.0.2.0 - 192.0.2.255'

% Abuse contact for '192.0.2.0 - 192.0.2.255' is 'abuse@test-files.example'

inetnum:        192.0.2.0 - 192.0.2.255
netname:        TEST-FILES-NET
descr:          Test Files office LAN
country:        NO
admin-c:        TF1-TEST
tech-c:         TF1-TEST
status:         ASSIGNED PA
mnt-by:         TEST-FILES-MNT
created:        2013-06-24T12:00:00Z
last-modified:  2026-01-01T00:00:00Z
source:         RIPE # Filtered

role:           Test Files NOC
address:        Testveien 1
address:        0001 Oslo
address:        NORWAY
abuse-mailbox:  abuse@test-files.example
nic-hdl:        TF1-TEST
mnt-by:         TEST-FILES-MNT
created:        2013-06-24T12:00:00Z
last-modified:  2026-01-01T00:00:00Z
source:         RIPE # Filtered

% Information related to '192.0.2.0/24AS64500'

route:          192.0.2.0/24
descr:          Test Files
origin:         AS64500
mnt-by:         TEST-FILES-MNT
created:        2013-06-24T12:00:00Z
last-modified:  2026-01-01T00:00:00Z
source:         RIPE

% This query was served by the RIPE Database Query Service version 1.120 (TEST)

''',
    'whois_asn_ripe_autnum.txt': '''% This is the RIPE Database query service.
% The objects are in RPSL format.

% Information related to 'AS64500'

aut-num:        AS64500
as-name:        TEST-FILES-AS
descr:          Test Files
import:         from AS64501 accept ANY
export:         to AS64501 announce AS64500
mp-import:      afi ipv6.unicast from AS65551 accept ANY
mp-export:      afi ipv6.unicast to AS65551 announce AS64500
admin-c:        TF1-TEST
tech-c:         TF1-TEST
status:         ASSIGNED
mnt-by:         TEST-FILES-MNT
created:        2013-06-24T12:00:00Z
last-modified:  2026-01-01T00:00:00Z
source:         RIPE

''',
    'whois_ip_arin_netrange.txt': '''#
# ARIN WHOIS data and services are subject to the Terms of Use
# available at: https://www.arin.net/resources/registry/whois/tou/
#

NetRange:       198.51.100.0 - 198.51.100.255
CIDR:           198.51.100.0/24
NetName:        TEST-NET-2
NetHandle:      NET-198-51-100-0-1
Parent:         NET198 (NET-198-0-0-0-0)
NetType:        IANA Special Use
OriginAS:       AS64501
Organization:   Test Files Upstream (TFU-1)
RegDate:        2013-06-24
Updated:        2026-01-01
Comment:        Documentation range (RFC 5737). Test data.
Ref:            https://rdap.arin.net/registry/ip/198.51.100.0

OrgName:        Test Files Upstream
OrgId:          TFU-1
Address:        1 Example Way
City:           Example City
StateProv:      VA
PostalCode:     00000
Country:        US
RegDate:        2013-06-24
Updated:        2026-01-01

OrgAbuseHandle: ABUSE-TFU-ARIN
OrgAbuseName:   Abuse
OrgAbusePhone:  +1-000-000-0000
OrgAbuseEmail:  abuse@test-files.example

#
# ARIN WHOIS data and services are subject to the Terms of Use
#
''',
    'whois_no_match.txt': f'No match for "NOT-REGISTERED.{DOMAIN.upper()}".\n>>> Last update of whois database: 2026-12-20T12:00:00Z <<<\n',
}


def vcard(name, kind='individual', org=None, email=None, address=None):
    card = [['version', {}, 'text', '4.0'], ['fn', {}, 'text', name], ['kind', {}, 'text', kind]]
    if org:
        card.append(['org', {}, 'text', org])
    if email:
        card.append(['email', {}, 'text', email])
    if address:
        card.append(['adr', {'cc': address[-1]}, 'text', ['', '', *address[:-1], address[-1]]])
    return ['vcard', card]


def entity(handle, roles, card, **extra):
    return {'objectClassName': 'entity', 'handle': handle, 'roles': roles, 'vcardArray': card, **extra}


def base(**body):
    return {'rdapConformance': CONFORMANCE, **body, 'notices': [TERMS]}


REGISTRAR = entity('9999', ['registrar'], vcard('Test Files Registrar, Inc.', 'org'), publicIds=[{'type': 'IANA Registrar ID', 'identifier': '9999'}],
                   entities=[entity('', ['abuse'], vcard('Abuse', 'group', email='abuse@registrar.test-files.example'))])
REGISTRANT = entity('', ['registrant'], vcard('', org='Test Files AS', address=['', '', 'Oslo', '', 'NO']), remarks=[
    {'title': 'REDACTED FOR PRIVACY', 'type': 'object redacted due to authorization', 'description': ['Some of the data in this object has been removed.']}])
NAMESERVERS = [{'objectClassName': 'nameserver', 'ldhName': f'ns{n}.{DOMAIN}', 'ipAddresses': {'v4': [f'192.0.2.{52 + n}'], 'v6': [f'2001:db8::5{n}']}}
               for n in (1, 2)]

RDAP = {
    'rdap_domain.json': base(
        objectClassName='domain', handle='2013062401_DOMAIN_EXAMPLE-VRSN', ldhName=DOMAIN, unicodeName=DOMAIN,
        status=['client transfer prohibited', 'server delete prohibited', 'active'], events=EVENTS, entities=[REGISTRAR, REGISTRANT], nameservers=NAMESERVERS,
        secureDNS={'delegationSigned': True, 'dsData': [{'keyTag': 12345, 'algorithm': 13, 'digestType': 2,
                                                          'digest': '3A8F0E9C6B0C2A1D4E5F60718293A4B5C6D7E8F9011223344556677889900AAB'}]},
        redacted=[{'name': {'type': 'Registrant Name'}, 'prePath': "$.entities[?(@.roles[0]=='registrant')].vcardArray[1][?(@[0]=='fn')][3]",
                   'pathLang': 'jsonpath', 'method': 'emptyValue', 'reason': {'type': 'Server policy'}},
                  {'name': {'type': 'Registrant Email'}, 'prePath': "$.entities[?(@.roles[0]=='registrant')].vcardArray[1][?(@[0]=='email')]",
                   'method': 'removal', 'reason': {'type': 'Server policy'}},
                  {'name': {'type': 'Registrant Street'}, 'prePath': "$.entities[?(@.roles[0]=='registrant')].vcardArray[1][?(@[0]=='adr')][3][:3]",
                   'method': 'emptyValue', 'reason': {'type': 'Server policy'}}],
        links=[{'value': f'https://rdap.test-files.example/domain/{DOMAIN}', 'rel': 'self', 'href': f'https://rdap.test-files.example/domain/{DOMAIN}',
                'type': 'application/rdap+json'},
               {'value': f'https://rdap.test-files.example/domain/{DOMAIN}', 'rel': 'related',
                'href': f'https://rdap.registrar.test-files.example/domain/{DOMAIN}', 'type': 'application/rdap+json'}]),
    'rdap_ip_network.json': base(
        objectClassName='ip network', handle='NET-198-51-100-0-1', startAddress='198.51.100.0', endAddress='198.51.100.255', ipVersion='v4',
        name='TEST-NET-2', type='IANA Special Use', country='US', parentHandle='NET-198-0-0-0-0', status=['active'],
        cidr0_cidrs=[{'v4prefix': '198.51.100.0', 'length': 24}], events=EVENTS[:1] + EVENTS[2:3],
        entities=[entity('TFU-1', ['registrant'], vcard('Test Files Upstream', 'org', address=['1 Example Way', 'Example City', 'VA', '00000', 'US']),
                         entities=[entity('ABUSE-TFU-ARIN', ['abuse'], vcard('Abuse', 'group', email='abuse@test-files.example'))])]),
    'rdap_autnum.json': base(
        objectClassName='autnum', handle='AS64500', startAutnum=64500, endAutnum=64500, name='TEST-FILES-AS', type='DIRECT ALLOCATION', status=['active'],
        country='NO', events=EVENTS[:1] + EVENTS[2:3], entities=[entity('TF1-TEST', ['administrative', 'technical', 'abuse'],
                                                                         vcard('Test Files NOC', 'group', email='abuse@test-files.example'))]),
    'rdap_entity.json': base(**entity('TF1-TEST', ['administrative'], vcard('Test Files NOC', 'group', org='Test Files AS', email='noc@test-files.example',
                                                                       address=['Testveien 1', 'Oslo', '', '0001', 'NO'])), events=EVENTS[:1]),
    'rdap_nameserver.json': base(**NAMESERVERS[0], handle='NS1_TEST-FILES', status=['active'], events=EVENTS[:1]),
    'rdap_error_404.json': {'rdapConformance': ['rdap_level_0'], 'errorCode': 404, 'title': 'Not Found',
                            'description': [f'The domain not-registered.{DOMAIN} was not found.']},
    'rdap_help.json': base(),
    'rdap_domain_search.json': base(domainSearchResults=[{'objectClassName': 'domain', 'ldhName': name, 'handle': handle}
                                                         for name, handle in ((DOMAIN, '2013062401_DOMAIN_EXAMPLE-VRSN'), (f'www.{DOMAIN}', '2013062402_DOMAIN_EXAMPLE-VRSN'))],
                                    paging_metadata={'totalCount': 2, 'pageSize': 50, 'pageNumber': 1}),
}


def check(name, document):
    if 'errorCode' in document:
        assert isinstance(document['errorCode'], int), name
        return
    assert 'rdap_level_0' in document['rdapConformance'], name
    for item in [document, *document.get('entities', []), *document.get('nameservers', [])]:
        if 'objectClassName' in item:
            assert item['objectClassName'] in ('domain', 'ip network', 'autnum', 'entity', 'nameserver'), name
        if 'vcardArray' in item:
            assert item['vcardArray'][0] == 'vcard' and item['vcardArray'][1][0][0] == 'version', name


if __name__ == '__main__':
    out.mkdir(exist_ok=True)
    for name, text in WHOIS.items():
        (out / name).write_text(text.replace('\n', '\r\n') if 'registry_thin' in name else text)  # registry servers answer with CRLF
    for name, document in RDAP.items():
        check(name, document)
        (out / name).write_text(json.dumps(document, indent=2, ensure_ascii=False) + '\n')
    print('\n'.join(sorted(path.name for path in out.iterdir())))
