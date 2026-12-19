#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["ldif"]
# ///
# ldif/: OpenLDAP-style directory (base64 and folded values, binary photo, groups), Active Directory export with the
# Kerberos capture's accounts (svc_sql SPN, legacy_app without pre-authentication), change records, a hostile file:// include
# and broken files. userPassword is the crypto/hash LDAP SSHA of p4ssw0rd. Change records: `ldapmodify -n -f changes.ldif`.
import base64
import json
import struct
import uuid
from io import BytesIO
from pathlib import Path

import ldif

root = Path(__file__).resolve().parent.parent.parent
out = root / 'identity' / 'ldif'
BASE = 'dc=test-files,dc=example'
SSHA = json.loads((root / 'hash' / 'hashes.json').read_text())['hashes']['ldap_ssha']
PHOTO = bytes.fromhex('ffd8ffe000104a46494600010100000100010000ffd9')  # JFIF header + EOI
UF_NORMAL_ACCOUNT, UF_DONT_EXPIRE_PASSWD, UF_DONT_REQ_PREAUTH = 0x200, 0x10000, 0x400000


def b64(value):
    return base64.b64encode(value if isinstance(value, bytes) else value.encode()).decode()


def fold(line):
    raw = line.encode()
    assert raw.isascii()
    return '\n '.join(line[i:i + 76 if i == 0 else i + 75] for i in [0, *range(76, len(line), 75)])


def directory():
    description = 'Test user for test-files. ' * 6
    return f'''version: 1

# Test Files directory
dn: {BASE}
objectClass: top
objectClass: dcObject
objectClass: organization
o: Test Files
dc: test-files

dn: ou=people,{BASE}
objectClass: organizationalUnit
ou: people

dn: ou=groups,{BASE}
objectClass: organizationalUnit
ou: groups

dn: uid=jane,ou=people,{BASE}
objectClass: inetOrgPerson
objectClass: posixAccount
uid: jane
cn:: {b64('Jåne Døe')}
sn:: {b64('Døe')}
givenName:: {b64('Jåne')}
displayName:: {b64('Jåne Døe ✓')}
mail: jane@test-files.example
mail: jane.doe@test-files.example
{fold('description: ' + description.strip())}
telephoneNumber: +1 555 0100
uidNumber: 1000
gidNumber: 1000
homeDirectory: /home/jane
loginShell: /bin/bash
userPassword: {SSHA}
jpegPhoto:: {b64(PHOTO)}

dn: uid=leading.space,ou=people,{BASE}
objectClass: inetOrgPerson
uid: leading.space
cn:: {b64(' leading space and trailing ')}
sn:: {b64(':colon first')}
description:: {b64('line one\nline two')}

dn:: {b64('uid=jørgen,ou=people,' + BASE)}
objectClass: inetOrgPerson
uid:: {b64('jørgen')}
cn:: {b64('Jørgen Ærø')}
sn:: {b64('Ærø')}

dn: cn=admins,ou=groups,{BASE}
objectClass: groupOfNames
cn: admins
member: uid=jane,ou=people,{BASE}
member:: {b64('uid=jørgen,ou=people,' + BASE)}
'''


def sid(rid):
    authorities = (21, 1004336348, 1177238915, 682003330)
    return b'\x01\x05' + (5).to_bytes(6, 'big') + struct.pack('<5I', *authorities, rid)


def active_directory():
    dc = 'DC=test-files,DC=example'
    entries = [('jane', 'Jane Doe', 1104, UF_NORMAL_ACCOUNT, []),
               ('svc_sql', 'SQL Service', 1105, UF_NORMAL_ACCOUNT | UF_DONT_EXPIRE_PASSWD,
                ['servicePrincipalName: MSSQLSvc/db.test-files.example:1433', 'servicePrincipalName: MSSQLSvc/db.test-files.example']),
               ('legacy_app', 'Legacy App', 1106, UF_NORMAL_ACCOUNT | UF_DONT_REQ_PREAUTH | UF_DONT_EXPIRE_PASSWD, [])]
    text = ''
    for name, display, rid, uac, extra in entries:
        text += f'''dn: CN={display},CN=Users,{dc}
changetype: add
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: user
cn: {display}
sAMAccountName: {name}
userPrincipalName: {name}@test-files.example
userAccountControl: {uac}
objectSid:: {b64(sid(rid))}
objectGUID:: {b64(uuid.uuid5(uuid.NAMESPACE_DNS, name + '.test-files.example').bytes_le)}
pwdLastSet: 130165488000000000
memberOf: CN=Domain Users,CN=Users,{dc}
'''
        text += ''.join(line + '\n' for line in extra) + '\n'
    return text


CHANGES = f'''version: 1

dn: uid=newuser,ou=people,{BASE}
changetype: add
objectClass: inetOrgPerson
uid: newuser
cn: New User
sn: User

dn: uid=jane,ou=people,{BASE}
changetype: modify
replace: mail
mail: jane@test-files.example
-
add: telephoneNumber
telephoneNumber: +1 555 0101
-
delete: description
-

dn: uid=newuser,ou=people,{BASE}
changetype: modrdn
newrdn: uid=renamed
deleteoldrdn: 1
newsuperior: ou=groups,{BASE}

dn: uid=renamed,ou=groups,{BASE}
control: 1.2.840.113556.1.4.805 true
changetype: delete
'''

HOSTILE = f'''version: 1

# RFC 2849 URL value: an importer that follows it reads local files into the directory
dn: uid=include,ou=people,{BASE}
objectClass: inetOrgPerson
uid: include
cn: include
sn:< file:///etc/passwd
jpegPhoto:< file:///proc/self/environ
description:< http://test-files.example/ldif-ssrf
'''

BROKEN = {
    'broken_invalid_base64.ldif': f'dn: uid=x,{BASE}\nobjectClass: top\ncn:: not*valid*base64!\n',
    'broken_continuation_first_line.ldif': f' dn: uid=x,{BASE}\nobjectClass: top\n',
    'broken_missing_dn.ldif': 'objectClass: top\ncn: no dn\n',
    'broken_modify_missing_separator.ldif': f'dn: uid=x,{BASE}\nchangetype: modify\nreplace: cn\ncn: a\nadd: sn\nsn: b\n',
}


def parse(text):
    parser = ldif.LDIFParser(BytesIO(text.encode()), strict=True)
    return list(parser.parse())


def main():
    out.mkdir(exist_ok=True)
    files = {'directory.ldif': directory(), 'active_directory_export.ldif': active_directory(),
             'changes.ldif': CHANGES, 'hostile_url_include.ldif': HOSTILE}
    for name, text in files.items():
        (out / name).write_text(text)
    entries = dict(parse(files['directory.ldif']))
    assert entries[f'uid=jane,ou=people,{BASE}']['cn'] == ['Jåne Døe']
    assert entries[f'uid=jane,ou=people,{BASE}']['description'][0].count('test-files') == 6
    assert entries[f'uid=leading.space,ou=people,{BASE}']['cn'] == [' leading space and trailing ']
    assert len(parse(files['active_directory_export.ldif'])) == 3
    for name, text in BROKEN.items():
        (out / name).write_text(text)


if __name__ == '__main__':
    main()
