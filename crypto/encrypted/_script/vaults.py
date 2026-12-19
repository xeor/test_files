#!/usr/bin/env python3
# Password manager files with the same fake entries; password p4ssw0rd.
# KDBX 3.1 written from the spec (AES-KDF, AES-256, gzip, Salsa20 protected values; deterministic), checked with pykeepass.
# KDBX 4 with password + XML key file v2.0 (pykeepass). Bitwarden JSON export, plain and password-protected
# (PBKDF2-SHA256 + HKDF, AES-256-CBC + HMAC EncString type 2; deterministic). 1Password .1pux (unencrypted export).
import base64
import gzip
import hashlib
import hmac
import json
import struct
import uuid
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path

from Crypto.Cipher import AES, Salsa20
from Crypto.Util.Padding import pad, unpad
from pykeepass import PyKeePass, create_database

out = Path(__file__).resolve().parent.parent
PASSWORD = 'p4ssw0rd'
TIME = '2013-06-24T00:00:00Z'
EPOCH = 1372032000
UUID_NS = uuid.uuid5(uuid.NAMESPACE_DNS, 'test-files.example')
TOTP = 'otpauth://totp/test-files.example:jane?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=test-files.example'
ENTRIES = [
    {'title': 'test-files.example', 'username': 'jane', 'password': 'p4ssw0rd', 'url': 'https://test-files.example/login', 'notes': 'Fake login', 'totp': TOTP},
    {'title': 'Mail', 'username': 'jane@test-files.example', 'password': 'FAKE-mail-0000', 'url': 'https://mail.test-files.example/', 'notes': '', 'totp': ''},
    {'title': 'API key', 'username': 'svc_api', 'password': 'FAKE-0000-1111-2222-3333', 'url': '', 'notes': 'Same fake value as _sourcefiles/secrets.yaml', 'totp': ''},
]


def det(label, n):
    return hashlib.sha256(b'test-files ' + label.encode()).digest()[:n]


def det_uuid(name):
    return uuid.uuid5(UUID_NS, name)


def sha256(data):
    return hashlib.sha256(data).digest()


### KeePass KDBX 3.1

KDBX3_AES = bytes.fromhex('31c1f2e6bf714350be5805216afc5aff')
KDBX3_SALSA20_IV = bytes.fromhex('e830094b97205d2a')
KDBX3_ROUNDS = 60000


def kdbx_times(parent):
    times = ET.SubElement(parent, 'Times')
    for tag in ('CreationTime', 'LastModificationTime', 'LastAccessTime', 'ExpiryTime'):
        ET.SubElement(times, tag).text = TIME
    ET.SubElement(times, 'Expires').text = 'False'
    ET.SubElement(times, 'UsageCount').text = '0'
    ET.SubElement(times, 'LocationChanged').text = TIME


def kdbx3_xml(header_hash, stream_key):
    salsa = Salsa20.new(key=sha256(stream_key), nonce=KDBX3_SALSA20_IV)
    root = ET.Element('KeePassFile')
    meta = ET.SubElement(root, 'Meta')
    ET.SubElement(meta, 'Generator').text = 'test-files'
    ET.SubElement(meta, 'HeaderHash').text = base64.b64encode(header_hash).decode()
    ET.SubElement(meta, 'DatabaseName').text = 'test-files'
    ET.SubElement(meta, 'DatabaseNameChanged').text = TIME
    protection = ET.SubElement(meta, 'MemoryProtection')
    for field, protected in (('Title', 'False'), ('UserName', 'False'), ('Password', 'True'), ('URL', 'False'), ('Notes', 'False')):
        ET.SubElement(protection, f'Protect{field}').text = protected
    ET.SubElement(meta, 'RecycleBinEnabled').text = 'False'
    group = ET.SubElement(ET.SubElement(root, 'Root'), 'Group')
    ET.SubElement(group, 'UUID').text = base64.b64encode(det_uuid('kdbx3 group').bytes).decode()
    ET.SubElement(group, 'Name').text = 'test-files'
    kdbx_times(group)
    ET.SubElement(group, 'IsExpanded').text = 'True'
    for e in ENTRIES:
        entry = ET.SubElement(group, 'Entry')
        ET.SubElement(entry, 'UUID').text = base64.b64encode(det_uuid('kdbx3 ' + e['title']).bytes).decode()
        kdbx_times(entry)
        fields = [('Title', e['title']), ('UserName', e['username']), ('Password', e['password']), ('URL', e['url']), ('Notes', e['notes'])]
        if e['totp']:
            fields.append(('otp', e['totp']))
        for key, value in fields:
            string = ET.SubElement(entry, 'String')
            ET.SubElement(string, 'Key').text = key
            if key == 'Password':
                ET.SubElement(string, 'Value', Protected='True').text = base64.b64encode(salsa.encrypt(value.encode())).decode()
            else:
                ET.SubElement(string, 'Value').text = value
    return ET.tostring(root, encoding='utf-8', xml_declaration=True)


def kdbx3(path):
    master_seed, transform_seed = det('kdbx3 master seed', 32), det('kdbx3 transform seed', 32)
    iv, stream_key, start = det('kdbx3 iv', 16), det('kdbx3 protected stream key', 32), det('kdbx3 stream start', 32)
    fields = [
        (2, KDBX3_AES), (3, struct.pack('<I', 1)), (4, master_seed), (5, transform_seed),
        (6, struct.pack('<Q', KDBX3_ROUNDS)), (7, iv), (8, stream_key), (9, start), (10, struct.pack('<I', 2)), (0, b'\r\n\r\n'),
    ]
    header = struct.pack('<IIHH', 0x9AA2D903, 0xB54BFB67, 1, 3) + b''.join(struct.pack('<BH', i, len(d)) + d for i, d in fields)
    payload = gzip.compress(kdbx3_xml(sha256(header), stream_key), mtime=0)
    blocks = struct.pack('<I', 0) + sha256(payload) + struct.pack('<i', len(payload)) + payload
    blocks += struct.pack('<I', 1) + bytes(32) + struct.pack('<i', 0)
    key = sha256(sha256(PASSWORD.encode()))
    ecb = AES.new(transform_seed, AES.MODE_ECB)
    for _ in range(KDBX3_ROUNDS):
        key = ecb.encrypt(key)
    master = sha256(master_seed + sha256(key))
    path.write_bytes(header + AES.new(master, AES.MODE_CBC, iv).encrypt(pad(start + blocks, 16)))


def check_kdbx(path, keyfile=None):
    kp = PyKeePass(path, password=PASSWORD, keyfile=keyfile)
    got = {e.title: (e.username, e.password, e.url or '') for e in kp.entries}
    want = {e['title']: (e['username'], e['password'], e['url']) for e in ENTRIES}
    assert got == want, (path, got)
    print(f'{path.name}: KDBX {kp.version[0]}.{kp.version[1]}, {len(got)} entries')


### KeePass KDBX 4 with key file

def keyfile_v2(path):
    key = det('kdbx4 key file', 32)
    words = [key[i:i + 4].hex().upper() for i in range(0, 32, 4)]
    data = '\n\t\t\t'.join(' '.join(words[i:i + 4]) for i in range(0, 8, 4))
    path.write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n<KeyFile>\n\t<Meta>\n\t\t<Version>2.0</Version>\n\t</Meta>\n\t<Key>\n'
        f'\t\t<Data Hash="{sha256(key)[:4].hex().upper()}">\n\t\t\t{data}\n\t\t</Data>\n\t</Key>\n</KeyFile>\n'
    )


def kdbx4_keyfile(path, keyfile):
    path.unlink(missing_ok=True)
    kp = create_database(path, password=PASSWORD, keyfile=keyfile)
    for e in ENTRIES:
        kp.add_entry(kp.root_group, e['title'], e['username'], e['password'], url=e['url'] or None, notes=e['notes'] or None, otp=e['totp'] or None)
    kp.save()


### Bitwarden

def bitwarden_plain():
    folder = str(det_uuid('bitwarden folder'))
    stamp = '2013-06-24T00:00:00.000Z'
    items = []
    for e in ENTRIES:
        items.append({
            'id': str(det_uuid('bitwarden ' + e['title'])), 'organizationId': None, 'folderId': folder, 'type': 1, 'reprompt': 0,
            'name': e['title'], 'notes': e['notes'] or None, 'favorite': False,
            'login': {'fido2Credentials': [], 'uris': [{'match': None, 'uri': e['url']}] if e['url'] else [],
                      'username': e['username'], 'password': e['password'], 'totp': e['totp'] or None},
            'collectionIds': None, 'revisionDate': stamp, 'creationDate': stamp, 'deletedDate': None, 'passwordHistory': None,
        })
    items.append({
        'id': str(det_uuid('bitwarden card')), 'organizationId': None, 'folderId': folder, 'type': 3, 'reprompt': 0,
        'name': 'Test card', 'notes': 'Visa test number', 'favorite': False,
        'card': {'cardholderName': 'Jane Doe', 'brand': 'Visa', 'number': '4111111111111111', 'expMonth': '12', 'expYear': '2030', 'code': '123'},
        'collectionIds': None, 'revisionDate': stamp, 'creationDate': stamp, 'deletedDate': None, 'passwordHistory': None,
    })
    return {'encrypted': False, 'folders': [{'id': folder, 'name': 'test-files'}], 'items': items}


BITWARDEN_ITERATIONS = 600000


def bitwarden_keys(salt):
    key = hashlib.pbkdf2_hmac('sha256', PASSWORD.encode(), salt.encode(), BITWARDEN_ITERATIONS)
    return hmac.digest(key, b'enc\x01', 'sha256'), hmac.digest(key, b'mac\x01', 'sha256')


def enc_string(keys, plain, label):
    enc_key, mac_key = keys
    iv = det('bitwarden iv ' + label, 16)
    ct = AES.new(enc_key, AES.MODE_CBC, iv).encrypt(pad(plain.encode(), 16))
    mac = hmac.digest(mac_key, iv + ct, 'sha256')
    return '2.' + '|'.join(base64.b64encode(x).decode() for x in (iv, ct, mac))


def dec_string(keys, value):
    enc_key, mac_key = keys
    kind, rest = value.split('.', 1)
    iv, ct, mac = (base64.b64decode(x) for x in rest.split('|'))
    assert kind == '2' and hmac.compare_digest(mac, hmac.digest(mac_key, iv + ct, 'sha256'))
    return unpad(AES.new(enc_key, AES.MODE_CBC, iv).decrypt(ct), 16).decode()


def bitwarden(plain_path, encrypted_path):
    plain = json.dumps(bitwarden_plain(), indent=2)
    plain_path.write_text(plain + '\n')
    salt = base64.b64encode(det('bitwarden salt', 16)).decode()
    keys = bitwarden_keys(salt)
    doc = {
        'encrypted': True, 'passwordProtected': True, 'salt': salt, 'kdfType': 0, 'kdfIterations': BITWARDEN_ITERATIONS,
        'kdfMemory': None, 'kdfParallelism': None,
        'encKeyValidation_DO_NOT_EDIT': enc_string(keys, str(det_uuid('bitwarden validation')), 'validation'),
        'data': enc_string(keys, plain, 'data'),
    }
    encrypted_path.write_text(json.dumps(doc, indent=2) + '\n')
    assert dec_string(bitwarden_keys(json.loads(encrypted_path.read_text())['salt']), doc['data']) == plain
    print(f'{encrypted_path.name}: decrypts to {plain_path.name}')


### 1Password 1PUX

def onepux(path):
    items = []
    for i, e in enumerate(ENTRIES):
        login_fields = [
            {'value': e['username'], 'id': '', 'name': 'username', 'fieldType': 'T', 'designation': 'username'},
            {'value': e['password'], 'id': '', 'name': 'password', 'fieldType': 'P', 'designation': 'password'},
        ]
        sections = []
        if e['totp']:
            sections.append({'title': '', 'name': 'otp', 'fields': [
                {'title': 'one-time password', 'id': 'TOTP_1', 'value': {'totp': e['totp']}, 'indexAtSource': 0,
                 'guarded': False, 'multiline': False, 'dontGenerate': False, 'inputTraits': {'keyboard': 'default', 'correction': 'default', 'capitalization': 'default'}},
            ]})
        items.append({
            'uuid': det_uuid('1pux ' + e['title']).hex[:26], 'favIndex': 0, 'createdAt': EPOCH, 'updatedAt': EPOCH + i,
            'state': 'active', 'categoryUuid': '001',
            'details': {'loginFields': login_fields, 'notesPlain': e['notes'], 'sections': sections, 'passwordHistory': []},
            'overview': {'subtitle': e['username'], 'urls': [{'label': '', 'url': e['url']}] if e['url'] else [],
                         'title': e['title'], 'url': e['url'], 'ps': 0, 'pbe': 0.0, 'pgrng': False, 'tags': ['test-files']},
        })
    items.append({
        'uuid': det_uuid('1pux note').hex[:26], 'favIndex': 0, 'createdAt': EPOCH, 'updatedAt': EPOCH,
        'state': 'active', 'categoryUuid': '003',
        'details': {'loginFields': [], 'notesPlain': 'Recovery codes (fake): 0000-1111 2222-3333', 'sections': [], 'passwordHistory': []},
        'overview': {'subtitle': '', 'title': 'Recovery codes', 'ps': 0, 'pbe': 0.0, 'pgrng': False, 'tags': ['test-files']},
    })
    data = {'accounts': [{
        'attrs': {'accountName': 'test-files', 'name': 'Jane Doe', 'avatar': '', 'email': 'jane@test-files.example',
                  'uuid': det_uuid('1pux account').hex[:26].upper(), 'domain': 'https://test-files.1password.example/'},
        'vaults': [{'attrs': {'uuid': det_uuid('1pux vault').hex[:26], 'desc': '', 'avatar': '', 'name': 'Private', 'type': 'P'}, 'items': items}],
    }]}
    attributes = {'version': 3, 'description': '1Password Unencrypted Export', 'createdAt': EPOCH}
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as z:
        for name, content in (('export.attributes', attributes), ('export.data', data)):
            z.writestr(zipfile.ZipInfo(name, (2013, 6, 24, 0, 0, 0)), json.dumps(content, indent=2), zipfile.ZIP_DEFLATED)
        z.writestr(zipfile.ZipInfo('files/', (2013, 6, 24, 0, 0, 0)), b'')


def main():
    kdbx3(out / 'keepass_kdbx3.1_p4ssw0rd.kdbx')
    check_kdbx(out / 'keepass_kdbx3.1_p4ssw0rd.kdbx')
    keyfile = out / 'keepass_keyfile.keyx'
    keyfile_v2(keyfile)
    kdbx4_keyfile(out / 'keepass_kdbx4_p4ssw0rd_and_keyfile.kdbx', keyfile)
    check_kdbx(out / 'keepass_kdbx4_p4ssw0rd_and_keyfile.kdbx', keyfile)
    bitwarden(out / 'bitwarden_export.json', out / 'bitwarden_export_password_protected_p4ssw0rd.json')
    onepux(out / '1password_export.1pux')


if __name__ == '__main__':
    main()
