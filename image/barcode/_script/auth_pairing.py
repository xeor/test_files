# Authenticator enrollment, sign-in, wallet and device pairing QR payloads. Imported by barcode.py; run directly to print.
# Everything is fake: fixed keys and codes, hosts under test-files.example.
import base64
import hashlib
import hmac
import json
import urllib.parse

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from passkey import cbor

HOST = 'test-files.example'


def key(label):
    return ec.derive_private_key(int.from_bytes(hashlib.sha256(label.encode()).digest(), 'big') % (2 ** 255), ec.SECP256R1()).public_key()


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def quote(value):
    return urllib.parse.quote(value, safe='')


# --- Authenticator apps and sign-in
OTP = 'otpauth://totp/Test%20Files:jane.doe%40test-files.example?secret=JBSWY3DPEHPK3PXP&issuer=Test%20Files'
BANKID_TOKEN, BANKID_SECRET = '67df3917-fa0d-44e5-b327-edcc928297f8', 'd28db9a7-4cde-429e-a983-359be676944c'


def bankid(seconds):
    """BankID (Sweden) animated QR: bankid.<qrStartToken>.<seconds since start>.<HMAC-SHA256(qrStartSecret, seconds)>."""
    code = hmac.new(BANKID_SECRET.encode(), str(seconds).encode(), hashlib.sha256).hexdigest()
    return f'bankid.{BANKID_TOKEN}.{seconds}.{code}'


credential_offer = {
    'credential_issuer': f'https://issuer.{HOST}',
    'credential_configuration_ids': ['eu.europa.ec.eudi.pid_mdoc'],
    'grants': {'urn:ietf:params:oauth:grant-type:pre-authorized_code': {
        'pre-authorized_code': 'SplxlOBeZQQYbYS6WxSbIA', 'tx_code': {'input_mode': 'numeric', 'length': 6}}},
}


def mdoc_engagement():
    """ISO/IEC 18013-5 DeviceEngagement: ["1.0", [cipher suite 1, #6.24(COSE_Key)], [[BLE, 1, options]]]."""
    numbers = key('test_files mdl eDeviceKey').public_numbers()
    cose_key = cbor({1: 2, -1: 1, -2: numbers.x.to_bytes(32, 'big'), -3: numbers.y.to_bytes(32, 'big')})
    security = b'\x82' + cbor(1) + b'\xd8\x18' + cbor(cose_key)
    ble = cbor([[2, 1, {0: False, 1: True, 11: hashlib.sha256(b'test_files mdl ble').digest()[:16]}]])
    return 'mdoc:' + b64url(b'\x83' + cbor('1.0') + security + ble)


AUTH = {
    'otpauth_totp_sha256_8_digits_60s': (OTP + '&algorithm=SHA256&digits=8&period=60', 'valid', 'TOTP, SHA-256, 8 digits, 60 s'),
    'otpauth_totp_sha512': (OTP + '&algorithm=SHA512', 'valid', 'TOTP, SHA-512'),
    'otpauth_hotp_counter': (OTP.replace('totp', 'hotp') + '&counter=42', 'valid', 'HOTP, counter 42'),
    'otpauth_image_parameter': (OTP + f'&image=https%3A%2F%2F{HOST}%2Flogo.png', 'valid', 'image= parameter (FreeOTP), app fetches a URL'),
    'otpauth_issuer_mismatch': (OTP.replace('issuer=Test%20Files', 'issuer=Other%20Bank'), 'hostile',
                                'label issuer "Test Files", issuer parameter "Other Bank": which one does the app show'),
    'broken_otpauth_missing_secret': (OTP.replace('secret=JBSWY3DPEHPK3PXP&', ''), 'broken', 'no secret'),
    'broken_otpauth_invalid_base32': (OTP.replace('JBSWY3DPEHPK3PXP', 'JBSWY3DPEHPK3PX1'), 'broken', 'secret contains 1, not base32'),
    'broken_otpauth_unknown_type': (OTP.replace('totp', 'xotp'), 'broken', 'type xotp'),
    'broken_otpauth_digits_0': (OTP + '&digits=0', 'broken', 'digits=0'),
    'microsoft_authenticator_activation': (f'phonefactor://activate_account?code=123456789&url={quote(f"https://mfa.{HOST}/activate/abc")}',
                                           'valid', 'Microsoft Authenticator work or school account activation, fake host'),
    'duo_activation': (f'duo://AbCdEfGhIjKlMnOpQrSt-{b64url(f"api-test.{HOST}".encode())}', 'valid', 'Duo Mobile activation code-base64(API host)'),
    'bankid_animated_t0': (bankid(0), 'valid', 'BankID animated QR, second 0'),
    'bankid_animated_t1': (bankid(1), 'valid', 'BankID animated QR, second 1'),
    'bankid_animated_t2': (bankid(2), 'valid', 'BankID animated QR, second 2'),
    'openid4vp_request_uri': (f'openid4vp://?client_id={quote(f"x509_san_dns:verifier.{HOST}")}&request_uri={quote(f"https://verifier.{HOST}/request/7f3a")}',
                              'valid', 'OpenID4VP: present a credential from a wallet (EUDI)'),
    'openid4vp_request_uri_ssrf': (f'openid4vp://?client_id={quote(f"x509_san_dns:verifier.{HOST}")}&request_uri={quote("http://169.254.169.254/latest/meta-data/")}',
                                   'hostile', 'request_uri points at a link-local metadata address'),
    'openid4vci_credential_offer': ('openid-credential-offer://?credential_offer=' + quote(json.dumps(credential_offer, separators=(',', ':'))),
                                    'valid', 'OpenID4VCI: pre-authorized credential offer with transaction code'),
    'mdl_device_engagement': (mdoc_engagement(), 'valid', 'ISO 18013-5 mDL device engagement: P-256 eDeviceKey, BLE central client mode'),
}


# --- Device and wallet pairing
def spki_compressed(public_key):
    """DER SubjectPublicKeyInfo of a P-256 key with a compressed point, as Wi-Fi Easy Connect (DPP) bootstrapping uses."""
    point = public_key.public_bytes(Encoding.X962, PublicFormat.CompressedPoint)
    return bytes.fromhex('3039301306072a8648ce3d020106082a8648ce3d030107032200') + point


BASE38 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-.'


def matter(vendor, product, flow, rendezvous, discriminator, passcode, version=0):
    """Matter onboarding payload: 88 bits packed LSB first, base38 in 3-byte groups (5 chars), rest 2 bytes 4, 1 byte 2."""
    bits, offset = 0, 0
    for value, width in ((version, 3), (vendor, 16), (product, 16), (flow, 2), (rendezvous, 8), (discriminator, 12),
                         (passcode, 27), (0, 4)):
        bits |= value << offset
        offset += width
    data, out = bits.to_bytes(11, 'little'), ''
    for i in range(0, len(data), 3):
        group = data[i:i + 3]
        value = int.from_bytes(group, 'little')
        for _ in range({3: 5, 2: 4, 1: 2}[len(group)]):
            out += BASE38[value % 38]
            value //= 38
    return 'MT:' + out


def homekit(setup_code, category, setup_id, flags=2):
    """HomeKit setup payload: category << 31 | flags << 27 | setup code, base36 (9 chars), then the 4-character setup ID."""
    value = category << 31 | flags << 27 | int(setup_code.replace('-', ''))
    digits = ''
    while value:
        value, rest = divmod(value, 36)
        digits = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ'[rest] + digits
    return f'X-HM://{digits.rjust(9, "0")}{setup_id}'


dpp = base64.b64encode(spki_compressed(key('test_files dpp'))).decode()
wc_topic, wc_key = hashlib.sha256(b'test_files wc topic').hexdigest(), hashlib.sha256(b'test_files wc key').hexdigest()
PAIRING = {
    'wifi_easy_connect_dpp': (f'DPP:V:2;C:81/1,115/36;M:02005e100001;I:test_files;K:{dpp};;', 'valid', 'DPP bootstrapping URI, P-256 key'),
    'broken_wifi_easy_connect_dpp_bad_key': (f'DPP:V:2;C:81/1;K:{dpp[:-8]};;', 'broken', 'K truncated: not a valid key'),
    'matter_onboarding_on_network': (matter(0xFFF1, 0x8001, 0, 4, 3840, 20202021), 'valid',
                                     'Matter SDK test vector MT:-24J0AFN00KA0648G00: vendor 0xFFF1, product 0x8001, on-network, '
                                     'discriminator 3840, passcode 20202021'),
    'matter_onboarding_ble': (matter(0xFFF1, 0x8001, 0, 2, 3840, 20202021), 'valid', 'same, commissioning over BLE'),
    'matter_onboarding_disallowed_passcode': (matter(0xFFF1, 0x8001, 0, 2, 3840, 12345678), 'broken', 'passcode 12345678 is on the disallowed list'),
    'broken_matter_bad_base38': ('MT:-24J0AFN00KA0648G0!', 'broken', '"!" is not base38'),
    'homekit_setup': (homekit('111-22-333', 5, 'TFQR'), 'valid', 'HomeKit lightbulb (category 5), IP, setup code 111-22-333, setup ID TFQR'),
    'esim_activation_code': (f'LPA:1$smdp.{HOST}$TEST-MATCHING-ID-0001', 'valid', 'eSIM activation code (GSMA SGP.22)'),
    'esim_activation_code_confirmation': (f'LPA:1$smdp.{HOST}$TEST-MATCHING-ID-0002$$1', 'valid', 'eSIM, confirmation code required'),
    'broken_esim_activation_code': ('LPA:2$$', 'broken', 'unknown format 2, no SM-DP+ address'),
    'walletconnect_v2': (f'wc:{wc_topic}@2?relay-protocol=irn&symKey={wc_key}&expiryTimestamp=1797595500', 'valid', 'WalletConnect v2 pairing URI'),
}


assert PAIRING['matter_onboarding_on_network'][0] == 'MT:-24J0AFN00KA0648G00'


if __name__ == '__main__':
    for group in (AUTH, PAIRING):
        for name, (text, expect, note) in group.items():
            print(f'{name:42} {expect:8} {text[:90]}')
