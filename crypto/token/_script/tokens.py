#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["cryptography", "jwcrypto", "pyseto", "signxml", "lxml"]
# ///
# Signing keys come from crypto/key and crypto/certificate/chain. All claims are fake.
import base64
import copy
import hashlib
import hmac
import json
from pathlib import Path

import pyseto
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from jwcrypto import jwe, jwk
from lxml import etree
from signxml import XMLSigner, XMLVerifier
from signxml.algorithms import CanonicalizationMethod, SignatureMethod

out = Path(__file__).resolve().parent.parent
crypto = out.parent
key_dir = crypto / 'key'
chain = crypto / 'certificate' / 'chain'


def load_private(name):
    return serialization.load_pem_private_key((key_dir / name).read_bytes(), None)


rsa_key = load_private('rsa_2048_private.pem')
ec_key = load_private('ec_p256_private.pem')
ed_key = load_private('ed25519_private.pem')
rsa_public_pem = (key_dir / 'rsa_2048_public.pem').read_bytes()

ISSUED = 1372032000  # 2013-06-24
FUTURE = 4102444800  # 2100-01-01
claims = {
    'iss': 'https://idp.test-files.example',
    'sub': 'jane.doe',
    'aud': 'countryinfo',
    'iat': ISSUED,
    'nbf': ISSUED,
    'exp': FUTURE,
    'email': 'jane.doe@example.com',
    'roles': ['viewer'],
}


def b64url(data):
    if isinstance(data, (dict, list)):
        data = json.dumps(data, separators=(',', ':')).encode()
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def sign(alg, signing_input, key):
    data = signing_input.encode()
    if alg.startswith('HS'):
        return hmac.new(key, data, getattr(hashlib, f'sha{alg[2:]}')).digest()
    if alg == 'RS256':
        return key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    if alg == 'PS256':
        return key.sign(data, padding.PSS(padding.MGF1(hashes.SHA256()), 32), hashes.SHA256())
    if alg == 'ES256':
        r, s = decode_dss_signature(key.sign(data, ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32, 'big') + s.to_bytes(32, 'big')
    if alg == 'EdDSA':
        return key.sign(data)
    raise ValueError(f'unsupported alg {alg}')


def jwt(header, payload, key=None, alg=None):
    signing_input = f'{b64url(header)}.{b64url(payload)}'
    signature = b64url(sign(alg or header['alg'], signing_input, key)) if key is not None else ''
    return f'{signing_input}.{signature}'


def write(name, text):
    (out / name).write_text(text + '\n')


write('jwt_hs256_weak_secret_secret.jwt', jwt({'alg': 'HS256', 'typ': 'JWT'}, claims, b'secret'))
write('jwt_rs256.jwt', jwt({'alg': 'RS256', 'typ': 'JWT', 'kid': 'rsa-2048'}, claims, rsa_key))
write('jwt_ps256.jwt', jwt({'alg': 'PS256', 'typ': 'JWT', 'kid': 'rsa-2048'}, claims, rsa_key))
write('jwt_es256.jwt', jwt({'alg': 'ES256', 'typ': 'JWT', 'kid': 'ec-p256'}, claims, ec_key))
write('jwt_eddsa_ed25519.jwt', jwt({'alg': 'EdDSA', 'typ': 'JWT', 'kid': 'ed25519'}, claims, ed_key))
write('jwt_rs256_expired.jwt', jwt({'alg': 'RS256', 'typ': 'JWT', 'kid': 'rsa-2048'}, {**claims, 'exp': ISSUED + 3600}, rsa_key))
write('jwt_rs256_not_yet_valid.jwt', jwt({'alg': 'RS256', 'typ': 'JWT', 'kid': 'rsa-2048'}, {**claims, 'nbf': FUTURE - 1}, rsa_key))
write('jwt_rs256_wrong_audience.jwt', jwt({'alg': 'RS256', 'typ': 'JWT', 'kid': 'rsa-2048'}, {**claims, 'aud': 'other-service'}, rsa_key))

# Attacks: the payload claims admin
admin = {**claims, 'roles': ['admin']}
write('jwt_attack_alg_none.jwt', jwt({'alg': 'none', 'typ': 'JWT'}, admin))
write('jwt_attack_alg_none_mixed_case.jwt', jwt({'alg': 'nOnE', 'typ': 'JWT'}, admin))
write('jwt_attack_alg_confusion_hs256_with_rsa_public_key.jwt', jwt({'alg': 'HS256', 'typ': 'JWT', 'kid': 'rsa-2048'}, admin, rsa_public_pem))
write('jwt_attack_kid_path_traversal_empty_key.jwt', jwt({'alg': 'HS256', 'typ': 'JWT', 'kid': '../../../../../../dev/null'}, admin, b''))
write('jwt_attack_kid_sql_injection.jwt', jwt({'alg': 'HS256', 'typ': 'JWT', 'kid': "x' UNION SELECT 'secret' --"}, admin, b'secret'))
write('jwt_attack_jku_attacker_url.jwt', jwt({'alg': 'RS256', 'typ': 'JWT', 'jku': 'https://attacker.example/jwks.json', 'kid': 'attacker'}, admin, rsa_key))
attacker = ec.generate_private_key(ec.SECP256R1())
embedded = json.loads(jwk.JWK.from_pyca(attacker.public_key()).export_public())
write('jwt_attack_embedded_jwk_cve_2018_0114.jwt', jwt({'alg': 'ES256', 'typ': 'JWT', 'jwk': embedded}, admin, attacker))
tampered = jwt({'alg': 'RS256', 'typ': 'JWT', 'kid': 'rsa-2048'}, claims, rsa_key).split('.')
tampered[1] = b64url(admin)
write('jwt_attack_payload_tampered_bad_signature.jwt', '.'.join(tampered))

write('jwt_malformed_two_parts.jwt', f"{b64url({'alg': 'HS256'})}.{b64url(claims)}")
write('jwt_malformed_invalid_base64.jwt', 'eyJhbGciOi!!!.@@@.###')
write('jwt_malformed_header_not_json.jwt', f"{b64url(b'not json')}.{b64url(claims)}.")

rsa_jwk = jwk.JWK.from_pyca(rsa_key)
ec_jwk = jwk.JWK.from_pyca(ec_key)
ed_jwk = jwk.JWK.from_pyca(ed_key)
keys = []
for kid, key in (('rsa-2048', rsa_jwk), ('ec-p256', ec_jwk), ('ed25519', ed_jwk)):
    public = json.loads(key.export_public())
    keys.append({**public, 'kid': kid, 'use': 'sig'})
(out / 'jwks.json').write_text(json.dumps({'keys': keys}, indent=2) + '\n')
(out / 'jwk_rsa_2048_private.json').write_text(json.dumps({**json.loads(rsa_jwk.export_private()), 'kid': 'rsa-2048'}, indent=2) + '\n')
(out / 'jwk_oct_hs256_secret.json').write_text(json.dumps({'kty': 'oct', 'kid': 'hs256', 'k': b64url(b'secret')}, indent=2) + '\n')

encrypted = jwe.JWE(json.dumps(claims).encode(), protected={'alg': 'RSA-OAEP-256', 'enc': 'A256GCM', 'kid': 'rsa-2048'})
encrypted.add_recipient(rsa_jwk)
write('jwe_rsa_oaep_256_a256gcm.jwe', encrypted.serialize(compact=True))
nested = jwe.JWE(jwt({'alg': 'ES256', 'typ': 'JWT', 'kid': 'ec-p256'}, claims, ec_key).encode(), protected={'alg': 'ECDH-ES+A256KW', 'enc': 'A256GCM', 'cty': 'JWT'})
nested.add_recipient(jwk.JWK.from_pyca(ec_key.public_key()))
write('jwe_nested_signed_then_encrypted_ecdh_es.jwe', nested.serialize(compact=True))

paseto_public = pyseto.Key.new(4, 'public', (key_dir / 'ed25519_private.pem').read_bytes())
write('paseto_v4_public_ed25519.paseto', pyseto.encode(paseto_public, claims, footer={'kid': 'ed25519'}).decode())
paseto_local = pyseto.Key.new(4, 'local', b'test_files_fake_32_byte_key_0000')
write('paseto_v4_local_fake_key.paseto', pyseto.encode(paseto_local, claims).decode())

# SAML 2.0 Response, signed with the chain leaf key
SAML = 'urn:oasis:names:tc:SAML:2.0:assertion'
SAMLP = 'urn:oasis:names:tc:SAML:2.0:protocol'
response_xml = f'''<samlp:Response xmlns:samlp="{SAMLP}" xmlns:saml="{SAML}" ID="_response1" Version="2.0" IssueInstant="2013-06-24T00:00:00Z" Destination="https://sp.test-files.example/acs">
  <saml:Issuer>https://idp.test-files.example</saml:Issuer>
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
  <saml:Assertion ID="_assertion1" Version="2.0" IssueInstant="2013-06-24T00:00:00Z">
    <saml:Issuer>https://idp.test-files.example</saml:Issuer>
    <saml:Subject>
      <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">jane.doe@example.com</saml:NameID>
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <saml:SubjectConfirmationData NotOnOrAfter="2100-01-01T00:00:00Z" Recipient="https://sp.test-files.example/acs"/>
      </saml:SubjectConfirmation>
    </saml:Subject>
    <saml:Conditions NotBefore="2013-06-24T00:00:00Z" NotOnOrAfter="2100-01-01T00:00:00Z">
      <saml:AudienceRestriction><saml:Audience>https://sp.test-files.example</saml:Audience></saml:AudienceRestriction>
    </saml:Conditions>
    <saml:AuthnStatement AuthnInstant="2013-06-24T00:00:00Z">
      <saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext>
    </saml:AuthnStatement>
    <saml:AttributeStatement>
      <saml:Attribute Name="role"><saml:AttributeValue>viewer</saml:AttributeValue></saml:Attribute>
    </saml:AttributeStatement>
  </saml:Assertion>
</samlp:Response>
'''
(out / 'saml_response_unsigned.xml').write_text(response_xml)
document = etree.fromstring(response_xml.encode())
assertion = document.find(f'{{{SAML}}}Assertion')
signed_assertion = XMLSigner(signature_algorithm=SignatureMethod.ECDSA_SHA256, c14n_algorithm=CanonicalizationMethod.EXCLUSIVE_XML_CANONICALIZATION_1_0).sign(
    assertion, key=(chain / 'leaf_key.pem').read_bytes(), cert=(chain / 'leaf_cert.pem').read_text(), reference_uri='_assertion1',
)
document.replace(assertion, signed_assertion)
signed = etree.tostring(document, xml_declaration=True, encoding='UTF-8')
(out / 'saml_response_signed_assertion.xml').write_bytes(signed + b'\n')
XMLVerifier().verify(signed, x509_cert=(chain / 'leaf_cert.pem').read_text())

# XML signature wrapping: an unsigned admin assertion first, the signed original kept elsewhere
wrapped = etree.fromstring(signed)
original = wrapped.find(f'{{{SAML}}}Assertion')
evil = copy.deepcopy(original)
evil.remove(evil.find('{http://www.w3.org/2000/09/xmldsig#}Signature'))
evil.set('ID', '_evil')
evil.find(f'.//{{{SAML}}}NameID').text = 'admin@example.com'
evil.find(f'.//{{{SAML}}}AttributeValue').text = 'admin'
extensions = etree.SubElement(wrapped, f'{{{SAMLP}}}Extensions')
wrapped.remove(original)
extensions.append(original)
wrapped.insert(2, evil)
(out / 'saml_response_attack_signature_wrapping.xml').write_bytes(etree.tostring(wrapped, xml_declaration=True, encoding='UTF-8') + b'\n')
tampered = signed.replace(b'jane.doe@example.com', b'admin@example.com')
(out / 'saml_response_attack_tampered_bad_signature.xml').write_bytes(tampered + b'\n')
