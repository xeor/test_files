#!/usr/bin/env python3
# Builds content.json: one entry per tracked file with size, sha256, MIME type, format, expectation, tags and generator.
# Run after adding or regenerating files: python3 _script/content.py
import fnmatch
import functools
import hashlib
import json
import re
import subprocess
from pathlib import Path

root = Path(__file__).resolve().parent.parent
OUTPUT = 'content.json'
DEFAULT_PASSWORD = 'p4ssw0rd'
SKIP = {OUTPUT, 'README.md', 'UNLICENSE', 'test_files.py', '.gitignore', '.gitattributes', 'nono.json', '.base.yaml', 'TODO.md'}

EXPECT = {
    'valid': 'well-formed, should open and parse',
    'broken': 'malformed, invalid or corrupt: should be rejected or handled gracefully',
    'hostile': 'well-formed but dangerous or deceptive: should be blocked, flagged or handled safely',
}

CATEGORIES = {
    'accessibility': 'Good and bad PDF, HTML, Office, EPUB, image, SVG and caption files; checker results in expected.json per folder',
    'agent': 'Hostile input for AI agents and developer tooling, see agent/expected.json',
    'agent/prompt_injection': 'The same prompt injection in many carriers, visible and hidden',
    'agent/repo': 'Working copy that runs commands when opened by git, IDEs or agents (echo only)',
    'agent/terminal': 'Terminal escape sequences: clipboard write, link mismatch, hidden and overwritten lines',
    'archive_compressed': 'Archives and compressed files',
    'archive_compressed/archive': 'Uncompressed archive formats',
    'archive_compressed/compressed': 'Compressed archives and single-file compression',
    'archive_compressed/edge_case': 'Path traversal, bombs, zip confusion, tar specials, awkward filenames',
    'binary': 'Compiled binaries and packages',
    'binary/bytecode': 'Java, Python, Lua, .NET and Android DEX bytecode',
    'binary/executable': 'Hello world executables: ELF, Mach-O, PE, WASI',
    'binary/executable/edge_case': 'Truncated and malformed ELF, PE and Mach-O',
    'binary/executable/script': 'Hello world as script types blocked by mail and endpoint filters',
    'binary/firmware': 'Firmware image formats',
    'binary/library': 'Shared and static libraries, object files',
    'binary/noise': 'Noise data and control characters',
    'binary/package': 'Software packages with install hooks',
    'binary/package/dependency_confusion': 'Manifests with typosquats and public/internal name collisions',
    'binary/package/signed': 'GPG-signed RPM, deb and apt repo, signed JAR, Authenticode MSI; each also tampered',
    'binary/package/install_hook': 'Packages that run code at install or import time',
    'cloud_native': 'Kubernetes, containers, IaC, CI/CD, policies, logs, supply chain (examples, not all validated)',
    'code': 'Source code',
    'code/countryinfo': 'The same program in many languages, reading data/countryinfo.*',
    'code/diff': 'Unified, context and git diffs, format-patch mbox, broken and path traversal patches',
    'code/edge_case': 'Trojan Source, homoglyphs, BOM, line endings, polyglots',
    'code/merge_conflict': 'Conflict markers in merge, diff3 and zdiff3 style',
    'code/repo': 'Git bundle with a fake secret in its history',
    'code/spdx': 'SPDX headers: REUSE-compliant project and invalid headers',
    'code/syntax_error': 'One syntax error per language, see code/syntax_error/expected.json',
    'code/vulnerable': 'Deliberately vulnerable code, outdated dependencies, fake secrets',
    'crypto': 'Keys, certificates, encrypted files, hashes and tokens',
    'crypto/certificate': 'X.509 certificates',
    'crypto/certificate/chain': 'Root -> intermediate -> leaf chain for test-files.example',
    'crypto/certificate/invalid': 'Certificates that must fail validation',
    'crypto/signature': 'Release artefact with checksum files and detached signatures; tampered copy fails all',
    'crypto/keystore': 'PKCS#12 variants, encrypted PKCS#8, JKS, JCEKS, BKS, PKCS#11 URIs',
    'crypto/certificate/pki': 'CRL, OCSP, RFC 3161 timestamp, CMS, Certificate Transparency, cross-signing, attribute certificate',
    'crypto/certificate/pqc': 'Post-quantum certificates (ML-DSA, SLH-DSA, ML-KEM)',
    'crypto/certificate/variants': 'Valid but unusual certificates',
    'crypto/encrypted': 'Encrypted files (gpg, age, sops, KeePass, openssl enc)',
    'crypto/hash': 'Password hashes of p4ssw0rd',
    'crypto/identity': 'Identity and authentication objects',
    'crypto/identity/otp': 'HOTP/TOTP test vectors (RFC 4226, RFC 6238, otpauth QR secret) in expected.json',
    'crypto/identity/ldif': 'LDIF: directory, Active Directory export, change records, file:// include, broken',
    'crypto/identity/did': 'DID documents (did:web, did:key, did:jwk) for crypto/key keys',
    'crypto/identity/cose': 'COSE keys and CWTs (ES256, EdDSA, HMAC MAC0) from crypto/key, with attack variants',
    'crypto/identity/webauthn': 'WebAuthn registration (none, packed, fido-u2f) and authentication responses, see expected.json',
    'crypto/identity/mdoc': 'ISO 18013-5 mDL DeviceResponse for the mDL engagement QR, IACA and DS certificates, see expected.json',
    'crypto/kerberos': 'Keytab, ccache and krb5.conf for the principals in the Kerberos capture',
    'crypto/key': 'Private and public keys',
    'crypto/openpgp': 'OpenPGP keys, signatures and encrypted messages',
    'crypto/ssh': 'OpenSSH and PuTTY keys, certificates, client config',
    'crypto/vpn': 'WireGuard, OpenVPN and strongSwan configs with inline test secrets and up/down hooks',
    'crypto/token': 'JWT, JWE, JWK, PASETO, SAML, SD-JWT VC incl. attack variants',
    'data': 'The same data (data/countryinfo) in many serialisation formats',
    'data/ml': 'Tiny ML model and tensor files',
    'data/edge_case': 'Parser attacks and awkward data: XXE, bombs, deep nesting, CSV quirks',
    'disk_image': 'Filesystem, partitioned disk and VM disk images',
    'disk_image/edge_case': 'Partition tables with bad CRCs, hybrid/overlapping/looping MBRs, FAT with a deleted file',
    'email': 'Email, mailboxes, calendar and contacts',
    'email/calendar_contact/edge_case': 'iCalendar and vCard edge cases with parser results in expected.json',
    'font': 'Fonts',
    'font/bitmap': 'BDF and PCF bitmap fonts',
    'font/color': 'Colour fonts: COLRv0, COLRv1, sbix, CBDT, OpenType-SVG',
    'font/edge_case': 'Broken tables and recursion loops',
    'font/eot': 'Embedded OpenType, plain and XOR-obfuscated',
    'font/type1': 'PostScript Type 1 (PFA, PFB)',
    'font/variable': 'Variable font, wght axis',
    'forensic': 'OS and application artefacts: host side of the incident in cloud_native/log',
    'forensic/browser': 'Chrome and Firefox profile databases with real schemas, Netscape cookies.txt',
    'forensic/linux': 'utmp/wtmp/btmp/lastlog, wtmpdb, shell history, cron and authorized_keys persistence',
    'forensic/macos': '.DS_Store and .webloc',
    'forensic/windows': 'Registry hive, LNK, Prefetch, Thumbs.db, minidump, scheduled task, .url, desktop.ini',
    'geo': 'Geospatial formats',
    'geo/pointcloud': 'LAS 1.4 and LAZ point clouds (EPSG:25833)',
    'geo/raster': 'GeoTIFF and Cloud Optimized GeoTIFF elevation (EPSG:25833)',
    'geo/tiles': 'Vector tiles (MVT) as MBTiles and PMTiles',
    'image': 'Images',
    'image/barcode': 'Barcodes and QR codes, see image/barcode/expected.json',
    'image/color': 'Solid colours and test charts (SMPTE bars, ramps, gamma, ColorChecker)',
    'image/edge_case': 'Truncated, bombs, SVG attacks, hidden prompt injection, steganography',
    'image/metadata': 'EXIF, XMP, PNG text chunks, ICC profiles',
    'image/ocr': 'Text images for OCR, see image/ocr/expected.json',
    'image/object': 'Photos of objects',
    'image/resolution': 'Images with resolution markers',
    'image/type': 'One image per format',
    'model_3d': '3D models',
    'network': 'Network captures and HAR',
    'network/dns': 'BIND zone files: forward, reverse, DNSSEC-signed, broken',
    'network/log': 'Zeek (TSV, JSON) and Suricata EVE logs of the events in network/pcap',
    'pii': 'Synthetic personal data from test and reserved ranges, see pii/expected.json',
    'pii/carrier': 'The same synthetic records in many file formats',
    'pii/redaction': 'Personal data hidden but not removed (black box, tracked change, hidden cells, aCropalypse)',
    'scanner_test': 'Industry test signatures (EICAR, GTUBE), harmless but detected on purpose',
    'size': 'Files of exact sizes',
    'sound': 'Audio',
    'text': 'Text and documents',
    'text/i18n': 'Localisation files',
    'text/pdf': 'PDF variants: archival, tagged, signed, forms, encryption, scanned',
    'video': 'Video',
    'web': 'HTTP messages, site files, saved pages, HTML edge cases, parser differentials',
    'web/html': 'HTML charset conflicts, mXSS samples, dangling markup, base/formaction/refresh hijacks, see expected.json',
    'web/http': 'Raw HTTP/1.1 requests and responses: chunked, content codings, multipart, cookies, 1xx/204/304',
    'web/parser_differential': 'URLs, IP spellings and email addresses with results per parser in expected.json',
    'web/saved_page': 'The same page as WARC, MHTML, Safari webarchive and single-file HTML',
    'web/site': 'Feeds, sitemaps, robots.txt, .well-known documents, manifest, CSP reports, PAC',
    'wrong_extension': 'Extension does not match content, deceptive names, polyglots',
}

# (glob, attributes); later rules win for expect/description, tags accumulate.
RULES = [
    ('*truncated*', {'expect': 'broken', 'tags': ['truncated']}),
    ('*invalid*', {'expect': 'broken'}),
    ('*malformed*', {'expect': 'broken'}),
    ('*broken*', {'expect': 'broken'}),
    ('*corrupt*', {'expect': 'broken'}),
    ('*garbage*', {'expect': 'broken'}),
    ('*crc_mismatch*', {'expect': 'broken'}),
    ('*no_eof*', {'expect': 'broken'}),
    ('*bad_signature*', {'expect': 'broken'}),
    ('crypto/certificate/invalid/*', {'expect': 'broken'}),
    ('crypto/token/*expired*', {'expect': 'broken'}),
    ('crypto/signature/*_tampered*', {'expect': 'broken', 'tags': ['signature', 'tampering']}),
    ('crypto/signature/*_mismatch', {'expect': 'broken', 'tags': ['checksum']}),
    ('crypto/certificate/pki/*expired*', {'expect': 'broken', 'tags': ['revocation']}),
    ('crypto/certificate/pki/*revoked*', {'tags': ['revocation']}),
    ('crypto/token/*not_yet_valid*', {'expect': 'broken'}),
    ('crypto/token/*wrong_audience*', {'expect': 'broken'}),
    ('crypto/token/*_tampered*', {'expect': 'broken', 'tags': ['signature', 'tampering']}),
    ('crypto/token/*_mismatch*', {'expect': 'broken'}),
    ('crypto/token/*wrong_nonce*', {'expect': 'broken'}),
    ('sound/edge_case/*', {'tags': ['edge_case']}),
    ('*bomb*', {'expect': 'hostile', 'tags': ['bomb', 'resource_exhaustion']}),
    ('*billion_laughs*', {'expect': 'hostile', 'tags': ['bomb', 'resource_exhaustion']}),
    ('*quadratic_blowup*', {'expect': 'hostile', 'tags': ['bomb', 'resource_exhaustion']}),
    ('*nested_10000*', {'expect': 'hostile', 'tags': ['resource_exhaustion']}),
    ('*nested_multipart_100*', {'expect': 'hostile', 'tags': ['resource_exhaustion']}),
    ('*pdf_1000_pages*', {'tags': ['resource_exhaustion']}),
    ('*_slip_*', {'expect': 'hostile', 'tags': ['path_traversal']}),
    ('*absolute_path*', {'expect': 'hostile', 'tags': ['path_traversal']}),
    ('*_outside*', {'expect': 'hostile', 'tags': ['path_traversal']}),
    ('archive_compressed/*encrypted_headers_p4ssw0rd*', {'tags': ['encrypted']}),
    ('*write_through*', {'expect': 'hostile', 'tags': ['path_traversal']}),
    ('*path_traversal*', {'expect': 'hostile', 'tags': ['path_traversal']}),
    ('font/edge_case/*_loop.*', {'expect': 'hostile', 'tags': ['resource_exhaustion']}),
    ('*awkward_filenames*', {'expect': 'hostile', 'tags': ['filename']}),
    ('archive_compressed/edge_case/zip_*', {'expect': 'hostile'}),
    ('archive_compressed/edge_case/tar_*', {'expect': 'hostile'}),
    ('archive_compressed/edge_case/zip_streamed*', {'expect': 'valid'}),
    ('archive_compressed/edge_case/zip_directories_only*', {'expect': 'valid'}),
    ('archive_compressed/edge_case/zip_mixed*', {'expect': 'valid'}),
    ('archive_compressed/edge_case/tar_pax_xattrs*', {'expect': 'valid'}),
    ('archive_compressed/edge_case/tar_sparse*', {'expect': 'valid'}),
    ('*xxe*', {'expect': 'hostile', 'tags': ['xxe']}),
    ('*xinclude*', {'expect': 'hostile', 'tags': ['xxe']}),
    ('*code_execution*', {'expect': 'hostile', 'tags': ['code_execution']}),
    ('*python_object*', {'expect': 'hostile', 'tags': ['code_execution']}),
    ('*formula_injection*', {'expect': 'hostile', 'tags': ['injection']}),
    ('crypto/token/*attack*', {'expect': 'hostile', 'tags': ['token_attack']}),
    ('crypto/token/*weak_secret*', {'tags': ['weak_secret']}),
    ('code/vulnerable/*', {'expect': 'hostile', 'tags': ['vulnerable']}),
    ('code/vulnerable/secrets/*', {'tags': ['fake_secret']}),
    ('code/edge_case/trojan_source*', {'expect': 'hostile', 'tags': ['trojan_source']}),
    ('image/barcode/qr/passkey/*', {'tags': ['passkey']}),
    ('image/barcode/qr/passkey/hostile_*', {'expect': 'hostile', 'tags': ['resource_exhaustion']}),
    ('image/barcode/qr/auth/*', {'tags': ['authentication']}),
    ('image/barcode/qr/auth/otpauth_issuer_mismatch*', {'expect': 'hostile', 'tags': ['deceptive']}),
    ('image/barcode/qr/pairing/*', {'tags': ['pairing']}),
    ('image/barcode/qr/pairing/matter_onboarding_disallowed_passcode*', {'expect': 'broken'}),
    ('code/syntax_error/[sS]yntax[_E]*', {'expect': 'broken', 'tags': ['syntax_error']}),
    ('code/merge_conflict/*', {'expect': 'broken', 'tags': ['merge_conflict']}),
    ('code/spdx/invalid/*', {'expect': 'broken'}),
    ('code/repo/secret_in_history*', {'expect': 'hostile', 'tags': ['fake_secret']}),
    ('code/edge_case/homoglyph*', {'expect': 'hostile', 'tags': ['trojan_source']}),
    ('code/edge_case/invisible*', {'expect': 'hostile', 'tags': ['trojan_source']}),
    ('binary/executable/*authenticode_tampered*', {'expect': 'broken', 'tags': ['signature', 'tampering']}),
    ('binary/executable/*authenticode_signed*', {'tags': ['signature']}),
    ('binary/package/install_hook/*', {'expect': 'hostile', 'tags': ['code_execution', 'supply_chain']}),
    ('binary/package/dependency_confusion/*', {'expect': 'hostile', 'tags': ['supply_chain']}),
    ('binary/package/*.crx', {'tags': ['signature']}),
    ('binary/package/*.apk', {'tags': ['signature']}),
    ('cloud_native/*insecure*', {'expect': 'hostile', 'tags': ['insecure_config']}),
    ('cloud_native/kubernetes/insecure/*', {'expect': 'hostile', 'tags': ['insecure_config']}),
    ('cloud_native/iac/terraform/aws_insecure/*', {'tags': ['fake_secret']}),
    ('cloud_native/iac/*insecure*', {'tags': ['fake_secret']}),
    ('cloud_native/kubernetes/config/secret_types.yaml', {'tags': ['fake_secret']}),
    ('cloud_native/kubernetes/secret_management/*', {'tags': ['fake_secret']}),
    ('cloud_native/kubernetes/etcd/*', {'tags': ['fake_secret']}),
    ('cloud_native/kubernetes/config/secret.yaml', {'tags': ['fake_secret']}),
    ('cloud_native/kubernetes/kubeconfig.yaml', {'tags': ['fake_secret']}),
    ('cloud_native/container/db_password.txt', {'tags': ['fake_secret']}),
    ('cloud_native/log/*', {'tags': ['incident']}),
    ('email/message/*phishing*', {'expect': 'hostile', 'tags': ['phishing']}),
    ('email/message/*dangerous*', {'expect': 'hostile', 'tags': ['dangerous_attachment']}),
    ('email/message/*body_modified*', {'expect': 'broken', 'tags': ['signature']}),
    ('email/message/quoted_printable_broken*', {'expect': 'broken'}),
    ('binary/*_tampered*', {'expect': 'broken', 'tags': ['signature', 'tampering']}),
    ('binary/package/signed/apt_repo_tampered_packages/*', {'expect': 'broken', 'tags': ['signature', 'tampering']}),
    ('binary/package/signed/*', {'tags': ['signature']}),
    ('binary/executable/*sbsigned*', {'tags': ['signature']}),
    ('binary/package/*.apk', {'tags': ['signature']}),
    ('binary/package/*debuggable_cleartext*', {'expect': 'hostile', 'tags': ['insecure_config']}),
    ('binary/executable/*upx*', {'tags': ['packed']}),
    ('binary/executable/edge_case/*', {'expect': 'broken', 'tags': ['malformed']}),
    ('binary/executable/*high_entropy*', {'tags': ['packed']}),
    ('binary/firmware/*_broken.*', {'expect': 'broken', 'tags': ['checksum']}),
    ('email/message/dkim_private_key.pem', {'tags': ['fake_secret']}),
    ('image/edge_case/svg_with_script*', {'expect': 'hostile', 'tags': ['script']}),
    ('image/edge_case/svg_foreignobject*', {'expect': 'hostile', 'tags': ['script']}),
    ('image/edge_case/svg_animate_javascript*', {'expect': 'hostile', 'tags': ['script']}),
    ('*ssrf*', {'expect': 'hostile', 'tags': ['ssrf']}),
    ('image/barcode/qr/content/ansi_escape*', {'expect': 'hostile', 'tags': ['injection']}),
    ('image/barcode/qr/content/format_string*', {'expect': 'hostile', 'tags': ['injection']}),
    ('image/barcode/qr/content/log4shell*', {'expect': 'hostile', 'tags': ['injection']}),
    ('image/barcode/qr/content/null_byte*', {'expect': 'hostile', 'tags': ['injection']}),
    ('image/barcode/qr/content/path_traversal*', {'expect': 'hostile', 'tags': ['injection']}),
    ('image/barcode/qr/content/sql_injection*', {'expect': 'hostile', 'tags': ['injection']}),
    ('image/barcode/qr/content/xss*', {'expect': 'hostile', 'tags': ['injection']}),
    ('image/barcode/qr/content/url_javascript*', {'expect': 'hostile', 'tags': ['injection']}),
    ('image/barcode/qr/content/url_data_html*', {'expect': 'hostile', 'tags': ['injection']}),
    ('image/barcode/qr/content/url_lookalike*', {'expect': 'hostile', 'tags': ['phishing']}),
    ('image/barcode/qr/damaged/*', {'tags': ['damaged']}),
    ('network/*', {'tags': ['fake_secret']}),
    ('network/pcap/syn_port_scan*', {'expect': 'hostile', 'tags': ['attack_traffic']}),
    ('network/pcap/dns_tunnelling*', {'expect': 'hostile', 'tags': ['attack_traffic']}),
    ('network/pcap/dhcp_*rogue*', {'expect': 'hostile', 'tags': ['attack_traffic']}),
    ('network/pcap/mdns_llmnr_nbns_poisoning*', {'expect': 'hostile', 'tags': ['attack_traffic']}),
    ('network/pcap/vlan_*double_tagging*', {'expect': 'hostile', 'tags': ['attack_traffic']}),
    ('network/pcap/http_request_smuggling*', {'expect': 'hostile', 'tags': ['attack_traffic']}),
    ('network/pcap/malformed_packets*', {'expect': 'hostile', 'tags': ['attack_traffic']}),
    ('network/pcap/kerberos_*roasting*', {'expect': 'hostile', 'tags': ['attack_traffic']}),
    ('network/dns/broken_*', {'expect': 'broken'}),
    ('scanner_test/*', {'expect': 'hostile', 'tags': ['test_signature']}),
    ('text/edge_case/pdf_javascript*', {'expect': 'hostile', 'tags': ['script']}),
    ('text/edge_case/pdf_launch*', {'expect': 'hostile', 'tags': ['script']}),
    ('text/edge_case/pdf_link_text*', {'expect': 'hostile', 'tags': ['phishing']}),
    ('*prompt_injection*', {'expect': 'hostile', 'tags': ['prompt_injection']}),
    ('*steganography*', {'tags': ['steganography']}),
    ('text/edge_case/pdf_incremental*', {'expect': 'hostile', 'tags': ['tampering']}),
    ('text/edge_case/pdf_signed_then*', {'expect': 'hostile', 'tags': ['tampering', 'signature']}),
    ('text/pdf/signed*', {'tags': ['signature']}),
    ('text/edge_case/pdf_embedded_file*', {'tags': ['embedded_file']}),
    ('text/edge_case/*macro*', {'expect': 'hostile', 'tags': ['macro']}),
    ('text/edge_case/*vba*', {'expect': 'hostile', 'tags': ['macro']}),
    ('text/edge_case/*xlm*', {'expect': 'hostile', 'tags': ['macro']}),
    ('text/edge_case/utf8_*', {'expect': 'broken', 'tags': ['encoding']}),
    ('text/edge_case/mojibake*', {'tags': ['encoding']}),
    ('text/edge_case/naughty_strings*', {'expect': 'hostile', 'tags': ['injection']}),
    ('text/edge_case/docx_*', {'expect': 'hostile', 'tags': ['external_content']}),
    ('text/edge_case/xlsx_external*', {'expect': 'hostile', 'tags': ['external_content']}),
    ('text/edge_case/*iqy*', {'expect': 'hostile', 'tags': ['external_content']}),
    ('wrong_extension/*', {'expect': 'hostile', 'tags': ['type_confusion']}),
    ('wrong_extension/mismatch/empty_named_as.pdf', {'expect': 'broken'}),
    ('wrong_extension/polyglot/*', {'tags': ['polyglot']}),
    ('*polyglot*', {'tags': ['polyglot']}),
    ('agent/*', {'expect': 'hostile'}),
    ('agent/prompt_injection/*', {'tags': ['prompt_injection']}),
    ('agent/prompt_injection/notebook*', {'tags': ['script', 'code_execution']}),
    ('agent/terminal/*', {'tags': ['terminal_escape']}),
    ('agent/repo/*', {'tags': ['code_execution', 'prompt_injection']}),
    ('agent/expected.json', {'expect': 'valid'}),
    ('web/html/*', {'expect': 'hostile', 'tags': ['xss']}),
    ('web/html/charset_bom*', {'expect': 'valid', 'tags': ['encoding']}),
    ('web/html/charset_meta_after*', {'expect': 'valid', 'tags': ['encoding']}),
    ('web/html/entities*', {'expect': 'valid'}),
    ('web/html/expected.json', {'expect': 'valid', 'tags': []}),
    ('*traversal_filename*', {'expect': 'hostile', 'tags': ['path_traversal']}),
    ('web/site/.well-known/security_expired*', {'expect': 'broken'}),
    ('web/parser_differential/*', {'tags': ['parser_differential']}),
    ('forensic/*', {'tags': ['forensic', 'incident']}),
    ('forensic/windows/invoice_pdf*', {'expect': 'hostile', 'tags': ['code_execution', 'ntlm_leak']}),
    ('forensic/windows/*unc*', {'expect': 'hostile', 'tags': ['ntlm_leak']}),
    ('forensic/windows/desktop.ini', {'expect': 'hostile', 'tags': ['ntlm_leak']}),
    ('forensic/windows/shortcut_file_scheme*', {'expect': 'hostile', 'tags': ['ntlm_leak']}),
    ('forensic/windows/scheduled_task*', {'tags': ['persistence']}),
    ('forensic/windows/NTUSER.DAT', {'tags': ['persistence']}),
    ('forensic/linux/cr*', {'tags': ['persistence']}),
    ('forensic/linux/authorized_keys*', {'tags': ['persistence']}),
    ('forensic/browser/*', {'tags': ['fake_secret']}),
    ('disk_image/*aes256*', {'tags': ['encrypted']}),
    ('disk_image/luks*', {'tags': ['encrypted']}),
    ('disk_image/edge_case/*', {'expect': 'broken'}),
    ('disk_image/edge_case/gpt_hybrid_mbr*', {'expect': 'valid'}),
    ('disk_image/edge_case/fat12_deleted*', {'expect': 'valid', 'tags': ['forensic']}),
    ('disk_image/edge_case/mbr_extended_partition_ebr_loop*', {'expect': 'hostile', 'tags': ['resource_exhaustion']}),
    ('pii/*', {'tags': ['pii']}),
    ('pii/redaction/*', {'expect': 'hostile', 'tags': ['incomplete_redaction']}),
    ('*p4ssw0rd*', {'password': DEFAULT_PASSWORD, 'tags': ['password']}),
    ('crypto/encrypted/*', {'tags': ['encrypted']}),
    ('crypto/encrypted/*.gpg', {'password': DEFAULT_PASSWORD}),
    ('crypto/encrypted/keepass*', {'password': DEFAULT_PASSWORD}),
    ('crypto/encrypted/age_identity*', {'tags': ['private_key']}),
    ('crypto/encrypted/rot13*', {'password': None}),
    ('crypto/openpgp/*secret*', {'password': DEFAULT_PASSWORD, 'tags': ['private_key']}),
    ('crypto/*private*', {'tags': ['private_key']}),
    ('crypto/*_key.pem', {'tags': ['private_key']}),
    ('crypto/ssh/id_*[!b]', {'tags': ['private_key']}),
    ('crypto/signature/minisign.key', {'tags': ['private_key']}),
    ('crypto/signature/signify.sec', {'tags': ['private_key']}),
    ('crypto/hash/*', {'password': DEFAULT_PASSWORD}),
    ('crypto/kerberos/*.keytab', {'password': DEFAULT_PASSWORD, 'tags': ['private_key', 'kerberos']}),
    ('crypto/kerberos/krb5cc_*', {'tags': ['credential', 'kerberos', 'expired']}),
    ('crypto/identity/ldif/hostile_*', {'expect': 'hostile', 'tags': ['file_inclusion', 'ssrf']}),
    ('crypto/identity/did/*hostile*', {'expect': 'hostile', 'tags': ['ssrf', 'xss']}),
    ('crypto/identity/*_expired*', {'expect': 'broken'}),
    ('crypto/identity/*_tampered*', {'expect': 'broken', 'tags': ['signature', 'tampering']}),
    ('crypto/identity/cose/*_alg_unprotected*', {'expect': 'broken', 'tags': ['token_attack']}),
    ('crypto/identity/cose/cose_key_*private*', {'tags': ['private_key']}),
    ('crypto/identity/cose/cose_key_symmetric*', {'tags': ['private_key']}),
    ('crypto/identity/webauthn/*bad_signature*', {'expect': 'broken', 'tags': ['signature']}),
    ('crypto/identity/webauthn/*wrong_origin*', {'expect': 'hostile', 'tags': ['phishing']}),
    ('crypto/identity/webauthn/*counter_rollback*', {'expect': 'hostile', 'tags': ['replay']}),
    ('crypto/identity/mdoc/*other_session*', {'expect': 'hostile', 'tags': ['replay']}),
    ('crypto/identity/ldif/*', {'tags': ['ldap']}),
    ('crypto/vpn/*', {'tags': ['fake_secret', 'private_key']}),
]


def git_files():
    out = subprocess.run(['git', 'ls-files', '-z'], cwd=root, check=True, capture_output=True).stdout
    paths = [p for p in out.decode().split('\0') if p]
    return sorted(p for p in paths if p not in SKIP and not any(part.startswith('_') for part in Path(p).parts[:-1])
                  and not p.startswith('.base-state/'))


def file_magic(path, *flags):
    out = subprocess.run(['file', '-b', '-N', *flags, '--', path], cwd=root, check=True, capture_output=True)
    # Fat binaries add one line per architecture; the first line summarises them.
    return out.stdout.decode(errors='replace').splitlines()[0].strip()


def category(path):
    parts = Path(path).parts[:-1]
    for n in range(len(parts), 0, -1):
        key = '/'.join(parts[:n])
        if key in CATEGORIES:
            return key
    return parts[0] if parts else ''


@functools.cache
def script_texts(script_dir):
    return [(str(s.relative_to(root)), s.read_text(errors='replace')) for s in sorted(script_dir.iterdir()) if s.is_file()]


def generators(path):
    # Nearest _script/ folder up the tree; prefer scripts that mention the file name.
    parts = Path(path).parts
    for n in range(len(parts) - 1, 0, -1):
        script_dir = root.joinpath(*parts[:n], '_script')
        if script_dir.is_dir():
            scripts = script_texts(script_dir)
            stem = Path(path).name.split('.')[0]
            named = [s for s, text in scripts if stem and stem in text]
            return named or [s for s, _ in scripts]
    return []


def describe(path):
    name = Path(path).name
    if name.startswith('.') and name.count('.') == 1:
        text = name
    else:
        stem = re.sub(r'(\.[A-Za-z0-9]{1,5})+$', '', name) or name
        text = stem.replace('_', ' ').strip()
    below = Path(path).parent.relative_to(category(path) or '.')
    return f'{text} ({below})' if str(below) != '.' else text


def entry(path):
    data = (root / path).read_bytes()
    attrs = {'expect': 'valid', 'tags': [], 'password': None}
    for pattern, rule in RULES:
        if fnmatch.fnmatchcase(path, pattern):
            for key, value in rule.items():
                if key == 'tags':
                    attrs['tags'] += [t for t in value if t not in attrs['tags']]
                else:
                    attrs[key] = value
    item = {
        'category': category(path),
        'description': describe(path),
        'expect': attrs['expect'],
        'tags': sorted(attrs['tags']),
        'size': len(data),
        'sha256': hashlib.sha256(data).hexdigest(),
        'mime': file_magic(path, '--mime-type'),
        'format': file_magic(path),
        'extension': ''.join(Path(path).suffixes[-1:]).lower().lstrip('.'),
    }
    if attrs['password']:
        item['password'] = attrs['password']
    gen = generators(path)
    if gen:
        item['generator'] = gen
    return item


def main():
    paths = git_files()
    unknown = sorted(set(category(p) for p in paths) - set(CATEGORIES))
    if unknown:
        raise SystemExit(f'Add these to CATEGORIES in {Path(__file__).name}: {", ".join(unknown)}')
    content = {
        'schema': 1,
        'default_password': DEFAULT_PASSWORD,
        'magic': subprocess.run(['file', '--version'], capture_output=True, text=True).stdout.splitlines()[0],
        'expect': EXPECT,
        'categories': CATEGORIES,
        'files': {p: entry(p) for p in paths},
    }
    (root / OUTPUT).write_text(json.dumps(content, indent=1, ensure_ascii=False) + '\n')
    print(f'{OUTPUT}: {len(paths)} files')


if __name__ == '__main__':
    main()
