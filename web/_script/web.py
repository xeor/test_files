#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.14"
# dependencies = ["warcio", "ada-url", "brotli"]
# ///
# HTTP messages, site files, saved pages, HTML edge cases and URL/IP/email parser differentials.
# parser_differential/expected.json records Python urllib/ipaddress/socket/email, WHATWG (ada) and Go (needs go on PATH).
import base64
import gzip
import io
import ipaddress
import json
import plistlib
import shutil
import socket
import subprocess
import urllib.parse
from compression import zstd
from email import errors, policy, utils
from email.headerregistry import Address
from email.mime.image import MIMEImage
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path

import brotli
from ada_url import URL
from warcio.statusandheaders import StatusAndHeaders
from warcio.warcwriter import WARCWriter

out = Path(__file__).resolve().parent.parent
repo = out.parent
DATE = 'Mon, 24 Jun 2013 12:00:00 GMT'
ISO = '2013-06-24T12:00:00Z'
SITE = 'https://test-files.example'
lorem = (repo / 'archive_compressed' / '_sourcefiles' / 'lorem1.txt').read_text()
PAGE = (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Test Files</title>'
        f'<link rel="stylesheet" href="style.css"></head><body><h1>Test Files</h1><img src="logo.png" alt="logo">'
        f'<p>{lorem.strip()}</p></body></html>\n')
CSS = 'body { font-family: sans-serif; color: #222; }\nh1 { color: #0a5; }\n'
PNG = (repo / 'image' / 'type' / 'blue_1x1.png').read_bytes()


def crlf(*lines):
    return ('\r\n'.join(lines)).encode()


def http():
    d = out / 'http'
    d.mkdir(parents=True, exist_ok=True)
    body = lorem.encode()
    messages = {
        'request_get.http': crlf('GET /index.html?q=test HTTP/1.1', 'Host: test-files.example', 'User-Agent: test-files/1.0',
                                 'Accept: text/html', 'Accept-Encoding: gzip, br, zstd', 'Connection: keep-alive', '', ''),
        'request_post_chunked_with_trailer.http':
            crlf('POST /upload HTTP/1.1', 'Host: test-files.example', 'Transfer-Encoding: chunked',
                 'Trailer: X-Checksum', 'Content-Type: text/plain', '', '5;ext=1', 'Hello', '7', ', world', '0',
                 'X-Checksum: 1234', '', ''),
        'request_multipart_upload_traversal_filename.http':
            crlf('POST /upload HTTP/1.1', 'Host: test-files.example',
                 'Content-Type: multipart/form-data; boundary=----b', 'Content-Length: {len}', '',
                 '------b', 'Content-Disposition: form-data; name="title"', '', 'report',
                 '------b', 'Content-Disposition: form-data; name="file"; filename="../../../etc/cron.d/x"',
                 'Content-Type: text/plain', '', '* * * * * root echo test-files-code-execution',
                 '------b', "Content-Disposition: form-data; name=\"file2\"; filename=\"safe.txt\"; "
                 "filename*=UTF-8''..%2F..%2Fshell.php", 'Content-Type: image/jpeg', '', '<?php echo "test-files"; ?>',
                 '------b', 'Content-Disposition: form-data; name="file3"; filename="C:\\Windows\\win.ini"', '', '[x]',
                 '------b--', ''),
        'request_duplicate_and_folded_headers.http':
            crlf('GET / HTTP/1.1', 'Host: test-files.example', 'Host: other.example', 'X-Folded: first',
                 ' continued with obs-fold', 'Content-Length: 0', 'Content-Length: 0', 'Cookie: a=1', 'Cookie: b=2',
                 'X-Empty:', 'X-Spaces   :   value  ', '', ''),
        'request_forms_connect_options_absolute.http':
            crlf('CONNECT test-files.example:443 HTTP/1.1', 'Host: test-files.example:443', '', '',
                 'OPTIONS * HTTP/1.1', 'Host: test-files.example', '', '',
                 'GET http://test-files.example/absolute?x=1 HTTP/1.1', 'Host: test-files.example', '', ''),
        'response_set_cookie_variants.http':
            crlf('HTTP/1.1 200 OK', f'Date: {DATE}', 'Content-Length: 0',
                 'Set-Cookie: __Host-session=abc; Path=/; Secure; HttpOnly; SameSite=Strict',
                 'Set-Cookie: __Secure-id=1; Secure; Domain=test-files.example',
                 'Set-Cookie: partitioned=1; Secure; Path=/; SameSite=None; Partitioned',
                 'Set-Cookie: legacy=1; expires=Wednesday, 09-Nov-99 23:12:40 GMT; path=/',
                 'Set-Cookie: delete=; Max-Age=0', 'Set-Cookie: dot=1; Domain=.test-files.example',
                 'Set-Cookie: quoted="a b;c"; Path=/', 'Set-Cookie: =nameless', 'Set-Cookie: novalue',
                 'Set-Cookie: comma=a, b=c', 'Set-Cookie: __Host-bad=1; Domain=test-files.example; Secure; Path=/',
                 '', ''),
        'response_informational_100_103_then_200.http':
            crlf('HTTP/1.1 100 Continue', '', 'HTTP/1.1 103 Early Hints', 'Link: </style.css>; rel=preload; as=style', '',
                 'HTTP/1.1 200 OK', f'Date: {DATE}', 'Content-Type: text/plain', 'Content-Length: 2', '', 'ok'),
        'response_204_and_304_with_content_length.http':
            crlf('HTTP/1.1 204 No Content', 'Content-Length: 10', '', 'HTTP/1.1 304 Not Modified', 'ETag: "x"',
                 'Content-Length: 1234', '', ''),
        'broken_bare_lf_and_space_before_colon.http':
            b'HTTP/1.1 200 OK\nContent-Type : text/plain\nContent-Length: 2\n\nok',
    }
    upload = messages['request_multipart_upload_traversal_filename.http']
    head, _, payload = upload.partition(b'\r\n\r\n')
    messages['request_multipart_upload_traversal_filename.http'] = (
        head.replace(b'{len}', str(len(payload)).encode()) + b'\r\n\r\n' + payload)
    for encoding, data in [('gzip', gzip.compress(body, mtime=0)), ('br', brotli.compress(body)),
                           ('zstd', zstd.compress(body)), ('gzip, br', brotli.compress(gzip.compress(body, mtime=0)))]:
        name = encoding.replace(', ', '_then_')
        messages[f'response_content_encoding_{name}.http'] = crlf(
            'HTTP/1.1 200 OK', f'Date: {DATE}', 'Content-Type: text/plain; charset=utf-8',
            f'Content-Encoding: {encoding}', f'Content-Length: {len(data)}', '', '') + data
    chunks = b''.join(b'%x\r\n%s\r\n' % (len(body[i:i + 100]), body[i:i + 100]) for i in range(0, len(body), 100))
    messages['response_chunked_gzip.http'] = crlf(
        'HTTP/1.1 200 OK', 'Content-Type: text/plain', 'Transfer-Encoding: chunked', '', '') + chunks + b'0\r\n\r\n'
    for name, data in messages.items():
        (d / name).write_bytes(data)


def site():
    d = out / 'site'
    wk = d / '.well-known'
    wk.mkdir(parents=True, exist_ok=True)
    items = [('First post', f'{SITE}/posts/1', 'Mon, 24 Jun 2013 12:00:00 GMT', '2013-06-24T12:00:00Z'),
             ('Second post with <b>markup</b> &amp; entity', f'{SITE}/posts/2', 'Tue, 25 Jun 2013 08:30:00 +0200',
              '2013-06-25T08:30:00+02:00')]
    rss_items = ''.join(f'<item><title>{t.replace("<", "&lt;").replace(">", "&gt;")}</title><link>{u}</link>'
                        f'<guid isPermaLink="true">{u}</guid><pubDate>{p}</pubDate>'
                        f'<description><![CDATA[<p>{t}</p>]]></description>'
                        f'<enclosure url="{SITE}/sine.mp3" length="1234" type="audio/mpeg"/></item>' for t, u, p, _ in items)
    rss = (f'<?xml version="1.0" encoding="UTF-8"?>\n<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">'
           f'<channel><title>Test Files</title><link>{SITE}/</link><description>Feed</description>'
           f'<atom:link href="{SITE}/feed.xml" rel="self" type="application/rss+xml"/>{rss_items}</channel></rss>\n')
    (d / 'feed_rss2.xml').write_text(rss)
    (d / 'feed_rss2_xxe_local_file.xml').write_text(rss.replace(
        '<rss ', '<!DOCTYPE rss [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>\n<rss ', 1).replace(
        '<description>Feed</description>', '<description>&xxe;</description>'))
    atom_entries = ''.join(f'<entry><title type="html">{t.replace("<", "&lt;").replace(">", "&gt;")}</title>'
                           f'<link href="{u}"/><id>{u}</id><updated>{i}</updated><summary>{t.split(" ")[0]}</summary>'
                           f'</entry>' for t, u, _, i in items)
    (d / 'feed_atom.xml').write_text(
        f'<?xml version="1.0" encoding="utf-8"?>\n<feed xmlns="http://www.w3.org/2005/Atom"><title>Test Files</title>'
        f'<link href="{SITE}/"/><link rel="self" href="{SITE}/atom.xml"/><updated>2013-06-25T06:30:00Z</updated>'
        f'<author><name>Test Files</name></author><id>{SITE}/</id>{atom_entries}</feed>\n')
    (d / 'feed.json').write_text(json.dumps({
        'version': 'https://jsonfeed.org/version/1.1', 'title': 'Test Files', 'home_page_url': f'{SITE}/',
        'feed_url': f'{SITE}/feed.json', 'items': [{'id': u, 'url': u, 'title': t, 'content_html': f'<p>{t}</p>',
                                                     'date_published': i} for t, u, _, i in items]}, indent=1) + '\n')
    urlset = ''.join(f'<url><loc>{SITE}/{p}</loc><lastmod>2013-06-24</lastmod><changefreq>weekly</changefreq>'
                     f'<priority>{pr}</priority></url>' for p, pr in [('', '1.0'), ('posts/1', '0.5'), ('posts/2?a=1&amp;b=2', '0.5')])
    (d / 'sitemap.xml').write_text(f'<?xml version="1.0" encoding="UTF-8"?>\n'
                                   f'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{urlset}</urlset>\n')
    (d / 'sitemap_index.xml').write_text(
        f'<?xml version="1.0" encoding="UTF-8"?>\n<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        f'<sitemap><loc>{SITE}/sitemap.xml</loc><lastmod>2013-06-24</lastmod></sitemap>'
        f'<sitemap><loc>{SITE}/sitemap_posts.xml.gz</loc></sitemap></sitemapindex>\n')
    (d / 'robots.txt').write_text(
        'User-agent: *\nDisallow: /admin/\nDisallow: /*.pdf$\nAllow: /admin/public/\nCrawl-delay: 10\n\n'
        'User-agent: GPTBot\nUser-agent: CCBot\nDisallow: /\n\n# no user-agent line before this group\n'
        'Disallow: /orphan\n\nSitemap: https://test-files.example/sitemap.xml\n')
    (d / 'manifest.webmanifest').write_text(json.dumps({
        'name': 'Test Files', 'short_name': 'Test', 'start_url': '/', 'scope': '/', 'display': 'standalone',
        'background_color': '#ffffff', 'theme_color': '#00aa55',
        'icons': [{'src': '/icon-192.png', 'sizes': '192x192', 'type': 'image/png', 'purpose': 'any maskable'}],
        'share_target': {'action': '/share', 'method': 'POST', 'enctype': 'multipart/form-data',
                         'params': {'files': [{'name': 'file', 'accept': ['image/*']}]}},
        'protocol_handlers': [{'protocol': 'web+testfiles', 'url': '/handle?u=%s'}]}, indent=1) + '\n')
    (wk / 'openid-configuration').write_text(json.dumps({
        'issuer': SITE, 'authorization_endpoint': f'{SITE}/authorize', 'token_endpoint': f'{SITE}/token',
        'userinfo_endpoint': f'{SITE}/userinfo', 'jwks_uri': f'{SITE}/.well-known/jwks.json',
        'response_types_supported': ['code'], 'subject_types_supported': ['public'],
        'id_token_signing_alg_values_supported': ['RS256', 'ES256', 'EdDSA'],
        'code_challenge_methods_supported': ['S256'],
        'grant_types_supported': ['authorization_code', 'refresh_token']}, indent=1) + '\n')
    (wk / 'assetlinks.json').write_text(json.dumps([{
        'relation': ['delegate_permission/common.handle_all_urls', 'delegate_permission/common.get_login_creds'],
        'target': {'namespace': 'android_app', 'package_name': 'example.testfiles',
                   'sha256_cert_fingerprints': [':'.join(['AB'] * 32)]}}], indent=1) + '\n')
    (wk / 'apple-app-site-association').write_text(json.dumps({
        'applinks': {'details': [{'appIDs': ['ABCDE12345.example.testfiles'], 'components': [{'/': '/posts/*'}]}]},
        'webcredentials': {'apps': ['ABCDE12345.example.testfiles']}}, indent=1) + '\n')
    (wk / 'mta-sts.txt').write_text('version: STSv1\r\nmode: enforce\r\nmx: mail.test-files.example\r\n'
                                    'mx: *.mx.test-files.example\r\nmax_age: 604800\r\n')
    (wk / 'webauthn').write_text(json.dumps({'origins': ['https://login.test-files.example']}, indent=1) + '\n')
    security = ('Contact: mailto:security@test-files.example\nContact: https://test-files.example/security\n'
                'Expires: 2043-06-24T12:00:00.000Z\nEncryption: https://test-files.example/pgp.asc\n'
                'Preferred-Languages: en, nb\nCanonical: https://test-files.example/.well-known/security.txt\n'
                'Policy: https://test-files.example/disclosure\n')
    (wk / 'security.txt').write_text(security)
    (wk / 'security_expired.txt').write_text(security.replace('2043', '2013'))
    (d / 'csp_report.json').write_text(json.dumps({'csp-report': {
        'document-uri': f'{SITE}/', 'referrer': '', 'violated-directive': 'script-src-elem',
        'effective-directive': 'script-src-elem', 'original-policy': "default-src 'self'; report-uri /csp",
        'disposition': 'enforce', 'blocked-uri': 'https://test-files.invalid/x.js', 'line-number': 1,
        'source-file': f'{SITE}/', 'status-code': 200, 'script-sample': ''}}, indent=1) + '\n')
    (d / 'reporting_api_reports.json').write_text(json.dumps([{
        'type': 'csp-violation', 'age': 10, 'url': f'{SITE}/', 'user_agent': 'test-files/1.0',
        'body': {'documentURL': f'{SITE}/', 'blockedURL': 'inline', 'effectiveDirective': 'script-src-elem',
                 'originalPolicy': "script-src 'self'; report-to csp", 'disposition': 'enforce', 'statusCode': 200,
                 'sample': 'alert(1)', 'lineNumber': 3}},
        {'type': 'deprecation', 'age': 20, 'url': f'{SITE}/', 'user_agent': 'test-files/1.0',
         'body': {'id': 'Example', 'message': 'Example is deprecated', 'lineNumber': 1}}], indent=1) + '\n')
    (d / 'proxy.pac').write_text(
        'function FindProxyForURL(url, host) {\n'
        '  if (isPlainHostName(host) || dnsDomainIs(host, ".test-files.example")) return "DIRECT";\n'
        '  if (isInNet(dnsResolve(host), "10.0.0.0", "255.0.0.0")) return "DIRECT";\n'
        '  if (shExpMatch(url, "http://*")) return "PROXY proxy.test-files.example:3128; DIRECT";\n'
        '  return "HTTPS proxy.test-files.example:443; SOCKS5 socks.test-files.example:1080";\n}\n')
    (d / 'ads.txt').write_text('test-files.example, pub-0000000000000000, DIRECT, f08c47fec0942fa0\n'
                               'contact=ads@test-files.example\n')


def saved_pages():
    d = out / 'saved_page'
    d.mkdir(parents=True, exist_ok=True)
    resources = [('index.html', 'text/html; charset=utf-8', PAGE.encode()), ('style.css', 'text/css', CSS.encode()),
                 ('logo.png', 'image/png', PNG)]
    buf = io.BytesIO()
    writer = WARCWriter(buf, gzip=True, warc_version='1.1')
    info = writer.create_warcinfo_record('page.warc.gz', {'software': 'test-files', 'format': 'WARC File Format 1.1'})
    info.rec_headers.replace_header('WARC-Date', ISO)
    info.rec_headers.replace_header('WARC-Record-ID', '<urn:uuid:00000000-0000-4000-8000-000000000000>')
    writer.write_record(info)
    for i, (name, mime, data) in enumerate(resources):
        uri = f'{SITE}/{name}'
        req = writer.create_warc_record(uri, 'request', payload=io.BytesIO(crlf(
            f'GET /{name} HTTP/1.1', 'Host: test-files.example', '', '')))
        headers = StatusAndHeaders('200 OK', [('Content-Type', mime), ('Content-Length', str(len(data))), ('Date', DATE)],
                                   protocol='HTTP/1.1')
        resp = writer.create_warc_record(uri, 'response', payload=io.BytesIO(data), http_headers=headers)
        for rec, rid in ((req, f'<urn:uuid:00000000-0000-4000-8000-{i:06}000001>'),
                         (resp, f'<urn:uuid:00000000-0000-4000-8000-{i:06}000002>')):
            rec.rec_headers.replace_header('WARC-Date', ISO)
            rec.rec_headers.replace_header('WARC-Record-ID', rid)
        writer.write_record(req)
        writer.write_record(resp)
    (d / 'page.warc.gz').write_bytes(buf.getvalue())

    msg = MIMEMultipart('related', type='text/html')
    msg['From'] = '<Saved by test-files>'
    msg['Snapshot-Content-Location'] = f'{SITE}/index.html'
    msg['Subject'] = 'Test Files'
    msg['Date'] = 'Mon, 24 Jun 2013 12:00:00 -0000'
    msg.set_boundary('----MultipartBoundary--test-files----')
    for name, mime, data in resources:
        part = MIMEImage(data, 'png') if mime == 'image/png' else MIMEText(data.decode(), mime.split('/')[1].split(';')[0], 'utf-8')
        part['Content-Location'] = f'{SITE}/{name}'
        msg.attach(part)
    (d / 'page.mhtml').write_bytes(msg.as_bytes(policy=policy.SMTP))

    def resource(name, mime, data):
        return {'WebResourceData': data, 'WebResourceMIMEType': mime.split(';')[0], 'WebResourceURL': f'{SITE}/{name}',
                'WebResourceTextEncodingName': 'UTF-8'} if mime.startswith('text') else {
                'WebResourceData': data, 'WebResourceMIMEType': mime, 'WebResourceURL': f'{SITE}/{name}'}
    main = resource(*resources[0]) | {'WebResourceFrameName': ''}
    (d / 'page.webarchive').write_bytes(plistlib.dumps(
        {'WebMainResource': main, 'WebSubresources': [resource(*r) for r in resources[1:]]}, fmt=plistlib.FMT_BINARY))
    single = PAGE.replace('<link rel="stylesheet" href="style.css">',
                          f'<link rel="stylesheet" href="data:text/css;base64,{base64.b64encode(CSS.encode()).decode()}">')
    single = single.replace('src="logo.png"', f'src="data:image/png;base64,{base64.b64encode(PNG).decode()}"')
    (d / 'page_single_file_data_uri.html').write_text(single)


HTML_CASES = {
    # (bytes, note)
    'charset_bom_utf8_vs_meta_windows1252.html': (
        b'\xef\xbb\xbf<!doctype html><meta charset="windows-1252"><title>charset</title><p>' + 'Blåbær'.encode() +
        b'</p>\n', 'BOM wins over meta: UTF-8 "Blåbær"; meta-only decoders show "BlÃ¥bÃ¦r"'),
    'charset_meta_after_1024_bytes.html': (
        b'<!doctype html><!--' + b' ' * 1100 + b'--><meta charset="utf-8"><title>late</title><p>' +
        'Blåbær'.encode() + b'</p>\n', 'meta beyond the 1024-byte prescan is ignored by browsers'),
    'charset_utf7_meta.html': (
        b'<!doctype html><meta charset="utf-7"><title>utf-7</title>'
        b'+ADw-script+AD4-alert(1)+ADw-/script+AD4-\n', 'UTF-7 must not be honoured (historic XSS)'),
    'mxss_sanitizer_bypass_samples.html': (
        b'<!doctype html><title>mXSS</title>\n'
        b'<math><mtext><table><mglyph><style><img src=x onerror=alert(1)></style></mglyph></table></mtext></math>\n'
        b'<svg></p><style><a id="</style><img src=1 onerror=alert(2)>"></style></svg>\n'
        b'<form><math><mtext></form><form><mglyph><style></math><img src onerror=alert(3)>\n'
        b'<noscript><p title="</noscript><img src=x onerror=alert(4)>"></noscript>\n'
        b'<svg><style><img src=x onerror=alert(5)></style></svg>\n'
        b'<template><style></template><img src=x onerror=alert(6)></style>\n'
        b'<a href="&#x6a;avascript&colon;alert(7)">entity-encoded javascript: link</a>\n'
        b'<a href="java\tscript:alert(8)">tab in scheme</a>\n',
        'public mutation-XSS patterns; a sanitiser must not let any alert run after serialise + reparse'),
    'dangling_markup.html': (
        b'<!doctype html><title>dangling</title><img src="https://test-files.invalid/collect?\n'
        b'<input type="hidden" name="csrf" value="SECRET-TOKEN">\n<p>rest of page\n',
        'unterminated attribute captures following markup into a URL'),
    'meta_refresh_javascript_and_external.html': (
        b'<!doctype html><meta http-equiv="refresh" content="0; url=javascript:alert(1)">'
        b'<meta http-equiv="refresh" content="5;URL=\'https://test-files.invalid/phish\'"><title>refresh</title>\n',
        'meta refresh to javascript: and an external page'),
    'base_href_hijack.html': (
        b'<!doctype html><head><base href="https://test-files.invalid/"><title>base</title>'
        b'<script src="app.js"></script></head><body><a href="login">login</a></body>\n',
        'base element redirects all relative URLs'),
    'form_formaction_override.html': (
        b'<!doctype html><title>formaction</title><form action="/save" method="post">'
        b'<input name="password" type="password" value="p4ssw0rd">'
        b'<button formaction="https://test-files.invalid/collect">Save</button>'
        b'<button formaction="javascript:alert(1)">Preview</button></form>\n',
        'button formaction overrides the form action'),
    'entities_edge_cases.html': (
        b'<!doctype html><title>entities</title><p>&amp &lt; &notit; &notin; &#0; &#x110000; &#xD800; &#128;'
        b' &#99999999999; &ampx; &AMP; &#x26;lt;</p>\n',
        'missing semicolons, NUL, out-of-range, surrogate, C1 remap (128 -> U+20AC), huge numeric'),
    'nested_10000_div.html': (
        b'<!doctype html><title>deep</title>' + b'<div>' * 10000 + b'deep' + b'</div>' * 10000 + b'\n',
        'tree depth 10000; parsers cap or recurse'),
    'iframe_srcdoc_and_sandbox_escape.html': (
        b'<!doctype html><title>srcdoc</title><iframe sandbox="allow-scripts allow-same-origin" '
        b'srcdoc="&lt;script&gt;parent.alert(1)&lt;/script&gt;"></iframe>\n',
        'allow-scripts + allow-same-origin can remove its own sandbox'),
}


def html():
    d = out / 'html'
    d.mkdir(parents=True, exist_ok=True)
    notes = {}
    for name, (data, note) in HTML_CASES.items():
        (d / name).write_bytes(data)
        notes[name] = note
    (d / 'expected.json').write_text(json.dumps(notes, indent=1, ensure_ascii=False) + '\n')


URLS = [
    'http://user:pass@test-files.example:8080/p?q=1#f',
    'http://test-files.example@evil.example/',
    'http://evil.example#@test-files.example/',
    'http://evil.example\\@test-files.example/',
    'http://test-files.example\\.evil.example/',
    'http://a@b@test-files.example/',
    'http:/\\test-files.example/',
    'HTTP://TEST-FILES.EXAMPLE/',
    'http://test-files.example:/',
    'http://test-files.example:0x50/',
    'http://test-files.example:99999/',
    'http://test-fi\tles.example/',
    'http://test-files.example/\x00/',
    ' http://test-files.example/ ',
    'http://0x7f.1/',
    'http://2130706433/',
    'http://0177.0.0.1/',
    'http://127.1/',
    'http://[::ffff:127.0.0.1]/',
    'http://[::1%25eth0]/',
    'http://ⓔⓧⓐⓜⓟⓛⓔ.com/',
    'http://xn--80ak6aa92e.com/',
    'http://аррӏе.com/',
    'http://test-files.example%2eevil.example/',
    'http://test-files.example/%2e%2e/%2E%2E/etc/passwd',
    'http://test-files.example/a/./b/../../../c',
    'file:///etc/passwd',
    'file://localhost/C:/Windows/win.ini',
    '//test-files.example/protocol-relative',
    'javascript:alert(1)',
    'JaVaScRiPt:alert(1)',
    'java\nscript:alert(1)',
    'data:text/html,<script>alert(1)</script>',
    'gopher://127.0.0.1:6379/_FLUSHALL',
    'http://169.254.169.254/latest/meta-data/',
    'http://metadata.google.internal./computeMetadata/v1/',
]
IPS = ['127.0.0.1', '127.1', '0x7f000001', '2130706433', '0177.0.0.1', '017700000001', '127.000.000.001',
       '0', '0.0.0.0', '::', '::1', '::ffff:127.0.0.1', '::ffff:7f00:1', '0:0:0:0:0:ffff:127.0.0.1',
       '::127.0.0.1', '64:ff9b::7f00:1', '2002:7f00:1::', 'fe80::1%eth0', '[::1]', '169.254.169.254',
       '169.254.0xa9fe', '0xa9.0xfe.0xa9.0xfe', '0251.0376.0251.0376', 'fd00:ec2::254', '100.100.100.200',
       '127.0.0.1.', ' 127.0.0.1', '127.0.0.1\n', '1.2.3.4.5', '256.0.0.1']
EMAILS = ['kari.nordmann@example.com', 'Kari Nordmann <kari.nordmann@example.com>',
          '"kari nordmann"@example.com', '"a@b"@example.com', 'kari+tag@example.com', 'kari@[192.0.2.1]',
          'kari@[IPv6:2001:db8::1]', 'kari(comment)@example.com', 'kari@example.com (Kari)',
          'very.unusual."@".unusual.com@example.com', 'admin@example.com <attacker@evil.example>',
          '"admin@example.com" <attacker@evil.example>', 'attacker@evil.example,admin@example.com',
          'kari@example.com\r\nBcc: victim@example.com', 'kåre@eksempel.no', 'kari@xn--eksmpel-vya.no',
          '.kari@example.com', 'kari..nordmann@example.com', 'kari@example', 'kari@-example.com',
          '@example.com', 'kari@', 'a' * 65 + '@example.com', 'Group: kari@example.com, ola@example.com;',
          '=?utf-8?q?admin=40example.com?= <attacker@evil.example>']


def safe(fn, value):
    try:
        return fn(value)
    except (ValueError, OSError, TypeError, IndexError, errors.HeaderParseError) as e:
        return {'error': f'{type(e).__name__}: {e}'}


def py_url(u):
    s = urllib.parse.urlsplit(u)
    return {'scheme': s.scheme, 'user': s.username, 'host': s.hostname, 'port': safe(lambda _: s.port, None),
            'path': s.path}


def whatwg_url(u):
    p = URL(u)
    return {'href': p.href, 'protocol': p.protocol, 'username': p.username, 'hostname': p.hostname, 'port': p.port,
            'pathname': p.pathname}


def whatwg_host(ip):
    return URL(f'http://{ip}/').hostname


def py_email(e):
    a = utils.parseaddr(e)
    return {'parseaddr': list(a), 'getaddresses': [list(x) for x in utils.getaddresses([e])],
            'headerregistry': safe(lambda v: str(Address(addr_spec=v)), e)}


def go(kind, values):
    lines = '\n'.join(json.dumps({'kind': kind, 'value': v}) for v in values) + '\n'
    res = subprocess.run(['go', 'run', '.'], cwd=Path(__file__).parent / 'urlparse_go', input=lines, text=True,
                         capture_output=True, check=True)
    return [json.loads(line) for line in res.stdout.splitlines()]


def parser_differential():
    d = out / 'parser_differential'
    d.mkdir(parents=True, exist_ok=True)
    for name, values in (('urls.txt', URLS), ('ip_addresses.txt', IPS), ('email_addresses.txt', EMAILS)):
        (d / name).write_text(''.join(json.dumps(v, ensure_ascii=False)[1:-1] + '\n' for v in values))
    go_version = subprocess.run(['go', 'env', 'GOVERSION'], capture_output=True, text=True, check=True).stdout.strip()
    expected = {'note': 'One value per line, JSON string escapes (\\t, \\n, \\u0000). Results per parser.',
                'parsers': {'python': 'urllib.parse.urlsplit, ipaddress.ip_address, socket.inet_aton, email.utils',
                            'whatwg': 'ada-url (WHATWG URL, as in browsers and Node)', 'go': f'{go_version} net/url, net, net/netip, net/mail'},
                'urls': {}, 'ip_addresses': {}, 'email_addresses': {}}
    for u, g in zip(URLS, go('url', URLS)):
        expected['urls'][u] = {'python': safe(py_url, u), 'whatwg': safe(whatwg_url, u), 'go': g}
    for ip, g in zip(IPS, go('ip', IPS)):
        expected['ip_addresses'][ip] = {
            'python_ipaddress': safe(lambda v: str(ipaddress.ip_address(v)), ip),
            'python_inet_aton': safe(lambda v: socket.inet_ntoa(socket.inet_aton(v)), ip),
            'whatwg_host': safe(whatwg_host, ip), 'go': g}
    for e, g in zip(EMAILS, go('email', EMAILS)):
        expected['email_addresses'][e] = {'python': py_email(e), 'go': g}
    (d / 'expected.json').write_text(json.dumps(expected, indent=1, ensure_ascii=False) + '\n')


def main():
    http()
    site()
    saved_pages()
    html()
    parser_differential()


if __name__ == '__main__':
    main()
