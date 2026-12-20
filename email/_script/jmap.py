#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.13"
# ///
# JMAP (RFC 8620 core, RFC 8621 mail) in mailbox/jmap/: session resource, one request with Mailbox/get, Email/query and Email/get
# chained by back-references, its response (Email objects built from message/*.eml: blobId = sha256 of the file, sizes,
# bodyStructure, attachments), an Email/changes cannotCalculateChanges error, an unknownMethod error, a push StateChange.
import email
import email.policy
import hashlib
import json
from datetime import UTC
from email.utils import getaddresses, parsedate_to_datetime
from pathlib import Path

root = Path(__file__).resolve().parent.parent
messages = root / 'message'
out = root / 'mailbox' / 'jmap'
ACCOUNT = 'A13824'
API = 'https://jmap.test-files.example'
SOURCES = ['plain_text.eml', 'html_alternative.eml', 'attachments_pdf_png.eml', 'inline_image_cid.eml']
MAILBOXES = [
    {'id': 'M-inbox', 'name': 'Inbox', 'parentId': None, 'role': 'inbox', 'sortOrder': 10},
    {'id': 'M-sent', 'name': 'Sent', 'parentId': None, 'role': 'sent', 'sortOrder': 20},
    {'id': 'M-junk', 'name': 'Junk', 'parentId': None, 'role': 'junk', 'sortOrder': 30},
    {'id': 'M-projects', 'name': 'Projects', 'parentId': None, 'role': None, 'sortOrder': 40},
    {'id': 'M-test-files', 'name': 'test-files', 'parentId': 'M-projects', 'role': None, 'sortOrder': 10},
]


def blob_id(data):
    return 'G' + hashlib.sha256(data).hexdigest()[:40]


def addresses(message, name):
    values = message.get_all(name)
    return [{'name': n or None, 'email': a} for n, a in getaddresses([str(v) for v in values])] if values else None


def body_part(part, path, raw_by_part):
    entry = {'partId': None, 'blobId': None, 'size': 0, 'type': part.get_content_type(),
             'charset': part.get_content_charset() if part.get_content_maintype() == 'text' else None,
             'disposition': part.get_content_disposition(), 'cid': part.get('Content-ID', '').strip('<>') or None,
             'name': part.get_filename(), 'location': None, 'language': None}
    if part.is_multipart():
        entry |= {'subParts': [body_part(child, f'{path}.{n}' if path else str(n), raw_by_part) for n, child in enumerate(part.iter_parts(), 1)]}
        entry |= {'partId': None, 'blobId': None, 'charset': None}  # RFC 8621 4.1.4: null for multipart
        return entry
    data = part.get_payload(decode=True) or b''
    entry |= {'partId': path or '1', 'blobId': blob_id(data), 'size': len(data)}
    raw_by_part[entry['partId']] = (part, data)
    return entry


def leaves(structure):
    if 'subParts' in structure:
        return [leaf for child in structure['subParts'] for leaf in leaves(child)]
    return [structure]


def email_object(number, name):
    raw = (messages / name).read_bytes()
    message = email.message_from_bytes(raw, policy=email.policy.default)
    raw_by_part = {}
    structure = body_part(message, '', raw_by_part)
    parts = leaves(structure)
    text = [p for p in parts if p['type'] == 'text/plain' and p['disposition'] != 'attachment']
    html = [p for p in parts if p['type'] == 'text/html' and p['disposition'] != 'attachment']
    attachments = [p for p in parts if p['disposition'] == 'attachment' or p['cid'] or p['type'] not in ('text/plain', 'text/html')]
    preview_part = (text or html)[0]
    preview = raw_by_part[preview_part['partId']][0].get_content() if preview_part else ''
    received = parsedate_to_datetime(message['Date']).astimezone(UTC).strftime('%Y-%m-%dT%H:%M:%SZ')
    return {
        'id': f'E{number}', 'blobId': blob_id(raw), 'threadId': f'T{number}', 'mailboxIds': {'M-inbox': True},
        'keywords': {'$seen': True} if number % 2 else {}, 'size': len(raw), 'receivedAt': received,
        'messageId': [message['Message-ID'].strip('<>')] if message['Message-ID'] else None, 'inReplyTo': None, 'references': None,
        'sender': None, 'from': addresses(message, 'From'), 'to': addresses(message, 'To'), 'cc': addresses(message, 'Cc'),
        'bcc': None, 'replyTo': None, 'subject': str(message['Subject']), 'sentAt': parsedate_to_datetime(message['Date']).isoformat(),
        'hasAttachment': any(p['disposition'] == 'attachment' for p in parts), 'preview': ' '.join(preview.split())[:256],
        'bodyStructure': structure, 'textBody': text or html, 'htmlBody': html or text, 'attachments': attachments,
        'bodyValues': {p['partId']: {'value': raw_by_part[p['partId']][0].get_content(), 'isEncodingProblem': False, 'isTruncated': False}
                       for p in text[:1]},
    }


def dump(name, value):
    (out / name).write_text(json.dumps(value, indent=2, ensure_ascii=False) + '\n')


if __name__ == '__main__':
    out.mkdir(parents=True, exist_ok=True)
    emails = [email_object(number, name) for number, name in enumerate(SOURCES, 1)]
    dump('session.json', {
        'capabilities': {
            'urn:ietf:params:jmap:core': {'maxSizeUpload': 50000000, 'maxConcurrentUpload': 4, 'maxSizeRequest': 10000000, 'maxConcurrentRequests': 4,
                                          'maxCallsInRequest': 16, 'maxObjectsInGet': 500, 'maxObjectsInSet': 500, 'collationAlgorithms': ['i;ascii-casemap', 'i;unicode-casemap']},
            'urn:ietf:params:jmap:mail': {}, 'urn:ietf:params:jmap:submission': {}},
        'accounts': {ACCOUNT: {'name': 'john.doe@test-files.example', 'isPersonal': True, 'isReadOnly': False,
                               'accountCapabilities': {
                                   'urn:ietf:params:jmap:mail': {'maxMailboxesPerEmail': None, 'maxMailboxDepth': 10, 'maxSizeMailboxName': 490,
                                                                 'maxSizeAttachmentsPerEmail': 50000000, 'emailQuerySortOptions': ['receivedAt', 'from', 'to', 'subject', 'size'],
                                                                 'mayCreateTopLevelMailbox': True},
                                   'urn:ietf:params:jmap:submission': {'maxDelayedSend': 44236800, 'submissionExtensions': {}}}}},
        'primaryAccounts': {'urn:ietf:params:jmap:mail': ACCOUNT, 'urn:ietf:params:jmap:submission': ACCOUNT},
        'username': 'john.doe@test-files.example', 'apiUrl': f'{API}/api/', 'downloadUrl': f'{API}/download/{{accountId}}/{{blobId}}/{{name}}?accept={{type}}',
        'uploadUrl': f'{API}/upload/{{accountId}}/', 'eventSourceUrl': f'{API}/eventsource/?types={{types}}&closeafter={{closeafter}}&ping={{ping}}',
        'state': 'S1'})
    request = {'using': ['urn:ietf:params:jmap:core', 'urn:ietf:params:jmap:mail'], 'methodCalls': [
        ['Mailbox/get', {'accountId': ACCOUNT, 'ids': None}, '0'],
        ['Email/query', {'accountId': ACCOUNT, 'filter': {'inMailbox': 'M-inbox'}, 'sort': [{'property': 'receivedAt', 'isAscending': False}],
                         'collapseThreads': True, 'position': 0, 'limit': 10, 'calculateTotal': True}, '1'],
        ['Email/get', {'accountId': ACCOUNT, '#ids': {'resultOf': '1', 'name': 'Email/query', 'path': '/ids'},
                       'properties': None, 'fetchTextBodyValues': True, 'maxBodyValueBytes': 4096}, '2'],
        ['Email/changes', {'accountId': ACCOUNT, 'sinceState': 'E-expired'}, '3'],
        ['Calendar/get', {'accountId': ACCOUNT, 'ids': None}, '4']]}
    dump('request.json', request)
    ordered = sorted(emails, key=lambda e: e['receivedAt'], reverse=True)
    mailboxes = [m | {'totalEmails': len(emails) if m['role'] == 'inbox' else 0, 'unreadEmails': sum(1 for e in emails if not e['keywords']) if m['role'] == 'inbox' else 0,
                      'totalThreads': len(emails) if m['role'] == 'inbox' else 0, 'unreadThreads': sum(1 for e in emails if not e['keywords']) if m['role'] == 'inbox' else 0,
                      'myRights': {'mayReadItems': True, 'mayAddItems': True, 'mayRemoveItems': True, 'maySetSeen': True, 'maySetKeywords': True,
                                   'mayCreateChild': True, 'mayRename': m['role'] is None, 'mayDelete': m['role'] is None, 'maySubmit': True},
                      'isSubscribed': True} for m in MAILBOXES]
    dump('response.json', {'methodResponses': [
        ['Mailbox/get', {'accountId': ACCOUNT, 'state': 'MB1', 'list': mailboxes, 'notFound': []}, '0'],
        ['Email/query', {'accountId': ACCOUNT, 'queryState': 'Q1', 'canCalculateChanges': True, 'position': 0,
                         'ids': [e['id'] for e in ordered], 'total': len(ordered)}, '1'],
        ['Email/get', {'accountId': ACCOUNT, 'state': 'E1', 'list': ordered, 'notFound': []}, '2'],
        ['error', {'type': 'cannotCalculateChanges', 'description': 'sinceState E-expired is too old'}, '3'],
        ['error', {'type': 'unknownMethod'}, '4']], 'sessionState': 'S1'})
    dump('push_state_change.json', {'@type': 'StateChange', 'changed': {ACCOUNT: {'Email': 'E2', 'Mailbox': 'MB2', 'Thread': 'T2'}}})
    for name in ('session.json', 'request.json', 'response.json', 'push_state_change.json'):
        print(name, (out / name).stat().st_size)
