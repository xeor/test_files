#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["scapy", "cryptography"]
# ///
# Windows authentication captures with real cryptography (password p4ssw0rd everywhere):
# - SMB 3.0.2 negotiate, session setup with SPNEGO/NTLMv2 (verified by the server side), tree connect, logoff
# - Kerberos AS/TGS exchanges, see the section below
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from scapy.asn1.asn1 import ASN1_BOOLEAN, ASN1_GENERAL_STRING, ASN1_GENERALIZED_TIME, ASN1_INTEGER, ASN1_STRING
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.kerberos import (ETYPE_INFO2, ETYPE_INFO_ENTRY2, PA_ENC_TS_ENC, PA_PAC_REQUEST, PADATA, EncASRepPart, EncryptedData,
                                   EncryptionKey, EncTGSRepPart, EncTicketPart, Kerberos, KRB_AP_REQ, KRB_AS_REP, KRB_AS_REQ,
                                   KRB_Authenticator, KRB_ERROR, KRB_KDC_REQ_BODY, KRB_TGS_REP, KRB_TGS_REQ, KRB_Ticket, LastReqItem,
                                   MethodData, PrincipalName, TransitedEncoding)
from scapy.layers.l2 import Ether
from scapy.layers.netbios import NBTSession
from scapy.layers.ntlm import MD4le, NTLMSSP
from scapy.layers.smb2 import (SMB2_Header, SMB2_Negotiate_Protocol_Request, SMB2_Negotiate_Protocol_Response,
                               SMB2_Session_Logoff_Request, SMB2_Session_Logoff_Response, SMB2_Session_Setup_Request,
                               SMB2_Session_Setup_Response, SMB2_Tree_Connect_Request, SMB2_Tree_Connect_Response)
from scapy.layers.spnego import SPNEGOSSP
from scapy.libs.rfc3961 import EncryptionType, Key
from scapy.utils import wrpcap

pcap_dir = Path(__file__).resolve().parent.parent / 'pcap'
CLIENT, SERVER = '192.0.2.10', '198.51.100.20'
CLIENT_MAC, SERVER_MAC = '02:00:00:00:00:10', '02:00:00:00:00:20'
START = 1372075200.0
GSS_S_COMPLETE = 0
FILETIME_2013_06_24 = 130165488000000000
STATUS_SUCCESS, STATUS_MORE_PROCESSING_REQUIRED = 0, 0xC0000016
NEGOTIATE, SESSION_SETUP, LOGOFF, TREE_CONNECT = 0, 1, 2, 3
SERVER_TO_REDIR = 0x1


def frame(from_client):
    if from_client:
        return Ether(src=CLIENT_MAC, dst=SERVER_MAC) / IP(src=CLIENT, dst=SERVER)
    return Ether(src=SERVER_MAC, dst=CLIENT_MAC) / IP(src=SERVER, dst=CLIENT)


def tcp_session(sport, dport, messages):
    """messages: [(from_client, bytes)] -> handshake, one segment per message, FIN."""
    seq = {True: 1000, False: 5000}
    packets = [frame(True) / TCP(sport=sport, dport=dport, flags='S', seq=seq[True] - 1),
               frame(False) / TCP(sport=dport, dport=sport, flags='SA', seq=seq[False] - 1, ack=seq[True]),
               frame(True) / TCP(sport=sport, dport=dport, flags='A', seq=seq[True], ack=seq[False])]
    for from_client, data in messages:
        ports = (sport, dport) if from_client else (dport, sport)
        packets.append(frame(from_client) / TCP(sport=ports[0], dport=ports[1], flags='PA', seq=seq[from_client], ack=seq[not from_client]) / data)
        seq[from_client] += len(data)
    packets += [frame(True) / TCP(sport=sport, dport=dport, flags='FA', seq=seq[True], ack=seq[False]),
                frame(False) / TCP(sport=dport, dport=sport, flags='FA', seq=seq[False], ack=seq[True] + 1),
                frame(True) / TCP(sport=sport, dport=dport, flags='A', seq=seq[True] + 1, ack=seq[False] + 1)]
    for index, packet in enumerate(packets):
        packet.time = START + index * 0.001
    return packets


# --- SMB2 with NTLM
client_ssp = SPNEGOSSP([NTLMSSP(UPN='jane@TEST-FILES', PASSWORD='p4ssw0rd')])
server_ssp = SPNEGOSSP([NTLMSSP(IDENTITIES={'jane': MD4le('p4ssw0rd')}, DOMAIN_NB_NAME='TEST-FILES', COMPUTER_NB_NAME='FILESERVER',
                                DOMAIN_FQDN='test-files.example', COMPUTER_FQDN='fileserver.test-files.example')])
SESSION_ID = 0x0000130624000001
messages, mid = [], 0


def smb(from_client, command, body, status=STATUS_SUCCESS, session_id=0, tree_id=0):
    header = SMB2_Header(Command=command, Status=status, MID=mid, SessionId=session_id, TID=tree_id,
                         CreditRequest=1, Flags=0 if from_client else SERVER_TO_REDIR)
    messages.append((from_client, bytes(NBTSession() / header / body)))


smb(True, NEGOTIATE, SMB2_Negotiate_Protocol_Request(Dialects=[0x0202, 0x0210, 0x0300, 0x0302], SecurityMode=1,
                                                       ClientGUID=b'test_files-cli\0\0'))
smb(False, NEGOTIATE, SMB2_Negotiate_Protocol_Response(DialectRevision=0x0302, SecurityMode=1, GUID=b'test_files-srv\0\0',
                                                         ServerTime=FILETIME_2013_06_24, ServerStartTime=FILETIME_2013_06_24, MaxTransactionSize=65536,
                                                         MaxReadSize=65536, MaxWriteSize=65536))
# scapy's NTLM takes challenges, MachineID and session key from os.urandom and timestamps from time.time.
with mock.patch('os.urandom', random.Random(130624).randbytes), mock.patch('time.time', lambda: START):
    client_context = server_context = server_token = None
    session_id = 0
    while True:
        mid += 1
        client_context, client_token, client_status = client_ssp.GSS_Init_sec_context(client_context, server_token)
        if client_token is None:
            break
        smb(True, SESSION_SETUP, SMB2_Session_Setup_Request(SecurityMode=1, Buffer=[('SecurityBlob', client_token)]), session_id=session_id)
        server_context, server_token, server_status = server_ssp.GSS_Accept_sec_context(server_context, client_token)
        session_id = SESSION_ID
        status = STATUS_SUCCESS if server_status == GSS_S_COMPLETE else STATUS_MORE_PROCESSING_REQUIRED
        smb(False, SESSION_SETUP, SMB2_Session_Setup_Response(Buffer=[('Security', server_token)]), status=status, session_id=session_id)
        if server_status == GSS_S_COMPLETE:
            break
if server_status != GSS_S_COMPLETE:
    raise RuntimeError('NTLM authentication was not accepted by the server side')
mid += 1
smb(True, TREE_CONNECT, SMB2_Tree_Connect_Request(Buffer=[('Path', '\\\\fileserver.test-files.example\\share')]), session_id=session_id)
smb(False, TREE_CONNECT, SMB2_Tree_Connect_Response(ShareType=1, MaximalAccess=0x001F01FF), session_id=session_id, tree_id=1)
mid += 1
smb(True, LOGOFF, SMB2_Session_Logoff_Request(), session_id=session_id)
smb(False, LOGOFF, SMB2_Session_Logoff_Response(), session_id=session_id)
wrpcap(str(pcap_dir / 'smb2_ntlmv2_session_setup_tree_connect.pcap'), tcp_session(50445, 445, messages))

# --- Kerberos (realm TEST-FILES.EXAMPLE, UDP 88): pre-authentication, kerberoasting and AS-REP roasting.
# Keys from p4ssw0rd: jane (AES256), svc_sql (RC4 = NT hash, its service ticket is kerberoastable),
# legacy_app (no pre-authentication, RC4 AS-REP is roastable). krbtgt uses its own password.
REALM = 'TEST-FILES.EXAMPLE'
KDC = '192.0.2.88'
KDC_MAC = '02:00:00:00:00:88'
AUTHTIME = datetime(2013, 6, 24, 12, 0, 0, tzinfo=timezone.utc)
ENDTIME = AUTHTIME + timedelta(hours=10)
RENEW_TILL = AUTHTIME + timedelta(days=7)
AES256, RC4 = EncryptionType.AES256_CTS_HMAC_SHA1_96, EncryptionType.RC4_HMAC
KEY_USAGE = {'pa_enc_timestamp': 1, 'ticket': 2, 'as_rep': 3, 'tgs_authenticator': 7, 'tgs_rep': 8}


def password_key(etype, principal, password='p4ssw0rd'):
    return Key.string_to_key(etype, password.encode(), (REALM + principal).encode())


def principal(*names, name_type=1):
    return PrincipalName(nameType=ASN1_INTEGER(name_type), nameString=[ASN1_GENERAL_STRING(n) for n in names])


def encrypted(key, packet, usage, confounder):
    data = EncryptedData()
    data.encrypt(key, packet, confounder=confounder, key_usage_number=usage)
    return data


def gtime(value):
    return ASN1_GENERALIZED_TIME(value)


def ticket(sname, server_key, session_key, client, confounder):
    part = EncTicketPart(flags='forwardable+renewable+initial+pre-authent', key=EncryptionKey(keytype=session_key.etype, keyvalue=session_key.key),
                         crealm=ASN1_GENERAL_STRING(REALM), cname=principal(client),
                         transited=TransitedEncoding(trType=ASN1_INTEGER(1), contents=ASN1_STRING(b'')),
                         authtime=gtime(AUTHTIME), starttime=gtime(AUTHTIME), endtime=gtime(ENDTIME), renewTill=gtime(RENEW_TILL))
    return KRB_Ticket(realm=ASN1_GENERAL_STRING(REALM), sname=sname, encPart=encrypted(server_key, part, KEY_USAGE['ticket'], confounder))


def kdc_rep_part(cls, session_key, nonce, sname):
    return cls(key=EncryptionKey(keytype=session_key.etype, keyvalue=session_key.key),
               lastReq=[LastReqItem(lrType=ASN1_INTEGER(0), lrValue=gtime(AUTHTIME))], nonce=ASN1_INTEGER(nonce),
               flags='forwardable+renewable+initial+pre-authent', authtime=gtime(AUTHTIME), starttime=gtime(AUTHTIME),
               endtime=gtime(ENDTIME), renewTill=gtime(RENEW_TILL), keyExpiration=None, srealm=ASN1_GENERAL_STRING(REALM), sname=sname)


def as_req(client, nonce, etypes, padata=()):
    body = KRB_KDC_REQ_BODY(kdcOptions='forwardable+renewable+canonicalize+renewable-ok', cname=principal(client),
                            realm=ASN1_GENERAL_STRING(REALM), sname=principal('krbtgt', REALM, name_type=2),
                            till=gtime(ENDTIME), rtime=gtime(RENEW_TILL), nonce=ASN1_INTEGER(nonce), etype=[ASN1_INTEGER(e) for e in etypes])
    pac_request = PADATA(padataType=ASN1_INTEGER(128), padataValue=PA_PAC_REQUEST(includePac=ASN1_BOOLEAN(-1)))
    return Kerberos(root=KRB_AS_REQ(padata=[*padata, pac_request], reqBody=body))


krbtgt_key = password_key(AES256, 'krbtgt', 'krbtgt-test_files')
jane_key = password_key(AES256, 'jane')
svc_sql_key = password_key(RC4, 'svc_sql')
legacy_key = password_key(RC4, 'legacy_app')
tgt_session = Key(AES256, key=bytes(range(32)))
service_session = Key(RC4, key=bytes(range(16, 32)))
legacy_session = Key(RC4, key=bytes(range(32, 48)))
krbtgt_name = principal('krbtgt', REALM, name_type=2)
spn = principal('MSSQLSvc', 'db.test-files.example:1433', name_type=2)
kerberos = []


def udp(from_client, message, client_port):
    ports = (client_port, 88) if from_client else (88, client_port)
    addresses = (CLIENT, KDC, CLIENT_MAC, KDC_MAC) if from_client else (KDC, CLIENT, KDC_MAC, CLIENT_MAC)
    kerberos.append(Ether(src=addresses[2], dst=addresses[3]) / IP(src=addresses[0], dst=addresses[1])
                    / UDP(sport=ports[0], dport=ports[1]) / message)


# jane: AS-REQ without pre-authentication, PREAUTH_REQUIRED with ETYPE-INFO2, AS-REQ with PA-ENC-TIMESTAMP, AS-REP
udp(True, as_req('jane', 130624001, [AES256, EncryptionType.AES128_CTS_HMAC_SHA1_96, RC4]), 51001)
etype_info = PADATA(padataType=ASN1_INTEGER(19), padataValue=ETYPE_INFO2(seq=[ETYPE_INFO_ENTRY2(etype=ASN1_INTEGER(AES256),
                                                                                                salt=ASN1_GENERAL_STRING(REALM + 'jane'))]))
udp(False, Kerberos(root=KRB_ERROR(stime=gtime(AUTHTIME), susec=ASN1_INTEGER(0), errorCode=ASN1_INTEGER(25), crealm=ASN1_GENERAL_STRING(REALM),
                                   cname=principal('jane'), realm=ASN1_GENERAL_STRING(REALM), sname=krbtgt_name,
                                   eData=ASN1_STRING(bytes(MethodData(seq=[etype_info]))))), 51001)
timestamp = PADATA(padataType=ASN1_INTEGER(2), padataValue=encrypted(jane_key, PA_ENC_TS_ENC(patimestamp=gtime(AUTHTIME), pausec=ASN1_INTEGER(0)),
                                                                      KEY_USAGE['pa_enc_timestamp'], b'\x01' * 16))
udp(True, as_req('jane', 130624002, [AES256], [timestamp]), 51002)
tgt = ticket(krbtgt_name, krbtgt_key, tgt_session, 'jane', b'\x02' * 16)
udp(False, Kerberos(root=KRB_AS_REP(crealm=ASN1_GENERAL_STRING(REALM), cname=principal('jane'), ticket=tgt,
                                    encPart=encrypted(jane_key, kdc_rep_part(EncASRepPart, tgt_session, 130624002, krbtgt_name),
                                                      KEY_USAGE['as_rep'], b'\x03' * 16))), 51002)

# Kerberoasting: TGS-REQ for an SPN asking for RC4, service ticket encrypted with svc_sql's RC4 key
authenticator = KRB_Authenticator(crealm=ASN1_GENERAL_STRING(REALM), cname=principal('jane'), cusec=ASN1_INTEGER(0), ctime=gtime(AUTHTIME))
ap_req = KRB_AP_REQ(apOptions='', ticket=tgt, authenticator=encrypted(tgt_session, authenticator, KEY_USAGE['tgs_authenticator'], b'\x04' * 16))
tgs_body = KRB_KDC_REQ_BODY(kdcOptions='forwardable+renewable+canonicalize', realm=ASN1_GENERAL_STRING(REALM), sname=spn,
                            till=gtime(ENDTIME), rtime=gtime(RENEW_TILL), nonce=ASN1_INTEGER(130624003), etype=[ASN1_INTEGER(RC4)])
udp(True, Kerberos(root=KRB_TGS_REQ(padata=[PADATA(padataType=ASN1_INTEGER(1), padataValue=ap_req)], reqBody=tgs_body)), 51003)
service_ticket = ticket(spn, svc_sql_key, service_session, 'jane', b'\x05' * 8)
udp(False, Kerberos(root=KRB_TGS_REP(msgType=ASN1_INTEGER(13), crealm=ASN1_GENERAL_STRING(REALM), cname=principal('jane'), ticket=service_ticket,
                                     encPart=encrypted(tgt_session, kdc_rep_part(EncTGSRepPart, service_session, 130624003, spn),
                                                       KEY_USAGE['tgs_rep'], b'\x06' * 16))), 51003)

# AS-REP roasting: legacy_app does not require pre-authentication, the AS-REP comes back RC4-encrypted with its key
udp(True, as_req('legacy_app', 130624004, [RC4]), 51004)
legacy_tgt = ticket(krbtgt_name, krbtgt_key, legacy_session, 'legacy_app', b'\x07' * 16)
udp(False, Kerberos(root=KRB_AS_REP(crealm=ASN1_GENERAL_STRING(REALM), cname=principal('legacy_app'), ticket=legacy_tgt,
                                    encPart=encrypted(legacy_key, kdc_rep_part(EncASRepPart, legacy_session, 130624004, krbtgt_name),
                                                      KEY_USAGE['as_rep'], b'\x08' * 8))), 51004)
for index, packet in enumerate(kerberos):
    packet.time = START + index * 0.001
wrpcap(str(pcap_dir / 'kerberos_preauth_kerberoasting_asreproasting.pcap'), kerberos)
