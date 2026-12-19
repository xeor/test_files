#!/usr/bin/env python3
# known_hosts (plain, @cert-authority, @revoked, ports, wildcards) and the same hashed by ssh-keygen -H, ssh_config,
# and FIDO security key pairs (sk-ssh-ed25519, sk-ecdsa-sha2-nistp256) in OpenSSH format. The sk private keys hold
# a random key handle, not one from a real authenticator: they parse but cannot sign.
import base64
import os
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

out = Path(__file__).resolve().parent.parent
pub = {name: (out / f'{name}.pub').read_text().split()[:2] for name in ('id_ed25519', 'id_ecdsa_p256', 'id_rsa_3072')}


def key(name):
    return ' '.join(pub[name])


def known_hosts():
    text = f'''test-files.example {key('id_ed25519')}
test-files.example,192.0.2.10 {key('id_rsa_3072')}
[test-files.example]:2222 {key('id_ecdsa_p256')}
[192.0.2.10]:2222 {key('id_ecdsa_p256')}
*.internal.test-files.example {key('id_ed25519')}
!bastion.test-files.example,*.test-files.example {key('id_rsa_3072')}
@cert-authority *.test-files.example {key('id_ed25519')}
@revoked old.test-files.example {key('id_rsa_3072')}
2001:db8::10 {key('id_ed25519')}
'''
    (out / 'known_hosts').write_text(text)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / 'known_hosts'
        path.write_text(text)
        subprocess.run(['ssh-keygen', '-q', '-H', '-f', str(path)], check=True, capture_output=True)
        shutil.copy(path, out / 'known_hosts_hashed')
    lookup = subprocess.run(['ssh-keygen', '-F', 'test-files.example', '-f', str(out / 'known_hosts_hashed')],
                            check=True, capture_output=True, text=True).stdout
    assert 'Host test-files.example found' in lookup


def ssh_config():
    (out / 'ssh_config').write_text('''Include ~/.ssh/config.d/*

Host bastion
    HostName bastion.test-files.example
    User admin
    Port 2222
    IdentityFile ~/.ssh/id_ed25519
    IdentitiesOnly yes

Host *.internal.test-files.example 192.0.2.*
    ProxyJump bastion
    User deploy
    ForwardAgent no
    StrictHostKeyChecking yes
    UserKnownHostsFile ~/.ssh/known_hosts_test_files

Host legacy
    HostName 192.0.2.20
    HostKeyAlgorithms +ssh-rsa
    PubkeyAcceptedAlgorithms +ssh-rsa
    KexAlgorithms +diffie-hellman-group14-sha1

Host tunnel
    HostName test-files.example
    LocalForward 5432 db.internal.test-files.example:5432
    DynamicForward 1080
    ControlMaster auto
    ControlPath ~/.ssh/cm-%r@%h:%p
    ControlPersist 10m

Host insecure
    HostName 203.0.113.66
    StrictHostKeyChecking no
    UserKnownHostsFile /dev/null
    ForwardAgent yes
    ProxyCommand nc -X 5 -x 127.0.0.1:1080 %h %p

Match host *.test-files.example exec "test -f ~/.ssh/use_sk"
    IdentityFile ~/.ssh/id_ed25519_sk
    SecurityKeyProvider internal

Host *
    ServerAliveInterval 60
    AddKeysToAgent yes
    HashKnownHosts yes
''')


def string(b):
    b = b.encode() if isinstance(b, str) else b
    return struct.pack('>I', len(b)) + b


def openssh_private(key_type, public_fields, private_fields, comment):
    public_blob = string(key_type) + b''.join(string(f) for f in public_fields)
    check = os.urandom(4)
    private = check + check + string(key_type) + b''.join(string(f) if not isinstance(f, int) else bytes([f])
                                                         for f in private_fields) + string(comment)
    private += bytes(range(1, 8 - len(private) % 8 + 1)) if len(private) % 8 else b''
    blob = (b'openssh-key-v1\0' + string('none') + string('none') + string(b'') + struct.pack('>I', 1) +
            string(public_blob) + string(private))
    body = base64.b64encode(blob).decode()
    pem = '-----BEGIN OPENSSH PRIVATE KEY-----\n' + '\n'.join(body[i:i + 70] for i in range(0, len(body), 70))
    return pem + '\n-----END OPENSSH PRIVATE KEY-----\n', base64.b64encode(public_blob).decode()


def security_keys():
    comment = 'test-files@example'
    # sk-ssh-ed25519: pubkey, application; private adds flags (user presence), key handle, reserved.
    ed = base64.b64decode(pub['id_ed25519'][1])
    ed_pk = ed[-32:]
    private, public = openssh_private('sk-ssh-ed25519@openssh.com', [ed_pk, 'ssh:'],
                                      [ed_pk, 'ssh:', 0x01, os.urandom(64), b''], comment)
    (out / 'id_ed25519_sk').write_text(private)
    (out / 'id_ed25519_sk.pub').write_text(f'sk-ssh-ed25519@openssh.com {public} {comment}\n')

    ec = base64.b64decode(pub['id_ecdsa_p256'][1])
    point = ec[-65:]
    private, public = openssh_private('sk-ecdsa-sha2-nistp256@openssh.com', ['nistp256', point, 'ssh:test-files'],
                                      ['nistp256', point, 'ssh:test-files', 0x05, os.urandom(64), b''], comment)
    (out / 'id_ecdsa_sk_resident').write_text(private)
    (out / 'id_ecdsa_sk_resident.pub').write_text(f'sk-ecdsa-sha2-nistp256@openssh.com {public} {comment}\n')
    for name in ('id_ed25519_sk', 'id_ecdsa_sk_resident'):
        (out / name).chmod(0o600)
        for path in (out / name, out / f'{name}.pub'):
            subprocess.run(['ssh-keygen', '-l', '-f', str(path)], check=True, stdout=subprocess.DEVNULL)
        derived = subprocess.run(['ssh-keygen', '-y', '-f', str(out / name)], check=True, capture_output=True,
                                 text=True).stdout.split()[:2]
        assert derived == (out / f'{name}.pub').read_text().split()[:2]


def main():
    known_hosts()
    ssh_config()
    security_keys()


if __name__ == '__main__':
    main()
