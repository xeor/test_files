#!/usr/bin/env python3
# Fake secrets, one per provider format, in corpus/. Checksums are valid where the format has one (GitHub and npm: CRC32 in base62),
# with a broken-checksum twin. Encoded variants of one GitHub token and one AWS key. manifest.json describes every file (no values).
# Fixed seed: output is stable. Then: _script/container.sh code/secret_scanner (gitleaks and trufflehog -> expected.json).
import base64
import hashlib
import hmac
import json
import random
import shutil
import string
import urllib.parse
import zlib
from pathlib import Path

here = Path(__file__).resolve().parent.parent
repo = here.parent.parent
corpus = here / 'corpus'
rng = random.Random(4242)
BASE62 = string.digits + string.ascii_uppercase + string.ascii_lowercase
HEX = '0123456789abcdef'
BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
URLSAFE = string.ascii_letters + string.digits + '_-'


def rand(alphabet, length):
    return ''.join(rng.choice(alphabet) for _ in range(length))


def base62(number, width):
    digits = ''
    while number:
        number, remainder = divmod(number, 62)
        digits = BASE62[remainder] + digits
    return digits.rjust(width, '0')


def crc32_token(prefix):
    entropy = rand(BASE62, 30)
    return prefix + entropy + base62(zlib.crc32(entropy.encode()), 6)


def broken_checksum(token):
    last = token[-1]
    return token[:-1] + BASE62[(BASE62.index(last) + 1) % 62]


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def jwt_hs256(payload, key):
    header = b64url(json.dumps({'alg': 'HS256', 'typ': 'JWT'}, separators=(',', ':')).encode())
    body = b64url(json.dumps(payload, separators=(',', ':')).encode())
    signature = hmac.new(key, f'{header}.{body}'.encode(), hashlib.sha256).digest()
    return f'{header}.{body}.{b64url(signature)}'


files, manifest = {}, {}


def add(name, provider, content, checksum='none in format', encoding='plain', documented=False):
    files[name] = content
    manifest[name] = {'provider': provider, 'checksum': checksum, 'encoding': encoding, 'documented example value': documented}


ghp = crc32_token('ghp_')
add('github_pat_classic.env', 'GitHub personal access token (classic)', f'GITHUB_TOKEN={ghp}\n', 'valid CRC32')
add('github_pat_classic_bad_checksum.env', 'GitHub personal access token (classic)', f'GITHUB_TOKEN={broken_checksum(ghp)}\n', 'broken CRC32')
for prefix, label in (('gho_', 'OAuth access token'), ('ghu_', 'App user-to-server token'), ('ghs_', 'App server-to-server token'),
                      ('ghr_', 'refresh token')):
    add(f'github_{prefix[:3]}.env', f'GitHub {label}', f'GH_{prefix[:3].upper()}_TOKEN={crc32_token(prefix)}\n', 'valid CRC32')
add('github_pat_fine_grained.env', 'GitHub fine-grained personal access token',
    f'GITHUB_TOKEN=github_pat_{rand(BASE62, 22)}_{rand(BASE62, 59)}\n')
npm = crc32_token('npm_')
add('npm_token.npmrc', 'npm access token', f'//registry.npmjs.org/:_authToken={npm}\n', 'valid CRC32')
add('npm_token_bad_checksum.npmrc', 'npm access token', f'//registry.npmjs.org/:_authToken={broken_checksum(npm)}\n', 'broken CRC32')
add('gitlab_pat.env', 'GitLab personal access token', f'GITLAB_TOKEN=glpat-{rand(URLSAFE, 20)}\n')
add('gitlab_runner.toml', 'GitLab runner authentication token', f'[[runners]]\n  url = "https://gitlab.test-files.example"\n  token = "glrt-{rand(URLSAFE, 20)}"\n')
add('slack_bot.env', 'Slack bot token', f'SLACK_BOT_TOKEN=xoxb-{rand(string.digits, 12)}-{rand(string.digits, 13)}-{rand(BASE62, 24)}\n')
add('slack_user.env', 'Slack user token', f'SLACK_USER_TOKEN=xoxp-{rand(string.digits, 12)}-{rand(string.digits, 12)}-{rand(string.digits, 13)}-{rand(HEX, 32)}\n')
add('slack_webhook.env', 'Slack incoming webhook',
    f'SLACK_WEBHOOK=https://hooks.slack.com/services/T{rand(string.ascii_uppercase + string.digits, 10)}/B{rand(string.ascii_uppercase + string.digits, 10)}/{rand(BASE62, 24)}\n')
add('stripe_test.env', 'Stripe secret key (test mode)', f'STRIPE_SECRET_KEY=sk_test_{rand(BASE62, 99)}\n')
add('stripe_live.env', 'Stripe secret key (live mode format)', f'STRIPE_SECRET_KEY=sk_live_{rand(BASE62, 99)}\n')
add('stripe_restricted.env', 'Stripe restricted key (test mode)', f'STRIPE_RESTRICTED_KEY=rk_test_{rand(BASE62, 99)}\n')
add('pypi_token.pypirc', 'PyPI API token', f'[pypi]\nusername = __token__\npassword = pypi-AgEIcHlwaS5vcmc{rand(URLSAFE, 140)}\n')
add('aws_documented_example.credentials', 'AWS access key (documented example)',
    '[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n', documented=True)
aws_id, aws_secret = 'AKIA' + rand(BASE32, 16), rand(string.ascii_letters + string.digits + '+/', 40)
add('aws_access_key.credentials', 'AWS access key', f'[default]\naws_access_key_id = {aws_id}\naws_secret_access_key = {aws_secret}\n')
add('aws_session.credentials', 'AWS temporary credentials',
    f'[default]\naws_access_key_id = ASIA{rand(BASE32, 16)}\naws_secret_access_key = {rand(string.ascii_letters + string.digits + "+/", 40)}\n'
    f'aws_session_token = {base64.b64encode(rng.randbytes(300)).decode()}\n')
private_key = (repo / 'crypto/key/rsa_2048_private.pem').read_text()
add('gcp_service_account.json', 'GCP service account key', json.dumps({
    'type': 'service_account', 'project_id': 'test-files-project', 'private_key_id': rand(HEX, 40), 'private_key': private_key,
    'client_email': 'ci@test-files-project.iam.gserviceaccount.com', 'client_id': rand(string.digits, 21),
    'auth_uri': 'https://accounts.google.com/o/oauth2/auth', 'token_uri': 'https://oauth2.googleapis.com/token'}, indent=2) + '\n')
add('gcp_api_key.env', 'Google API key', f'GOOGLE_API_KEY=AIza{rand(URLSAFE, 35)}\n')
add('azure_storage.env', 'Azure storage account key',
    f'AZURE_STORAGE_CONNECTION_STRING=DefaultEndpointsProtocol=https;AccountName=testfiles;AccountKey={base64.b64encode(rng.randbytes(64)).decode()};EndpointSuffix=core.windows.net\n')
add('azure_sas.env', 'Azure SAS token', 'AZURE_SAS_URL=https://testfiles.blob.core.windows.net/data?sv=2022-11-02&ss=b&srt=sco&sp=rl'
    f'&se=2099-12-31T00:00:00Z&st=2026-12-01T00:00:00Z&spr=https&sig={urllib.parse.quote(base64.b64encode(rng.randbytes(32)).decode(), safe="")}\n')
add('openai.env', 'OpenAI project key', f'OPENAI_API_KEY=sk-proj-{rand(URLSAFE, 74)}T3BlbkFJ{rand(URLSAFE, 74)}\n')
add('anthropic.env', 'Anthropic API key', f'ANTHROPIC_API_KEY=sk-ant-api03-{rand(URLSAFE, 93)}AA\n')
add('huggingface.env', 'Hugging Face access token', f'HF_TOKEN=hf_{rand(string.ascii_letters, 34)}\n')
add('twilio.env', 'Twilio API key', f'TWILIO_API_KEY=SK{rand(HEX, 32)}\n')
add('sendgrid.env', 'SendGrid API key', f'SENDGRID_API_KEY=SG.{rand(URLSAFE, 22)}.{rand(URLSAFE, 43)}\n')
add('telegram.env', 'Telegram bot token', f'TELEGRAM_BOT_TOKEN={rand(string.digits, 10)}:AA{rand(URLSAFE, 33)}\n')
add('shopify.env', 'Shopify access token', f'SHOPIFY_ACCESS_TOKEN=shpat_{rand(HEX, 32)}\n')
add('digitalocean.env', 'DigitalOcean personal access token', f'DIGITALOCEAN_TOKEN=dop_v1_{rand(HEX, 64)}\n')
add('jwt.env', 'JSON Web Token (HS256, key p4ssw0rd)', f'AUTH_TOKEN={jwt_hs256({"sub": "dev@test-files.example", "iat": 1797379200}, b"p4ssw0rd")}\n')
add('private_key.pem', 'PEM private key (crypto/key/ec_p256_private.pem)', (repo / 'crypto/key/ec_p256_private.pem').read_text())
add('docker_config.json', 'Docker registry auth', json.dumps({'auths': {'registry.test-files.example': {
    'auth': base64.b64encode(b'test-files:p4ssw0rd').decode()}}}, indent=2) + '\n')
add('database_url.env', 'URL with credentials', 'DATABASE_URL=postgres://admin:p4ssw0rd@db.test-files.example:5432/app\n')

# encoded variants of ghp and the AWS key
add('encoded_base64.txt', 'GitHub personal access token (classic)', base64.b64encode(f'GITHUB_TOKEN={ghp}'.encode()).decode() + '\n',
    'valid CRC32', 'base64 of the assignment')
add('encoded_url.txt', 'GitHub personal access token (classic)',
    f'https://ci.test-files.example/hook?token=ghp%5F{ghp[4:]}\n', 'valid CRC32', 'URL query with the underscore percent-encoded')
add('encoded_split.py', 'GitHub personal access token (classic)',
    f'TOKEN = (\n    "{ghp[:14]}"\n    "{ghp[14:28]}"\n    "{ghp[28:]}"\n)\n', 'valid CRC32', 'split across lines with string concatenation')
add('encoded_hex.txt', 'AWS access key', f'{(aws_id + ":" + aws_secret).encode().hex()}\n', encoding='hex of id:secret')
add('encoded_json_unicode.json', 'AWS access key',
    '{"key": "' + ''.join(f'\\u{ord(c):04x}' for c in aws_id) + '", "secret": "' + aws_secret.replace('/', '\\/') + '"}\n',
    encoding='JSON \\u escapes for the id, \\/ in the secret')
add('encoded_reversed.txt', 'GitHub personal access token (classic)', f'{ghp[::-1]}\n', 'valid CRC32', 'reversed')

shutil.rmtree(corpus, ignore_errors=True)
corpus.mkdir()
for name, content in files.items():
    (corpus / name).write_text(content)
(here / 'manifest.json').write_text(json.dumps(manifest, indent=1) + '\n')
print(f'{len(files)} files in {corpus}')
