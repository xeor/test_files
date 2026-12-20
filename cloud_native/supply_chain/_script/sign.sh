#!/bin/sh
# Real key-pair signatures with a valid and a tampered case each, verified by the signing tool itself. Runs in _script/Containerfile:
#   _script/container.sh cloud_native/supply_chain
# Writes signed/{cosign,helm,notation}/ and signed/expected.json (exit code and last output line of every verification).
# Key passwords are p4ssw0rd. Nothing goes to a transparency log.
set -eu
root=$(pwd)
out=$root/signed
work=$(mktemp -d)
results=$work/results.tsv
rm -rf "$out"
mkdir -p "$out/cosign" "$out/helm" "$out/notation"
: > "$results"

# check <name> <expected: ok|fail> <command...>: run a verification, record exit code and last output line
check() {
    name=$1 want=$2
    shift 2
    if "$@" > "$work/check.log" 2>&1; then code=0; else code=$?; fi
    last=$(grep -v '^\s*$' "$work/check.log" | tail -n 1 | tr '\t' ' ')
    printf '%s\t%s\t%s\t%s\n' "$name" "$want" "$code" "$last" >> "$results"
}

# --- cosign: blob signature and SLSA attestation, key pair
export COSIGN_PASSWORD=p4ssw0rd
cd "$out/cosign"
cosign generate-key-pair > /dev/null 2>&1
cp "$root/in_toto/valid/final_product/dist/countryinfo-1.0.0.tar.gz" countryinfo-1.0.0.tar.gz
cp countryinfo-1.0.0.tar.gz countryinfo-1.0.0-tampered.tar.gz
printf 'tampered\n' >> countryinfo-1.0.0-tampered.tar.gz
cosign sign-blob --yes --key cosign.key --use-signing-config=false --tlog-upload=false --bundle countryinfo-1.0.0.tar.gz.sigstore.json countryinfo-1.0.0.tar.gz > /dev/null
python3 -c 'import json, sys; print(json.dumps(json.load(open(sys.argv[1]))["predicate"], indent=1))' "$root/slsa_provenance.intoto.json" > slsa_predicate.json
cosign attest-blob --yes --key cosign.key --use-signing-config=false --tlog-upload=false --type slsaprovenance1 --predicate slsa_predicate.json \
    --bundle countryinfo-1.0.0.tar.gz.attestation.sigstore.json countryinfo-1.0.0.tar.gz > /dev/null
python3 - <<'EOF'
import base64, json
bundle = json.load(open('countryinfo-1.0.0.tar.gz.attestation.sigstore.json'))
envelope = bundle['dsseEnvelope']
statement = json.loads(base64.b64decode(envelope['payload']))
statement['predicate']['buildDefinition']['externalParameters'] = {'tampered': True}
envelope['payload'] = base64.b64encode(json.dumps(statement).encode()).decode()
json.dump(bundle, open('countryinfo-1.0.0.tar.gz.attestation-tampered.sigstore.json', 'w'), indent=1)
EOF
check cosign_blob_valid ok cosign verify-blob --key cosign.pub --insecure-ignore-tlog=true --bundle countryinfo-1.0.0.tar.gz.sigstore.json countryinfo-1.0.0.tar.gz
check cosign_blob_tampered fail cosign verify-blob --key cosign.pub --insecure-ignore-tlog=true --bundle countryinfo-1.0.0.tar.gz.sigstore.json countryinfo-1.0.0-tampered.tar.gz
check cosign_attestation_valid ok cosign verify-blob-attestation --key cosign.pub --insecure-ignore-tlog=true --type slsaprovenance1 \
    --bundle countryinfo-1.0.0.tar.gz.attestation.sigstore.json countryinfo-1.0.0.tar.gz
check cosign_attestation_tampered fail cosign verify-blob-attestation --key cosign.pub --insecure-ignore-tlog=true --type slsaprovenance1 \
    --bundle countryinfo-1.0.0.tar.gz.attestation-tampered.sigstore.json countryinfo-1.0.0.tar.gz

# --- helm: chart provenance (.prov) signed with an RSA OpenPGP key
export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
gpg --batch --pinentry-mode loopback --passphrase p4ssw0rd --quick-gen-key 'Test Files Helm <helm@test-files.example>' rsa3072 sign 2099-12-31 2> /dev/null
cd "$out/helm"
gpg --batch --export > pubring.gpg
gpg --batch --pinentry-mode loopback --passphrase p4ssw0rd --export-secret-keys > secring.gpg
printf 'p4ssw0rd' > "$work/passphrase"
helm package --sign --key 'Test Files Helm' --keyring secring.gpg --passphrase-file "$work/passphrase" "$root/../kubernetes/helm/countryinfo" > /dev/null
chart=$(ls countryinfo-*.tgz)
mkdir tampered
cp "$chart" "$chart.prov" tampered/
printf 'tampered' >> "tampered/$chart"
check helm_valid ok helm verify --keyring pubring.gpg "$chart"
check helm_tampered fail helm verify --keyring pubring.gpg "tampered/$chart"

# --- notation: JWS signature on an OCI layout, local test CA
export NOTATION_EXPERIMENTAL=1 XDG_CONFIG_HOME="$work/config"
notation cert generate-test --default test-files.example > /dev/null
cd "$out/notation"
cp -R "$root/../container/oci_layout" layout
notation sign --oci-layout --signature-format jws 'layout:latest' > /dev/null
cp "$XDG_CONFIG_HOME/notation/localkeys/test-files.example.crt" test-files.example.crt
cat > trustpolicy.oci.json <<'EOF'
{"version": "1.0", "trustPolicies": [{"name": "test-files", "registryScopes": ["local/countryinfo"], "signatureVerification": {"level": "strict"},
  "trustStores": ["ca:test-files.example"], "trustedIdentities": ["*"]}]}
EOF
notation policy import --force trustpolicy.oci.json > /dev/null
cp -R layout layout_tampered
python3 - <<'EOF'
import hashlib, json, pathlib
layout = pathlib.Path('layout_tampered')
blobs = layout / 'blobs/sha256'
index = json.loads((layout / 'index.json').read_text())
image = next(m for m in index['manifests'] if m.get('annotations', {}).get('org.opencontainers.image.ref.name') == 'latest')
manifest = json.loads((blobs / image['digest'][7:]).read_text())
config = json.loads((blobs / manifest['config']['digest'][7:]).read_text())
config['config']['Entrypoint'] = ['/hello', '--tampered']
config_bytes = json.dumps(config, separators=(',', ':')).encode()
(blobs / hashlib.sha256(config_bytes).hexdigest()).write_bytes(config_bytes)
manifest['config'] |= {'digest': 'sha256:' + hashlib.sha256(config_bytes).hexdigest(), 'size': len(config_bytes)}
manifest_bytes = json.dumps(manifest, separators=(',', ':')).encode()
(blobs / hashlib.sha256(manifest_bytes).hexdigest()).write_bytes(manifest_bytes)
image |= {'digest': 'sha256:' + hashlib.sha256(manifest_bytes).hexdigest(), 'size': len(manifest_bytes)}
(layout / 'index.json').write_text(json.dumps(index, indent=2) + '\n')
EOF
check notation_valid ok notation verify --oci-layout --scope local/countryinfo 'layout:latest'
check notation_tampered fail notation verify --oci-layout --scope local/countryinfo 'layout_tampered:latest'

# --- results
cd "$root"
python3 - "$results" "$out/expected.json" \
    "$(cosign version 2>&1 | grep -m1 GitVersion | tr -s ' ')" "$(helm version --short)" "$(notation version | grep -m1 Version | tr -s ' ')" <<'EOF'
import json, sys
results_path, expected_path, cosign, helm, notation = sys.argv[1:]
results, wrong = {}, []
for line in open(results_path):
    name, want, code, last = line.rstrip('\n').split('\t')
    results[name] = {'expected': want, 'exit code': int(code), 'last line': last}
    if (code == '0') != (want == 'ok'):
        wrong.append(name)
json.dump({'versions': {'cosign': cosign, 'helm': helm, 'notation': notation}, 'verifications': results, 'not as expected': wrong},
          open(expected_path, 'w'), indent=1)
open(expected_path, 'a').write('\n')
print(json.dumps(results, indent=1))
if wrong:
    sys.exit(f'not as expected: {wrong}')
EOF
rm -rf "$work"
