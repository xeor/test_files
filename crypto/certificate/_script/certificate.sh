#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

openssl req -x509 -newkey rsa:2048 -nodes -days 36500 -subj '/CN=test-files.example' \
  -addext 'subjectAltName=DNS:test-files.example' \
  -keyout self_signed_rsa2048_key.pem -out self_signed_rsa2048_cert.pem
openssl req -new -key self_signed_rsa2048_key.pem -subj '/CN=test-files.example' -out rsa2048_csr.pem
