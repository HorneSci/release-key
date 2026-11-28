#!/bin/sh
# Print the PEM (SubjectPublicKeyInfo) form of an ssh-ed25519 public key line, the form openssl reads.
#   sh pem.sh hornesci-release.pub
set -eu
key=$(cut -d' ' -f2 "${1:?usage: sh pem.sh KEY.pub}")
[ "$(cut -d' ' -f1 "$1")" = ssh-ed25519 ] || { echo "pem: $1 is not an ssh-ed25519 key" >&2; exit 1; }
echo '-----BEGIN PUBLIC KEY-----'
{ printf '\060\052\060\005\006\003\053\145\160\003\041\000'; printf '%s' "$key" | base64 -d | tail -c 32; } | base64
echo '-----END PUBLIC KEY-----'
