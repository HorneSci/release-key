#!/bin/sh
# Print the PEM (SubjectPublicKeyInfo) form of an ecdsa-sha2-nistp256 public key line, the form openssl reads.
#   sh pem.sh hornesci-release.pub
set -eu
[ "$(cut -d' ' -f1 "${1:?usage: sh pem.sh KEY.pub}")" = ecdsa-sha2-nistp256 ] || { echo "pem: $1 is not an ecdsa-sha2-nistp256 key" >&2; exit 1; }
echo '-----BEGIN PUBLIC KEY-----'
{ printf '\060\131\060\023\006\007\052\206\110\316\075\002\001\006\010\052\206\110\316\075\003\001\007\003\102\000'
  cut -d' ' -f2 "$1" | base64 -d | tail -c 65; } | base64 | tr -d '\n' | fold -w 64; echo
echo '-----END PUBLIC KEY-----'
