#!/bin/sh
# Make a HorneSci release key: an unencrypted ECDSA P-256 key pair in PEM form (mode 0600; ssh-keygen and openssl
# both read it) outside any git work tree, then print
# its public line, PEM form and fingerprint for publishing here and at https://deltarouting.com/in/.
#
#   sh keygen.sh DIR [COMMENT]        writes DIR/release_p256 and DIR/release_p256.pub
#
# Point the signer at the private file: SIGNING_KEY=DIR/release_p256, or that line in the airgap kit's untracked
# tools/airgap/signing.conf.local. Commit only the .pub and .pem output, never the private file.
set -eu
die() { echo "keygen: $*" >&2; exit 1; }
DIR=${1:-}; COMMENT=${2:-hornesci-release-$(date -u +%Y)}
[ -n "$DIR" ] || die "usage: sh keygen.sh DIR [COMMENT]"
mkdir -p "$DIR"
DIR=$(cd "$DIR" && pwd -P)
if git -C "$DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    die "$DIR is inside a git work tree: keep the private key outside every repository"
fi
KEY=$DIR/release_p256
[ ! -e "$KEY" ] || die "$KEY exists; refusing to overwrite a release key"
chmod 700 "$DIR"
ssh-keygen -q -t ecdsa -b 256 -m PEM -N '' -C "$COMMENT" -f "$KEY"
chmod 600 "$KEY"
cat "$KEY.pub"
sh "$(dirname "$0")/pem.sh" "$KEY.pub"
ssh-keygen -l -E sha256 -f "$KEY.pub"
