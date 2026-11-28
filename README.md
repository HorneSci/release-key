# HorneSci release key

The public half of the key that signs HorneSci offline kits and billing-arm unlock keys. The same key is served at
https://deltarouting.com/in/. The private half lives on the release owner's machine and never in this repository.

```
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHrpbBwga+PcPs+56i7vFJu0I/YiV2WcxhlmWkAiY0k8 hornesci-release-2026
SHA256:27WvrpzaAI+nf/2KtJ6kK+va8VziQiWbXL7Nt1BlfSU
```

| File | Use |
| --- | --- |
| `hornesci-release.pub` | the key for `ssh-keygen -Y verify` (OpenSSH 8.1+) |
| `hornesci-release.pem` | the same key for `openssl pkeyutl -verify` (OpenSSL 1.1.1+, RHEL 8) |
| `keygen.sh` | makes a new release key pair outside any git work tree |
| `pem.sh` | prints the PEM form of an ssh-ed25519 key line |
| `unlock.py` | issues and verifies timed billing-arm unlock keys |

## Check an offline kit

The kit carries two signatures from this key: `.sig` (ssh-keygen) and `.osig` (openssl). Either one proves the kit.

```sh
ssh-keygen -l -E sha256 -f hornesci-release.pub      # SHA256:27WvrpzaAI+nf/2KtJ6kK+va8VziQiWbXL7Nt1BlfSU
printf 'hornesci-kit-publisher namespaces="hornesci-kit" %s\n' "$(cut -d' ' -f1,2 hornesci-release.pub)" > allowed_signers
ssh-keygen -Y verify -f allowed_signers -I hornesci-kit-publisher -n hornesci-kit -s KIT.tar.sig < KIT.tar
```

RHEL 8 (OpenSSH 8.0):

```sh
printf 'hornesci-kit %s\n' "$(sha256sum < KIT.tar | cut -d' ' -f1)" > tar.msg
openssl pkeyutl -verify -pubin -inkey hornesci-release.pem -rawin -in tar.msg -sigfile KIT.tar.osig
```

## Unlock keys

A timed unlock key licenses the billing arm from its issue time until its expiry. It reads
`hsu1.<payload>.<signature>`: base64url JSON `{"arm":"billing","exp":…,"iat":…,"sub":…}` and an Ed25519 signature
over `hornesci-unlock <payload>` and a newline.

```sh
python3 unlock.py verify hornesci-release.pub hsu1.…           # unlock: OK: billing arm licensed to … until …
python3 unlock.py issue ~/.config/hornesci-release/release_ed25519 acme-corp 365
```

https://deltarouting.com/in/keygen issues and checks the same keys.

## New key

```sh
sh keygen.sh ~/.config/hornesci-release
```

Commit the printed public line and PEM here, update https://deltarouting.com/in/, and point the kit's untracked
`tools/airgap/signing.conf.local` at the private file.
