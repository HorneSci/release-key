# HorneSci release key

The public half of the key that signs HorneSci offline kits and billing-arm unlock keys: ECDSA P-256, so that
`ssh-keygen -Y` and `openssl dgst` (OpenSSL 1.1.1 on RHEL 8 included) both check it. The same key is served at
https://deltarouting.com/in/. The private half lives on the release owner's machine and never in this repository.

```
ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBKOV3T2cVonw4TsF0Ld+4KCNdZ0tHUB/EqbNDlTf5pwL/ZzBvMdBBGaNSjCnzVoeEIq8uy/z/dzp4hKKQD+KXVE= hornesci-release-2026
SHA256:I34sngSIKEYRrPufSyAF1DN7VgDdCIqzc1BZQJSyBX8
```

| File | Use |
| --- | --- |
| `hornesci-release.pub` | the key for `ssh-keygen -Y verify` (OpenSSH 8.1+) |
| `hornesci-release.pem` | the same key for `openssl pkeyutl -verify` (OpenSSL 1.1.1+, RHEL 8) |
| `keygen.sh` | makes a new release key pair outside any git work tree |
| `pem.sh` | prints the PEM form of an ecdsa-sha2-nistp256 key line |
| `unlock.py` | issues and verifies timed billing-arm unlock keys |

## Check an offline kit

The kit carries two signatures from this key: `.sig` (ssh-keygen) and `.osig` (openssl). Either one proves the kit.

```sh
ssh-keygen -l -E sha256 -f hornesci-release.pub      # SHA256:I34sngSIKEYRrPufSyAF1DN7VgDdCIqzc1BZQJSyBX8
printf 'hornesci-kit-publisher namespaces="hornesci-kit" %s\n' "$(cut -d' ' -f1,2 hornesci-release.pub)" > allowed_signers
ssh-keygen -Y verify -f allowed_signers -I hornesci-kit-publisher -n hornesci-kit -s KIT.tar.sig < KIT.tar
```

RHEL 8 (OpenSSH 8.0):

```sh
openssl dgst -sha256 -verify hornesci-release.pem -signature KIT.tar.osig KIT.tar      # Verified OK
```

## Unlock keys

A timed unlock key licenses the billing arm from its issue time until its expiry. It reads
`hsu1.<payload>.<signature>`: base64url JSON `{"arm":"billing","exp":…,"iat":…,"sub":…}` and an ECDSA P-256 /
SHA-256 signature (r || s) over `hornesci-unlock <payload>` and a newline.

```sh
python3 unlock.py verify hornesci-release.pub hsu1.…           # unlock: OK: billing arm licensed to … until …
python3 unlock.py issue ~/.config/hornesci-release/release_p256 acme-corp 365
```

https://deltarouting.com/in/keygen issues and checks the same keys.

## New key

```sh
sh keygen.sh ~/.config/hornesci-release
```

Commit the printed public line and PEM here, update https://deltarouting.com/in/, and point the kit's untracked
`tools/airgap/signing.conf.local` at the private file.
