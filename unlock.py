"""Timed unlock keys for the billing arm, signed with the HorneSci release key (Python 3 standard library + openssl).

    python3 unlock.py issue KEY SUBJECT DAYS     KEY: the release private key file (OpenSSH, unencrypted)
    python3 unlock.py verify PUB TOKEN           PUB: hornesci-release.pub; exit 0 and the claims when valid
    python3 unlock.py pkcs8 KEY                  the key as base64 PKCS#8, for the keygen worker's RELEASE_KEY secret

A token is ``hsu1.<payload>.<signature>`` (base64url, no padding). The payload is the JSON
``{"arm":"billing","exp":<unix>,"iat":<unix>,"sub":"<subject>"}``; the signature is Ed25519 over the bytes
``hornesci-unlock <payload>\\n``. The token licenses the billing arm from iat until exp. The worker at
https://deltarouting.com/in/keygen issues and checks the same tokens.
"""
from __future__ import annotations

import base64
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

PKCS8 = bytes.fromhex("302e020100300506032b657004220420")
SPKI = bytes.fromhex("302a300506032b6570032100")
SUBJECT = re.compile(r"[A-Za-z0-9._@-]{1,64}")
SKEW = 300                      # seconds of clock difference tolerated on iat
MAX_DAYS = 3660


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64u(text: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]*", text):
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def seed(key: Path) -> bytes:
    """The 32-byte seed of an unencrypted OpenSSH ed25519 private key file."""
    m = re.search(r"-----BEGIN OPENSSH PRIVATE KEY-----(.*?)-----END", key.read_text(), re.S)
    if not m:
        raise SystemExit(f"unlock: {key} is not an OpenSSH private key file")
    blob = base64.b64decode("".join(m.group(1).split()))

    def strings(at, n):
        out = []
        for _ in range(n):
            size = int.from_bytes(blob[at:at + 4], "big")
            out.append(blob[at + 4:at + 4 + size])
            at += 4 + size
        return out, at

    magic = b"openssh-key-v1\0"
    if not blob.startswith(magic):
        raise SystemExit(f"unlock: {key} is not openssh-key-v1")
    (cipher, _, _), at = strings(len(magic), 3)
    if cipher != b"none":
        raise SystemExit(f"unlock: {key} is passphrase-protected")
    (_, priv), _ = strings(at + 4, 2)
    blob = priv
    (ktype, _, kpriv), _ = strings(8, 3)
    if ktype != b"ssh-ed25519" or len(kpriv) != 64:
        raise SystemExit(f"unlock: {key} is not an ed25519 key")
    return kpriv[:32]


def pem(kind: str, der: bytes) -> str:
    return f"-----BEGIN {kind}-----\n{base64.b64encode(der).decode()}\n-----END {kind}-----\n"


def openssl(args, files: dict[str, bytes | str]) -> subprocess.CompletedProcess:
    with tempfile.TemporaryDirectory() as tmp:
        for name, data in files.items():
            p = Path(tmp, name)
            p.touch(mode=0o600)
            p.write_bytes(data.encode() if isinstance(data, str) else data)
        return subprocess.run(["openssl", "pkeyutl", *args], cwd=tmp, capture_output=True)


def issue(key: Path, subject: str, days: float, now: int | None = None) -> str:
    if not SUBJECT.fullmatch(subject):
        raise SystemExit("unlock: SUBJECT must be 1-64 characters of [A-Za-z0-9._@-]")
    if not 0 < days <= MAX_DAYS:
        raise SystemExit(f"unlock: DAYS must be more than 0 and at most {MAX_DAYS}")
    now = int(time.time()) if now is None else now
    claims = {"arm": "billing", "exp": now + int(days * 86400), "iat": now, "sub": subject}
    payload = b64u(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode())
    p = openssl(["-sign", "-inkey", "k.pem", "-rawin", "-in", "m"],
                {"k.pem": pem("PRIVATE KEY", PKCS8 + seed(key)), "m": f"hornesci-unlock {payload}\n"})
    if p.returncode:
        raise SystemExit("unlock: openssl failed: " + p.stderr.decode(errors="replace").strip())
    return f"hsu1.{payload}.{b64u(p.stdout)}"


def verify(pub: Path, token: str, now: int | None = None) -> dict:
    """The token's claims when the release key signed it and it is in force now; else SystemExit with the reason."""
    parts = token.strip().split(".")
    if len(parts) != 3 or parts[0] != "hsu1":
        raise SystemExit("unlock: REFUSED: not an hsu1 token")
    try:
        claims = json.loads(unb64u(parts[1]))
        sig = unb64u(parts[2])
    except ValueError:
        raise SystemExit("unlock: REFUSED: malformed token") from None
    raw = base64.b64decode(pub.read_text().split()[1])[-32:]
    p = openssl(["-verify", "-pubin", "-inkey", "k.pem", "-rawin", "-in", "m", "-sigfile", "s"],
                {"k.pem": pem("PUBLIC KEY", SPKI + raw), "m": f"hornesci-unlock {parts[1]}\n", "s": sig})
    if p.returncode or b"Verified Successfully" not in p.stdout:
        raise SystemExit("unlock: REFUSED: the signature is not the release key's")
    now = int(time.time()) if now is None else now
    if not isinstance(claims, dict) or claims.get("arm") != "billing" \
            or not all(isinstance(claims.get(k), int) for k in ("iat", "exp")):
        raise SystemExit("unlock: REFUSED: not a billing-arm key")
    if claims["iat"] > now + SKEW:
        raise SystemExit("unlock: REFUSED: issued in the future (check the clock)")
    if now >= claims["exp"]:
        raise SystemExit(f"unlock: REFUSED: expired {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(claims['exp']))}")
    return claims


def main(argv):
    if len(argv) == 4 and argv[0] == "issue":
        print(issue(Path(argv[1]), argv[2], float(argv[3])))
    elif len(argv) == 3 and argv[0] == "verify":
        c = verify(Path(argv[1]), argv[2])
        print(f"unlock: OK: billing arm licensed to {c['sub']} until "
              f"{time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(c['exp']))}")
    elif len(argv) == 2 and argv[0] == "pkcs8":
        print(base64.b64encode(PKCS8 + seed(Path(argv[1]))).decode())
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
