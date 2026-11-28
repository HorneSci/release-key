"""Timed unlock keys for the billing arm, signed with the HorneSci release key (Python 3 standard library + openssl).

    python3 unlock.py issue KEY SUBJECT DAYS     KEY: the release private key file (ECDSA P-256, PEM)
    python3 unlock.py verify PUB TOKEN           PUB: hornesci-release.pub; exit 0 and the claims when valid
    python3 unlock.py pkcs8 KEY                  the key as base64 PKCS#8, for the keygen worker's RELEASE_KEY secret

A token is ``hsu1.<payload>.<signature>`` (base64url, no padding). The payload is the JSON
``{"arm":"billing","exp":<unix>,"iat":<unix>,"sub":"<subject>"}``; the signature is ECDSA P-256 with SHA-256 over
the bytes ``hornesci-unlock <payload>\\n``, as 64 bytes r || s. The token licenses the billing arm from iat until
exp. The worker at https://deltarouting.com/in/keygen issues and checks the same tokens.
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

SPKI_P256 = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
SUBJECT = re.compile(r"[A-Za-z0-9._@-]{1,64}")
SKEW = 300                      # seconds of clock difference tolerated on iat
MAX_DAYS = 3660


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64u(text: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]*", text):
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def der_to_raw(der: bytes) -> bytes:
    """An ECDSA DER signature (SEQUENCE of two INTEGERs) as 64 bytes r || s."""
    if len(der) < 8 or der[0] != 0x30 or der[1] != len(der) - 2:
        raise ValueError("not a DER signature")
    out, at = b"", 2
    for _ in range(2):
        if der[at] != 0x02:
            raise ValueError("not a DER signature")
        n = der[at + 1]
        out += der[at + 2:at + 2 + n].lstrip(b"\0").rjust(32, b"\0")
        at += 2 + n
    if len(out) != 64 or at != len(der):
        raise ValueError("not a P-256 signature")
    return out


def raw_to_der(raw: bytes) -> bytes:
    if len(raw) != 64:
        raise ValueError("not a P-256 signature")
    ints = b""
    for half in (raw[:32], raw[32:]):
        v = half.lstrip(b"\0") or b"\0"
        if v[0] & 0x80:
            v = b"\0" + v
        ints += bytes([0x02, len(v)]) + v
    return bytes([0x30, len(ints)]) + ints


def openssl(args, files: dict[str, bytes | str]) -> subprocess.CompletedProcess:
    with tempfile.TemporaryDirectory() as tmp:
        for name, data in files.items():
            p = Path(tmp, name)
            p.touch(mode=0o600)
            p.write_bytes(data.encode() if isinstance(data, str) else data)
        return subprocess.run(["openssl", *args], cwd=tmp, capture_output=True)


def issue(key: Path, subject: str, days: float, now: int | None = None) -> str:
    if not SUBJECT.fullmatch(subject):
        raise SystemExit("unlock: SUBJECT must be 1-64 characters of [A-Za-z0-9._@-]")
    if not 0 < days <= MAX_DAYS:
        raise SystemExit(f"unlock: DAYS must be more than 0 and at most {MAX_DAYS}")
    now = int(time.time()) if now is None else now
    claims = {"arm": "billing", "exp": now + int(days * 86400), "iat": now, "sub": subject}
    payload = b64u(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode())
    p = subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(key)], input=f"hornesci-unlock {payload}\n".encode(),
                       capture_output=True)
    if p.returncode:
        raise SystemExit("unlock: openssl failed: " + p.stderr.decode(errors="replace").strip())
    return f"hsu1.{payload}.{b64u(der_to_raw(p.stdout))}"


def verify(pub: Path, token: str, now: int | None = None) -> dict:
    """The token's claims when the release key signed it and it is in force now; else SystemExit with the reason."""
    parts = token.strip().split(".")
    if len(parts) != 3 or parts[0] != "hsu1":
        raise SystemExit("unlock: REFUSED: not an hsu1 token")
    try:
        claims = json.loads(unb64u(parts[1]))
        der = raw_to_der(unb64u(parts[2]))
    except ValueError:
        raise SystemExit("unlock: REFUSED: malformed token") from None
    point = base64.b64decode(pub.read_text().split()[1])[-65:]
    pem = f"-----BEGIN PUBLIC KEY-----\n{base64.b64encode(SPKI_P256 + point).decode()}\n-----END PUBLIC KEY-----\n"
    p = openssl(["dgst", "-sha256", "-verify", "k.pem", "-signature", "s", "m"],
                {"k.pem": pem, "m": f"hornesci-unlock {parts[1]}\n", "s": der})
    if p.returncode or b"Verified OK" not in p.stdout:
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
        p = subprocess.run(["openssl", "pkcs8", "-topk8", "-nocrypt", "-outform", "DER", "-in", argv[1]],
                           capture_output=True, check=True)
        print(base64.b64encode(p.stdout).decode())
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
