"""Password hashing, sessions, CSRF, login rate limiting and TOTP.

Standard library only: hashlib.scrypt (memory-hard, salted) for passwords,
secrets for tokens, and RFC 6238 TOTP implemented with hmac.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import threading
import time
from collections import defaultdict, deque

SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**15, 8, 1
SESSION_IDLE = 30 * 60          # seconds of inactivity before logout
SESSION_ABSOLUTE = 12 * 3600    # hard session lifetime
MIN_PASSWORD = 10
COOKIE = "ff_session"


# ---------------- passwords ----------------
def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(pw.encode(), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, maxmem=64 * 1024 * 1024, dklen=32)
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${dk.hex()}"


def verify_password(pw: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt, dk = stored.split("$")
        if algo != "scrypt":
            return False
        calc = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p),
                              maxmem=64 * 1024 * 1024, dklen=len(bytes.fromhex(dk)))
        return hmac.compare_digest(calc.hex(), dk)
    except Exception:
        return False


def password_problems(pw: str, username: str = "") -> list[str]:
    probs = []
    if len(pw) < MIN_PASSWORD:
        probs.append(f"Use at least {MIN_PASSWORD} characters.")
    if pw.lower() in ("firewall", "password", "admin", "1234567890") or (username and pw.lower() == username.lower()):
        probs.append("Choose something less guessable.")
    classes = sum([any(c.islower() for c in pw), any(c.isupper() for c in pw),
                   any(c.isdigit() for c in pw), any(not c.isalnum() for c in pw)])
    if classes < 3:
        probs.append("Mix at least three of: lowercase, uppercase, digits, symbols.")
    return probs


# ---------------- tokens ----------------
def new_token() -> str:
    return secrets.token_urlsafe(32)


def token_hash(tok: str) -> str:
    return hashlib.sha256(tok.encode()).hexdigest()


# ---------------- rate limiting ----------------
class LoginLimiter:
    """Max 5 failed logins per client IP per 5 minutes, then a 5 minute lockout."""

    def __init__(self, max_fail=5, window=300):
        self.max_fail, self.window = max_fail, window
        self.fails: dict[str, deque] = defaultdict(deque)
        self.lock = threading.Lock()

    def blocked(self, ip: str) -> int:
        with self.lock:
            q = self.fails[ip]
            now = time.time()
            while q and q[0] < now - self.window:
                q.popleft()
            if len(q) >= self.max_fail:
                return int(q[0] + self.window - now) + 1
            return 0

    def fail(self, ip: str):
        with self.lock:
            self.fails[ip].append(time.time())

    def reset(self, ip: str):
        with self.lock:
            self.fails.pop(ip, None)


# ---------------- TOTP (RFC 6238) ----------------
def totp_new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _hotp(secret: str, counter: int, digits=6) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    h = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    code = (struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def totp_now(secret: str, t: float | None = None) -> str:
    return _hotp(secret, int((t or time.time()) // 30))


def totp_verify(secret: str, code: str, t: float | None = None) -> bool:
    if not code or not code.strip().isdigit():
        return False
    t = t or time.time()
    return any(hmac.compare_digest(_hotp(secret, int(t // 30) + d), code.strip()) for d in (-1, 0, 1))


def totp_uri(secret: str, user: str, issuer="Family Firewall") -> str:
    from urllib.parse import quote
    return f"otpauth://totp/{quote(issuer)}:{quote(user)}?secret={secret}&issuer={quote(issuer)}&digits=6&period=30"
