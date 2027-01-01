"""
Zero-dependency non-HTTPS security helpers for the Web Admin panel.

Provides:
- One-time Challenge-Response login (no plaintext password over HTTP, 100% anti-replay)
- Unified AdminSessionStore with sliding-window replay protection, expiration cleanup, and logout
- SHA256-CTR + HMAC-SHA256 authenticated envelope with per-request correlation ID (rid)
  to prevent cross-request response substitution (byte-for-byte compatible with admin_crypto.js)
"""

import base64
import hashlib
import hmac
import json
import os
import struct
import time
from typing import Any, Dict, Mapping, Optional, Tuple

CHALLENGE_TTL_SECONDS = 120
ENVELOPE_VERSION = 1
NONCE_LEN = 12
REQ_ID_LEN = 16  # 16 bytes = 32 hex chars


class AdminSecurityError(Exception):
    """Raised when an Admin HTTP security envelope fails verification or replay checks."""


class AdminLoginChallengeStore:
    """In-memory one-time login challenge store."""

    def __init__(self, ttl_seconds: int = CHALLENGE_TTL_SECONDS):
        self.ttl_seconds = ttl_seconds
        self._store: Dict[str, Tuple[str, float]] = {}

    def cleanup(self) -> None:
        now = time.time()
        expired = [cid for cid, (_, ts) in self._store.items() if now - ts > self.ttl_seconds]
        for cid in expired:
            self._store.pop(cid, None)

    def create(self) -> Tuple[str, str]:
        self.cleanup()
        challenge_id = os.urandom(16).hex()
        challenge = os.urandom(32).hex()
        self._store[challenge_id] = (challenge, time.time())
        return challenge_id, challenge

    def consume(self, challenge_id: str) -> Optional[str]:
        """Consume a login challenge exactly once; returns challenge hex or None."""
        if not challenge_id or not isinstance(challenge_id, str):
            return None
        entry = self._store.pop(challenge_id, None)
        if entry is None:
            return None
        challenge, created_at = entry
        if time.time() - created_at > self.ttl_seconds:
            return None
        return challenge


if hasattr(hmac, "digest"):
    def _hmac_sha256(key: bytes, msg: bytes) -> bytes:
        return hmac.digest(key, msg, "sha256")
else:
    def _hmac_sha256(key: bytes, msg: bytes) -> bytes:
        return hmac.new(key, msg, hashlib.sha256).digest()


def compute_login_proof(password: str, challenge: str, captcha: str) -> str:
    """Compute hex HMAC-SHA256(SHA256(password), f'{challenge}:{captcha.lower()}')."""
    pwd_hash = hashlib.sha256(password.encode("utf-8")).digest()
    msg = f"{challenge}:{captcha.lower()}".encode("utf-8")
    return _hmac_sha256(pwd_hash, msg).hex()


def verify_login_proof(password: str, challenge: str, captcha: str, proof: str) -> bool:
    if not isinstance(proof, str) or not password or not challenge:
        return False
    expected = compute_login_proof(password, challenge, captcha)
    return hmac.compare_digest(expected, proof.lower())


def derive_admin_session_key(password: str, challenge: str) -> bytes:
    """Derive 32-byte AdminSession.session_key from admin password and one-time login challenge."""
    pwd_hash = hashlib.sha256(password.encode("utf-8")).digest()
    return _hmac_sha256(pwd_hash, f"admin-session:{challenge}".encode("utf-8"))


def sha256_ctr_xor(session_key: bytes, nonce: bytes, seq: int, data: bytes) -> bytes:
    """
    SHA256-CTR stream XOR (zero dependencies, byte-for-byte compatible with admin_crypto.js).
    Block i = SHA256(session_key || nonce(12B) || uint32_be(seq) || uint32_be(i)).
    """
    if len(nonce) != NONCE_LEN:
        raise ValueError("nonce must be 12 bytes")
    if not data:
        return b""
    out = bytearray(len(data))
    prefix = session_key + nonce + struct.pack("!I", seq & 0xFFFFFFFF)
    offset = 0
    counter = 0
    total = len(data)
    while offset < total:
        block = hashlib.sha256(prefix + struct.pack("!I", counter)).digest()
        chunk_len = min(32, total - offset)
        for j in range(chunk_len):
            out[offset + j] = data[offset + j] ^ block[j]
        offset += chunk_len
        counter += 1
    return bytes(out)


def _validate_hex_len(value: Any, byte_len: int, field_name: str) -> bytes:
    if not isinstance(value, str) or len(value) != byte_len * 2:
        raise AdminSecurityError(f"Invalid {field_name} format")
    try:
        return bytes.fromhex(value)
    except ValueError as exc:
        raise AdminSecurityError(f"Invalid {field_name} hex") from exc


def compute_envelope_mac(
    session_key: bytes,
    version: int,
    method_or_resp: str,
    path: str,
    req_id: str,
    seq: int,
    nonce_hex: str,
    ct_b64: str,
) -> str:
    mac_msg = f"{version}:{method_or_resp}:{path}:{req_id}:{seq}:{nonce_hex}:{ct_b64}".encode("utf-8")
    return _hmac_sha256(session_key, mac_msg).hex()


class AdminSession:
    """Authenticated Web Admin session holding derived session_key and sliding-window replay protection."""

    REPLAY_WINDOW_SIZE = 64

    __slots__ = ("cookie_token", "session_key", "created_at", "last_req_seq", "resp_seq", "_seen_bitmap")

    def __init__(self, cookie_token: str, session_key: bytes, created_at: Optional[float] = None):
        self.cookie_token: str = cookie_token
        self.session_key: bytes = session_key
        self.created_at: float = created_at if created_at is not None else time.time()
        self.last_req_seq: int = 0
        self.resp_seq: int = 0
        self._seen_bitmap: int = 0

    def check_and_record_seq(self, seq: int) -> bool:
        """
        Sliding-window anti-replay check (window=64) to tolerate concurrent HTTP requests
        (e.g. Promise.all) arriving slightly out of order while rejecting 100% of replays.
        """
        if seq <= 0:
            return False
        if seq > self.last_req_seq:
            shift = seq - self.last_req_seq
            if shift >= self.REPLAY_WINDOW_SIZE:
                self._seen_bitmap = 1
            else:
                self._seen_bitmap = ((self._seen_bitmap << shift) | 1) & ((1 << self.REPLAY_WINDOW_SIZE) - 1)
            self.last_req_seq = seq
            return True
        diff = self.last_req_seq - seq
        if diff >= self.REPLAY_WINDOW_SIZE:
            return False
        bit = 1 << diff
        if self._seen_bitmap & bit:
            return False
        self._seen_bitmap |= bit
        return True


class AdminSessionStore:
    """Single source of truth mapping cookie_token -> AdminSession."""

    def __init__(self):
        self._sessions: Dict[str, AdminSession] = {}

    def create(self, session_key: bytes) -> AdminSession:
        token = base64.b64encode(os.urandom(64)).decode("ascii")
        session = AdminSession(token, session_key)
        self._sessions[token] = session
        return session

    def get(self, cookie_token: Optional[str], expire_seconds: float) -> Optional[AdminSession]:
        if not cookie_token:
            return None
        session = self._sessions.get(cookie_token)
        if session is None:
            return None
        if time.time() - session.created_at >= expire_seconds:
            self._sessions.pop(cookie_token, None)
            return None
        return session

    def remove(self, cookie_token: Optional[str]) -> None:
        if cookie_token:
            self._sessions.pop(cookie_token, None)

    def cleanup(self, expire_seconds: float) -> int:
        now = time.time()
        expired = [k for k, s in self._sessions.items() if now - s.created_at >= expire_seconds]
        for k in expired:
            self._sessions.pop(k, None)
        return len(expired)

    def __len__(self) -> int:
        return len(self._sessions)


def unwrap_request_envelope(
    session: AdminSession,
    method: str,
    path: str,
    raw_body: bytes,
    headers: Mapping[str, str],
) -> Tuple[Optional[Any], str]:
    """
    Verify and decrypt an incoming Admin API request.
    Returns (decrypted_json_or_none, req_id_hex).
    """
    method_upper = method.upper()
    if not raw_body:
        seq_str = headers.get("X-Admin-Seq")
        nonce_hex = headers.get("X-Admin-Nonce")
        mac_hex = headers.get("X-Admin-Mac")
        req_id = headers.get("X-Admin-Req-Id")
        if not seq_str or not nonce_hex or not mac_hex or not req_id:
            raise AdminSecurityError("Missing admin security headers")
        try:
            seq = int(seq_str)
        except (ValueError, TypeError) as exc:
            raise AdminSecurityError("Invalid sequence header") from exc
        if seq <= 0:
            raise AdminSecurityError("Invalid sequence")
        _validate_hex_len(nonce_hex, NONCE_LEN, "nonce")
        _validate_hex_len(req_id, REQ_ID_LEN, "req_id")
        req_id_norm = req_id.lower()
        nonce_norm = nonce_hex.lower()
        expected_mac = compute_envelope_mac(
            session.session_key, ENVELOPE_VERSION, method_upper, path, req_id_norm, seq, nonce_norm, ""
        )
        if not hmac.compare_digest(expected_mac, mac_hex.lower()):
            raise AdminSecurityError("Request MAC verification failed")
        if not session.check_and_record_seq(seq):
            raise AdminSecurityError("Request replay detected")
        return None, req_id_norm

    try:
        envelope = json.loads(raw_body.decode("utf-8"))
    except Exception as exc:
        raise AdminSecurityError("Invalid envelope JSON") from exc

    if not isinstance(envelope, dict):
        raise AdminSecurityError("Envelope must be a JSON object")

    v = envelope.get("v")
    rid = envelope.get("rid")
    seq = envelope.get("seq")
    nonce_hex = envelope.get("nonce")
    ct_b64 = envelope.get("ct")
    mac_hex = envelope.get("mac")

    if (
        v != ENVELOPE_VERSION
        or not isinstance(seq, int)
        or seq <= 0
        or not isinstance(ct_b64, str)
        or not isinstance(mac_hex, str)
    ):
        raise AdminSecurityError("Missing or invalid envelope fields")

    nonce_bytes = _validate_hex_len(nonce_hex, NONCE_LEN, "nonce")
    _validate_hex_len(rid, REQ_ID_LEN, "rid")
    rid_norm = rid.lower()
    nonce_norm = nonce_hex.lower()

    try:
        ct_bytes = base64.b64decode(ct_b64, validate=True)
    except Exception as exc:
        raise AdminSecurityError("Invalid envelope base64") from exc

    expected_mac = compute_envelope_mac(
        session.session_key, ENVELOPE_VERSION, method_upper, path, rid_norm, seq, nonce_norm, ct_b64
    )
    if not hmac.compare_digest(expected_mac, mac_hex.lower()):
        raise AdminSecurityError("Envelope MAC verification failed")

    if not session.check_and_record_seq(seq):
        raise AdminSecurityError("Envelope replay detected")

    plaintext = sha256_ctr_xor(session.session_key, nonce_bytes, seq, ct_bytes)
    try:
        return json.loads(plaintext.decode("utf-8")), rid_norm
    except Exception as exc:
        raise AdminSecurityError("Decrypted payload is not valid JSON") from exc


def wrap_response_envelope(session: AdminSession, path: str, payload: Any, req_id: str) -> Dict[str, Any]:
    """Encrypt and authenticate an Admin API JSON response bound to the request's req_id."""
    _validate_hex_len(req_id, REQ_ID_LEN, "req_id")
    rid_norm = req_id.lower()
    session.resp_seq += 1
    seq = session.resp_seq
    nonce_bytes = os.urandom(NONCE_LEN)
    nonce_hex = nonce_bytes.hex()
    plaintext = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    ct_bytes = sha256_ctr_xor(session.session_key, nonce_bytes, seq, plaintext)
    ct_b64 = base64.b64encode(ct_bytes).decode("ascii")
    mac_hex = compute_envelope_mac(
        session.session_key, ENVELOPE_VERSION, "RESP", path, rid_norm, seq, nonce_hex, ct_b64
    )
    return {
        "v": ENVELOPE_VERSION,
        "rid": rid_norm,
        "seq": seq,
        "nonce": nonce_hex,
        "ct": ct_b64,
        "mac": mac_hex,
    }
