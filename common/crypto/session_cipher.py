"""
Zero-dependency authenticated session cipher for Proxynt tunnel.

Primitives (Python standard library only):
- Key Derivation: RFC 5869 HKDF-SHA256
- Stream Encryption: SHAKE-256 (NIST FIPS 202) + C-level bigint XOR
- Integrity / Authentication: BLAKE2b-128 Keyed MAC (Encrypt-then-MAC)
- Replay Protection: Per-connection 32B Session Challenge + strictly increasing uint64 seq
"""

import hashlib
import hmac
import os
import struct
from typing import Dict, Tuple

from exceptions.replay_error import ReplayError
from exceptions.signature_error import SignatureError

FRAME_MAGIC = 0xA3
FRAME_FLAG_CHALLENGE = 0x01
FRAME_FLAG_DATA = 0x02

CHALLENGE_LEN = 32
NONCE_LEN = 12
MAC_LEN = 16
DATA_HEADER_LEN = 22  # magic(1) + flags(1) + seq(8) + nonce(12)
CHALLENGE_FRAME_LEN = 42  # magic(1) + flags(1) + seq(8) + challenge(32)
MIN_DATA_FRAME_LEN = DATA_HEADER_LEN + MAC_LEN  # 38 bytes

MASTER_SALT = b"proxynt-v3-master"
SESSION_INFO_PREFIX = b"proxynt-v3-session:"

_MASTER_KEY_CACHE: Dict[str, bytes] = {}


if hasattr(hmac, "digest"):
    def _hmac_sha256(key: bytes, msg: bytes) -> bytes:
        return hmac.digest(key, msg, "sha256")
else:
    def _hmac_sha256(key: bytes, msg: bytes) -> bytes:
        return hmac.new(key, msg, hashlib.sha256).digest()


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """RFC 5869 HKDF-Extract with SHA-256."""
    return _hmac_sha256(salt, ikm)


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 HKDF-Expand with SHA-256."""
    hash_len = 32
    if length <= 0 or length > 255 * hash_len:
        raise ValueError("Invalid HKDF expand length")
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = _hmac_sha256(prk, t + info + bytes([counter]))
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


def derive_master_key(password: str) -> bytes:
    """Derive a 256-bit MasterKey.key_bytes from arbitrary non-empty UTF-8 password."""
    if not isinstance(password, str) or len(password) == 0:
        raise ValueError("Password cannot be empty")
    cached = _MASTER_KEY_CACHE.get(password)
    if cached is not None:
        return cached
    key_bytes = hkdf_extract(MASTER_SALT, password.encode("utf-8"))
    if len(_MASTER_KEY_CACHE) < 128:
        _MASTER_KEY_CACHE[password] = key_bytes
    return key_bytes


def encode_challenge_frame(challenge: bytes) -> bytes:
    """Encode 42-byte server CHALLENGE frame."""
    if not isinstance(challenge, (bytes, bytearray)) or len(challenge) != CHALLENGE_LEN:
        raise ValueError("Challenge must be 32 bytes")
    return struct.pack("!BBQ", FRAME_MAGIC, FRAME_FLAG_CHALLENGE, 0) + bytes(challenge)


def is_challenge_frame(frame: bytes) -> bool:
    """Return True if frame matches the 42-byte CHALLENGE frame header."""
    return (
        isinstance(frame, (bytes, bytearray, memoryview))
        and len(frame) == CHALLENGE_FRAME_LEN
        and frame[0] == FRAME_MAGIC
        and frame[1] == FRAME_FLAG_CHALLENGE
    )


def decode_challenge_frame(frame: bytes) -> bytes:
    """Validate and extract the 32-byte challenge from a CHALLENGE frame."""
    if not is_challenge_frame(frame):
        raise SignatureError("Invalid challenge frame")
    seq = struct.unpack("!Q", frame[2:10])[0]
    if seq != 0:
        raise SignatureError("Invalid challenge sequence")
    return bytes(frame[10:CHALLENGE_FRAME_LEN])


def _xor_bytes(data: bytes, keystream: bytes) -> bytes:
    """Fast C-level XOR for equal-length byte strings."""
    size = len(data)
    if size == 0:
        return b""
    return (
        int.from_bytes(data, "little") ^ int.from_bytes(keystream, "little")
    ).to_bytes(size, "little")


class TunnelSession:
    """Per-connection authenticated encryption session with directional keys and seq replay protection."""

    __slots__ = (
        "role",
        "challenge",
        "send_enc_key",
        "send_mac_key",
        "recv_enc_key",
        "recv_mac_key",
        "send_seq",
        "recv_seq",
        "handshake_done",
    )

    def __init__(self, role: str, password: str, challenge: bytes):
        if role not in ("client", "server"):
            raise ValueError("role must be 'client' or 'server'")
        if not isinstance(challenge, (bytes, bytearray)) or len(challenge) != CHALLENGE_LEN:
            raise ValueError("challenge must be 32 bytes")

        self.role: str = role
        self.challenge: bytes = bytes(challenge)

        master_key = derive_master_key(password)
        key_material = hkdf_expand(master_key, SESSION_INFO_PREFIX + self.challenge, 128)
        c2s_enc_key = key_material[0:32]
        c2s_mac_key = key_material[32:64]
        s2c_enc_key = key_material[64:96]
        s2c_mac_key = key_material[96:128]

        if role == "client":
            self.send_enc_key = c2s_enc_key
            self.send_mac_key = c2s_mac_key
            self.recv_enc_key = s2c_enc_key
            self.recv_mac_key = s2c_mac_key
        else:
            self.send_enc_key = s2c_enc_key
            self.send_mac_key = s2c_mac_key
            self.recv_enc_key = c2s_enc_key
            self.recv_mac_key = c2s_mac_key

        self.send_seq: int = 0
        self.recv_seq: int = 0
        self.handshake_done: bool = True

    @classmethod
    def create_server_session(cls, password: str) -> Tuple["TunnelSession", bytes]:
        """Create a server TunnelSession and its outbound 42-byte CHALLENGE frame."""
        challenge = os.urandom(CHALLENGE_LEN)
        session = cls("server", password, challenge)
        return session, encode_challenge_frame(challenge)

    @classmethod
    def create_client_session(cls, password: str, challenge_frame: bytes) -> "TunnelSession":
        """Create a client TunnelSession from the server's 42-byte CHALLENGE frame."""
        challenge = decode_challenge_frame(challenge_frame)
        return cls("client", password, challenge)

    def encrypt_frame(self, plaintext: bytes) -> bytes:
        """Encrypt and authenticate plaintext into a TunnelSecureFrame."""
        if not self.handshake_done:
            raise RuntimeError("TunnelSession handshake is not complete")
        if self.send_seq >= 0xFFFFFFFFFFFFFFFF:
            raise RuntimeError("TunnelSession send_seq exhausted")

        self.send_seq += 1
        seq_bytes = struct.pack("!Q", self.send_seq)
        nonce = os.urandom(NONCE_LEN)
        header = struct.pack("!BB", FRAME_MAGIC, FRAME_FLAG_DATA) + seq_bytes + nonce

        if plaintext:
            ks = hashlib.shake_256(self.send_enc_key + nonce + seq_bytes).digest(len(plaintext))
            ciphertext = _xor_bytes(plaintext, ks)
        else:
            ciphertext = b""

        mac_input = header + ciphertext
        mac_tag = hashlib.blake2b(mac_input, key=self.send_mac_key, digest_size=MAC_LEN).digest()
        return mac_input + mac_tag

    def decrypt_frame(self, frame: bytes) -> bytes:
        """Verify MAC and strictly increasing seq before decrypting a TunnelSecureFrame."""
        if not self.handshake_done:
            raise SignatureError("Handshake not completed")
        if not isinstance(frame, (bytes, bytearray, memoryview)) or len(frame) < MIN_DATA_FRAME_LEN:
            raise SignatureError("Invalid frame length")

        mv = memoryview(frame)
        if mv[0] != FRAME_MAGIC or mv[1] != FRAME_FLAG_DATA:
            raise SignatureError("Unsupported or legacy frame format")

        mac_input = mv[:-MAC_LEN]
        mac_tag = mv[-MAC_LEN:]
        expected_mac = hashlib.blake2b(mac_input, key=self.recv_mac_key, digest_size=MAC_LEN).digest()
        if not hmac.compare_digest(mac_tag, expected_mac):
            raise SignatureError("MAC verification failed")

        seq_bytes = bytes(mv[2:10])
        seq = struct.unpack("!Q", seq_bytes)[0]
        if seq <= self.recv_seq:
            raise ReplayError("Replay or out-of-order sequence detected")

        self.recv_seq = seq
        ciphertext = mv[DATA_HEADER_LEN:-MAC_LEN]
        if not ciphertext:
            return b""

        nonce = bytes(mv[10:DATA_HEADER_LEN])
        ks = hashlib.shake_256(self.recv_enc_key + nonce + seq_bytes).digest(len(ciphertext))
        return _xor_bytes(ciphertext, ks)
