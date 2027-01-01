import hashlib

from common.crypto.session_cipher import (
    TunnelSession,
    derive_master_key,
    decode_challenge_frame,
    encode_challenge_frame,
    is_challenge_frame,
)

try:
    import xxhash
    _XXHASH_AVAILABLE = True
except ImportError:
    _XXHASH_AVAILABLE = False


class EncryptUtils:
    """Cryptographic utility facade backed by stdlib-only session_cipher."""

    @classmethod
    def derive_master_key(cls, key: str) -> bytes:
        return derive_master_key(key)

    @classmethod
    def create_server_session(cls, key: str):
        return TunnelSession.create_server_session(key)

    @classmethod
    def create_client_session(cls, key: str, challenge_frame: bytes) -> TunnelSession:
        return TunnelSession.create_client_session(key, challenge_frame)

    @classmethod
    def is_challenge_frame(cls, frame: bytes) -> bool:
        return is_challenge_frame(frame)

    @classmethod
    def encode_challenge_frame(cls, challenge: bytes) -> bytes:
        return encode_challenge_frame(challenge)

    @classmethod
    def decode_challenge_frame(cls, frame: bytes) -> bytes:
        return decode_challenge_frame(frame)

    @classmethod
    def encrypt_frame(cls, cleartext: bytes, session: TunnelSession) -> bytes:
        return session.encrypt_frame(cleartext)

    @classmethod
    def decrypt_frame(cls, cipher_frame: bytes, session: TunnelSession) -> bytes:
        return session.decrypt_frame(cipher_frame)

    @classmethod
    def md5_hash(cls, data: bytes) -> bytes:
        return hashlib.md5(data).digest()

    @classmethod
    def xxhash64_hash(cls, data: bytes) -> bytes:
        if not _XXHASH_AVAILABLE:
            raise ImportError('xxhash is not installed, run: pip install xxhash')
        return xxhash.xxh64(data).digest()

    @classmethod
    def is_xxhash_available(cls) -> bool:
        return _XXHASH_AVAILABLE
