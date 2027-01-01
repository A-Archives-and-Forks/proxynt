"""
NatSerialization V2 - msgpack format with TunnelSession authenticated encryption
"""
import logging
import struct
from typing import Optional

import msgpack

from common.crypto.session_cipher import TunnelSession
from common.logger_factory import LoggerFactory

try:
    import snappy
    has_snappy = True
except ModuleNotFoundError:
    has_snappy = False

from entity.message.message_entity import MessageEntity

PLAINTEXT_HEADER_LEN = 5  # type(1B) + body_len(4B)


class NatSerializationV2:
    """
    V2 序列化格式 - msgpack 格式

    明文格式:
    类型(1字节) | body长度(4字节) | msgpack body(长度不固定)

    传输层加密认证由 TunnelSession (SHAKE-256 + BLAKE2b-128 + seq) 统一保护。
    """

    @classmethod
    def pack_plaintext(cls, data: MessageEntity, compress: bool) -> bytes:
        type_ = data['type_']
        data_content = data.get('data')

        if data_content is not None:
            serializable_content = data_content
            if (compress and has_snappy and isinstance(data_content, dict)
                    and 'data' in data_content and data_content['data']):
                serializable_content = dict(data_content)
            if isinstance(serializable_content, dict) and 'data' in serializable_content:
                if compress and has_snappy and serializable_content['data']:
                    original_size = len(serializable_content['data'])

                    serializable_content['data'] = snappy.snappy.compress(serializable_content['data'])
                    serializable_content['_compressed'] = True
                    compressed_size = len(serializable_content['data'])

                    if LoggerFactory.get_logger().isEnabledFor(logging.DEBUG):
                        if original_size > 0:
                            ratio = compressed_size / original_size
                            LoggerFactory.get_logger().debug(
                                "NatSerializationV2 compress | type=%s | original=%d bytes | "
                                "compressed=%d bytes | ratio=%.2f",
                                type_,
                                original_size,
                                compressed_size,
                                ratio
                            )

            body = msgpack.packb(serializable_content, use_bin_type=True)
        else:
            body = b''

        body_len = len(body)
        header = type_.encode() + struct.pack('I', body_len)
        return header + body

    @classmethod
    def unpack_plaintext(cls, clear_text: bytes, compress: bool) -> MessageEntity:
        if len(clear_text) < PLAINTEXT_HEADER_LEN:
            from exceptions.signature_error import SignatureError
            raise SignatureError("Truncated plaintext header")

        type_ = clear_text[0:1]
        body_len = struct.unpack('I', clear_text[1:5])[0]
        if len(clear_text) < PLAINTEXT_HEADER_LEN + body_len:
            from exceptions.signature_error import SignatureError
            raise SignatureError("Truncated plaintext body")

        body = clear_text[PLAINTEXT_HEADER_LEN: body_len + PLAINTEXT_HEADER_LEN]

        if body:
            data_content = msgpack.unpackb(body, raw=False)
            if isinstance(data_content, dict):
                if data_content.get('_compressed') and 'data' in data_content:
                    if has_snappy and data_content['data']:
                        data_content['data'] = snappy.snappy.uncompress(data_content['data'])
                    del data_content['_compressed']
        else:
            data_content = None

        return {
            'type_': type_.decode(),
            'data': data_content
        }

    @classmethod
    def dumps(cls, data: MessageEntity, key: str, compress: bool, session: Optional[TunnelSession] = None) -> bytes:
        if session is None:
            raise ValueError("TunnelSession is required for encrypted serialization")
        plaintext = cls.pack_plaintext(data, compress)
        return session.encrypt_frame(plaintext)

    @classmethod
    def loads(cls, byte_data: bytes, key: str, compress: bool, session: Optional[TunnelSession] = None) -> MessageEntity:
        if session is None:
            raise ValueError("TunnelSession is required for encrypted deserialization")
        clear_text = session.decrypt_frame(byte_data)
        return cls.unpack_plaintext(clear_text, compress)
