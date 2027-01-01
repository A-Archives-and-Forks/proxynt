"""
NatSerialization - Version dispatcher

根据 protocol_version 选择对应的序列化实现：
- V1: 二进制格式
- V2: msgpack 格式

所有加密、全包防篡改认证与防重放均通过 TunnelSession 统一完成。
"""
from typing import Optional

from common.crypto.session_cipher import TunnelSession
from common.nat_serialization_v1 import NatSerializationV1
from common.nat_serialization_v2 import NatSerializationV2
from entity.message.message_entity import MessageEntity

DEFAULT_PROTOCOL_VERSION = 1

VERSION_TO_SERIALIZER = {
    1: NatSerializationV1,
    2: NatSerializationV2,
}


class NatSerialization:
    """序列化入口类 - 根据协议版本分发到 V1 或 V2 实现"""

    @classmethod
    def get_serializer(cls, protocol_version: int = DEFAULT_PROTOCOL_VERSION):
        serializer = VERSION_TO_SERIALIZER.get(protocol_version)
        if serializer is None:
            raise ValueError(f"Unsupported protocol version: {protocol_version}")
        return serializer

    @classmethod
    def pack_plaintext(
        cls,
        data: MessageEntity,
        compress: bool,
        protocol_version: int = DEFAULT_PROTOCOL_VERSION,
    ) -> bytes:
        """序列化为明文载荷，供 IOLoop 线程上由 TunnelSession 按严格线序加密"""
        serializer = cls.get_serializer(protocol_version)
        return serializer.pack_plaintext(data, compress)

    @classmethod
    def unpack_plaintext(
        cls,
        clear_text: bytes,
        compress: bool,
        protocol_version: int = DEFAULT_PROTOCOL_VERSION,
    ) -> MessageEntity:
        """反序列化已通过 TunnelSession 验签并解密的明文载荷"""
        serializer = cls.get_serializer(protocol_version)
        return serializer.unpack_plaintext(clear_text, compress)

    @classmethod
    def dumps(
        cls,
        data: MessageEntity,
        key: str,
        compress: bool,
        protocol_version: int = DEFAULT_PROTOCOL_VERSION,
        session: Optional[TunnelSession] = None,
    ) -> bytes:
        serializer = cls.get_serializer(protocol_version)
        return serializer.dumps(data, key, compress, session=session)

    @classmethod
    def loads(
        cls,
        byte_data: bytes,
        key: str,
        compress: bool,
        protocol_version: int = DEFAULT_PROTOCOL_VERSION,
        session: Optional[TunnelSession] = None,
    ) -> MessageEntity:
        serializer = cls.get_serializer(protocol_version)
        return serializer.loads(byte_data, key, compress, session=session)


UID_LEN = 4
HEADER_LEN = 5
