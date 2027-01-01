"""
NatSerialization V1 - Binary format with TunnelSession authenticated encryption
"""
import json
import struct
from typing import Optional

try:
    import snappy
    has_snappy = True
except ModuleNotFoundError:
    has_snappy = False

from common.crypto.session_cipher import TunnelSession
from constant.message_type_constnat import MessageTypeConstant
from entity.message.message_entity import MessageEntity
from entity.message.tcp_over_websocket_message import TcpOverWebsocketMessage

UID_LEN = 4
PLAINTEXT_HEADER_LEN = 5  # type(1B) + body_len(4B)


class NatSerializationV1:
    """
    V1 序列化格式 - 二进制格式

    明文格式:
    类型(1字节) | body长度(4字节) | body(长度不固定)

    传输层加密认证由 TunnelSession (SHAKE-256 + BLAKE2b-128 + seq) 统一保护。
    """

    @classmethod
    def pack_plaintext(cls, data: MessageEntity, compress: bool) -> bytes:
        type_ = data['type_']
        if type_ in (MessageTypeConstant.WEBSOCKET_OVER_TCP, MessageTypeConstant.REQUEST_TO_CONNECT,
                     MessageTypeConstant.WEBSOCKET_OVER_UDP, MessageTypeConstant.REQUEST_TO_CONNECT_UDP,
                     MessageTypeConstant.CONNECT_CONFIRMED, MessageTypeConstant.CONNECT_FAILED):
            data_content: TcpOverWebsocketMessage = data['data']
            uid = data_content['uid']
            name = data_content['name']
            if compress and has_snappy:
                bytes_: bytes = snappy.snappy.compress(data_content['data'])
            else:
                bytes_ = data_content['data']
            ip_port = data_content['ip_port']
            name_bytes = name.encode()
            ip_port_bytes = ip_port.encode()
            body = struct.pack(
                f'BBI{UID_LEN}s{len(name_bytes)}s{len(ip_port_bytes)}s{len(bytes_)}s',
                len(name_bytes), len(ip_port_bytes), len(bytes_), uid, name_bytes, ip_port_bytes, bytes_
            )

        elif type_ == MessageTypeConstant.CLIENT_TO_CLIENT_FORWARD:
            data_content = data['data']
            uid = data_content['uid']
            target_client = data_content['target_client'].encode()
            source_rule_name = data_content['source_rule_name'].encode()
            protocol = data_content['protocol'].encode()

            if 'target_ip' in data_content and 'target_port' in data_content:
                magic = 0xFF
                mode_flag = 0x01
                target_ip = data_content['target_ip'].encode()
                target_port = data_content['target_port']
                body = struct.pack(
                    f'BBBBBBH{UID_LEN}s{len(target_client)}s{len(target_ip)}s{len(source_rule_name)}s{len(protocol)}s',
                    magic, mode_flag, len(target_client), len(target_ip), len(source_rule_name), len(protocol),
                    target_port, uid, target_client, target_ip, source_rule_name, protocol
                )
            else:
                target_service = data_content['target_service'].encode()
                magic = 0xFF
                mode_flag = 0x00
                body = struct.pack(
                    f'BBBBBB{UID_LEN}s{len(target_client)}s{len(target_service)}s{len(source_rule_name)}s{len(protocol)}s',
                    magic, mode_flag, len(target_client), len(target_service), len(source_rule_name), len(protocol),
                    uid, target_client, target_service, source_rule_name, protocol
                )

        elif type_ in (MessageTypeConstant.FLOW_PAUSE, MessageTypeConstant.FLOW_RESUME):
            body = struct.pack(f'{UID_LEN}s', data['data']['uid'])
        elif type_ == MessageTypeConstant.PUSH_CONFIG:
            body = json.dumps(data).encode()
        elif type_ == MessageTypeConstant.PING:
            body = b''
        elif type_ in (MessageTypeConstant.P2P_OFFER, MessageTypeConstant.P2P_ANSWER,
                       MessageTypeConstant.P2P_CANDIDATE, MessageTypeConstant.P2P_SUCCESS,
                       MessageTypeConstant.P2P_FAILED, MessageTypeConstant.P2P_PRE_CONNECT,
                       MessageTypeConstant.P2P_PEER_INFO, MessageTypeConstant.P2P_PUNCH_REQUEST):
            data_content = data.get('data', {})
            body = json.dumps(data_content).encode()
        else:
            body = b'error'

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
        type_str = type_.decode()

        if type_str in (MessageTypeConstant.WEBSOCKET_OVER_TCP, MessageTypeConstant.REQUEST_TO_CONNECT,
                        MessageTypeConstant.WEBSOCKET_OVER_UDP, MessageTypeConstant.REQUEST_TO_CONNECT_UDP,
                        MessageTypeConstant.CONNECT_CONFIRMED, MessageTypeConstant.CONNECT_FAILED):
            len_name, len_ip_port, len_bytes = struct.unpack('BBI', body[:8])
            uid, name, ip_port, socket_dta = struct.unpack(f'4s{len_name}s{len_ip_port}s{len_bytes}s', body[8:])
            if compress and has_snappy and len(socket_dta):
                socket_dta = snappy.snappy.uncompress(socket_dta)
            data: TcpOverWebsocketMessage = {
                'uid': uid,
                'name': name.decode(),
                'ip_port': ip_port.decode(),
                'data': socket_dta
            }
            return {'type_': type_str, 'data': data}

        elif type_str == MessageTypeConstant.CLIENT_TO_CLIENT_FORWARD:
            first_byte = struct.unpack('B', body[:1])[0]

            if first_byte == 0xFF:
                mode_flag = struct.unpack('B', body[1:2])[0]

                if mode_flag == 0x01:
                    len_target_client, len_target_ip, len_source_rule_name, len_protocol = struct.unpack('BBBB', body[2:6])
                    target_port = struct.unpack('H', body[6:8])[0]
                    uid, target_client, target_ip, source_rule_name, protocol = struct.unpack(
                        f'4s{len_target_client}s{len_target_ip}s{len_source_rule_name}s{len_protocol}s', body[8:])
                    data = {
                        'uid': uid,
                        'target_client': target_client.decode(),
                        'target_ip': target_ip.decode(),
                        'target_port': target_port,
                        'source_rule_name': source_rule_name.decode(),
                        'protocol': protocol.decode()
                    }
                else:
                    len_target_client, len_target_service, len_source_rule_name, len_protocol = struct.unpack('BBBB', body[2:6])
                    uid, target_client, target_service, source_rule_name, protocol = struct.unpack(
                        f'4s{len_target_client}s{len_target_service}s{len_source_rule_name}s{len_protocol}s', body[6:])
                    data = {
                        'uid': uid,
                        'target_client': target_client.decode(),
                        'target_service': target_service.decode(),
                        'source_rule_name': source_rule_name.decode(),
                        'protocol': protocol.decode()
                    }
            else:
                len_target_client = first_byte
                len_target_service, len_source_rule_name, len_protocol = struct.unpack('BBB', body[1:4])
                uid, target_client, target_service, source_rule_name, protocol = struct.unpack(
                    f'4s{len_target_client}s{len_target_service}s{len_source_rule_name}s{len_protocol}s', body[4:])
                data = {
                    'uid': uid,
                    'target_client': target_client.decode(),
                    'target_service': target_service.decode(),
                    'source_rule_name': source_rule_name.decode(),
                    'protocol': protocol.decode()
                }

            return {'type_': type_str, 'data': data}

        elif type_str in (MessageTypeConstant.FLOW_PAUSE, MessageTypeConstant.FLOW_RESUME):
            return {'type_': type_str, 'data': {'uid': body[:UID_LEN]}}

        elif type_str == MessageTypeConstant.PUSH_CONFIG:
            return json.loads(body.decode())

        elif type_str == MessageTypeConstant.PING:
            return {'type_': MessageTypeConstant.PING, 'data': None}

        elif type_str in (MessageTypeConstant.P2P_OFFER, MessageTypeConstant.P2P_ANSWER,
                          MessageTypeConstant.P2P_CANDIDATE, MessageTypeConstant.P2P_SUCCESS,
                          MessageTypeConstant.P2P_FAILED, MessageTypeConstant.P2P_PRE_CONNECT,
                          MessageTypeConstant.P2P_PEER_INFO, MessageTypeConstant.P2P_PUNCH_REQUEST):
            return {'type_': type_str, 'data': json.loads(body.decode())}

        return {'type_': type_str, 'data': body}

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
