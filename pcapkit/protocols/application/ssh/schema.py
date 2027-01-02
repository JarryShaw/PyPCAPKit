# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for secure shell transport layer protocol

.. versionadded:: 1.11.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.corekit.fields.misc import ForwardMatchField, PayloadField
from pcapkit.corekit.fields.strings import BytesField
from pcapkit.protocols.application.ssh.const import (SSH_BLOCK_SIZE, SSH_IDENTIFICATION,
                                                     SSH_PROTOVERSIONS)
from pcapkit.protocols.schema import Schema, schema_final

__all__ = ['SSH']

if TYPE_CHECKING:
    from typing import Any, Optional

    from pcapkit.protocols.protocol import ProtocolBase


def ssh_packet_length(data: bytes) -> Optional[int]:
    """The octets of the cleartext binary packet ``data`` opens with.

    A binary packet (:rfc:`4253#section-6`) opens ``data`` when its
    ``packet_length`` ends inside ``data``, the packet is a multiple of
    :data:`~pcapkit.protocols.application.ssh.const.SSH_BLOCK_SIZE` octets, and
    its ``padding_length`` leaves a payload of at least the message number.
    The packet length of an encrypted packet is encrypted too, or, where it is
    not, the packet is a multiple of the cipher's block size after the
    ``packet_length`` field alone (:rfc:`5647#section-7.2`), so such a packet
    is not read.

    Args:
        data: Octets of the segment from the packet on.

    Returns:
        The octets of the packet, ``packet_length`` included, or :obj:`None`
        if ``data`` opens with no such packet.

    """
    if len(data) < 5:
        return None
    length = 4 + int.from_bytes(data[:4], 'big')
    if length > len(data) or length % SSH_BLOCK_SIZE or data[4] + 2 > length - 4:
        return None
    return length


def ssh_exchange_length(data: bytes) -> Optional[int]:
    """The octets of the protocol version exchange ``data`` opens with.

    That is the lines before the identification string, and the string itself,
    the first line opening with ``SSH-`` (:rfc:`4253#section-4.2`), through
    the LF ending it. Its protocol version must be one of
    :data:`~pcapkit.protocols.application.ssh.const.SSH_PROTOVERSIONS`, since
    another names another layout of the packets after it.

    Args:
        data: Octets of the segment from the exchange on.

    Returns:
        The octets of the exchange, or :obj:`None` if ``data`` opens with no
        such exchange.

    """
    start = 0
    while (end := data.find(b'\n', start)) >= 0:
        if data.startswith(b'SSH-', start):
            match = SSH_IDENTIFICATION.match(data, start, end - 1 if data[end - 1:end] == b'\r' else end)
            if match is None or match.group('protoversion') not in SSH_PROTOVERSIONS:
                return None
            return end + 1
        start = end + 1
    return None


def ssh_layer_length(packet: dict[str, Any]) -> int:
    """Compute :attr:`SSH.data`'s length.

    Args:
        packet: Packet data, with :attr:`SSH.test` already matched.

    Returns:
        The octets of the binary packet :attr:`SSH.test` opens with, else those
        of the protocol version exchange, else all of them; ``-1``, the length
        of the value packed, where :attr:`SSH.test` was not given.

    """
    test = packet.get('test')
    if not isinstance(test, bytes):
        return -1
    length = ssh_packet_length(test)
    if length is None:
        length = ssh_exchange_length(test)
    return len(test) if length is None else length


@schema_final
class SSH(Schema):
    """Header schema for SSH packet."""

    #: The octets from here on, matched forward, which :attr:`data` takes its
    #: length from.
    test: bytes = ForwardMatchField(BytesField(length=lambda pkt: pkt['__length__']))
    #: Packet data, a binary packet or a protocol version exchange.
    data: bytes = BytesField(length=ssh_layer_length)
    #: Payload, the octets after :attr:`data`.
    payload: bytes = PayloadField()

    if TYPE_CHECKING:
        def __init__(self, data: bytes, payload: bytes | ProtocolBase | Schema) -> None: ...
