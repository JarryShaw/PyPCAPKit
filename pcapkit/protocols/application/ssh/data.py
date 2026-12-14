# -*- coding: utf-8 -*-
"""data models for SSH protocol

.. versionadded:: 1.11.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Protocol

if TYPE_CHECKING:
    from typing import Optional

    from typing_extensions import Literal

    from pcapkit.const.ssh.message_number import MessageNumber as Enum_MessageNumber
    from pcapkit.protocols.application.ssh.protocol import Type as SSH_Type

__all__ = [
    'SSH',
    'VersionExchange', 'BinaryPacket',
]


class SSH(Protocol):
    """Data model for SSH protocol."""

    #: Type.
    type: 'SSH_Type'


@info_final
class VersionExchange(SSH):
    """Data model for a protocol version exchange (:rfc:`4253#section-4.2`)."""

    #: Type.
    type: 'Literal[SSH_Type.VERSION_EXCHANGE]'
    #: Lines a server sends before its identification string, as sent, each
    #: with its line end.
    lines: 'tuple[bytes, ...]'
    #: Protocol version, ``2.0`` or ``1.99`` (:rfc:`4253#section-5.1`).
    protoversion: 'str'
    #: Software version, :class:`bytes` where it is not ASCII.
    softwareversion: 'str | bytes'
    #: Comments after the software version and SP, :obj:`None` where the
    #: identification string ends with the software version, and
    #: :class:`bytes` where they are not UTF-8.
    comments: 'Optional[str | bytes]'
    #: Whether the identification string ends with CR LF, rather than LF alone.
    crlf: 'bool'

    if TYPE_CHECKING:
        def __init__(self, type: 'Literal[SSH_Type.VERSION_EXCHANGE]', lines: 'tuple[bytes, ...]', protoversion: 'str', softwareversion: 'str | bytes', comments: 'Optional[str | bytes]', crlf: 'bool') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class BinaryPacket(SSH):
    """Data model for a cleartext binary packet (:rfc:`4253#section-6`)."""

    #: Type.
    type: 'Literal[SSH_Type.BINARY_PACKET]'
    #: Packet length, the ``packet_length`` field itself excluded.
    packet_length: 'int'
    #: Padding length.
    padding_length: 'int'
    #: Message number, the payload's first octet (:rfc:`4250#section-4.1`).
    number: 'Enum_MessageNumber'
    #: The payload after the message number, undecoded.
    body: 'bytes'
    #: Random padding.
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Literal[SSH_Type.BINARY_PACKET]', packet_length: 'int', padding_length: 'int', number: 'Enum_MessageNumber', body: 'bytes', padding: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin
