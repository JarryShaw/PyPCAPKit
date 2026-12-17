# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for RSVP protocol

.. versionadded:: 1.13.0

"""

from typing import TYPE_CHECKING

from pcapkit.const.rsvp.message_type import MessageType as Enum_MessageType
from pcapkit.corekit.fields.misc import PayloadField
from pcapkit.corekit.fields.numbers import EnumField, UInt8Field, UInt16Field
from pcapkit.corekit.fields.strings import BitField, BytesField
from pcapkit.protocols.application.rsvp.const import RSVP_HEADER_LENGTH
from pcapkit.protocols.schema import Schema, schema_final
from pcapkit.utilities.logging import SPHINX_TYPE_CHECKING

__all__ = ['RSVP']

if TYPE_CHECKING:
    from typing import Any

    from pcapkit.protocols.protocol import ProtocolBase

if SPHINX_TYPE_CHECKING:  # pragma: no cover
    from typing_extensions import TypedDict

    class VersionFlags(TypedDict):
        """Version and flags, the first octet."""

        #: Version.
        version: int
        #: Flags.
        flags: int


def rsvp_body_length(pkt: 'dict[str, Any]') -> 'int':
    """Length of the :attr:`RSVP.body` field.

    Args:
        pkt: Packet data.

    Returns:
        What the RSVP Length field leaves past the header; ``0`` for one short
        of it.

    """
    return max(pkt['length'] - RSVP_HEADER_LENGTH, 0)


@schema_final
class RSVP(Schema):
    """Header schema for RSVP messages."""

    #: Version and flags.
    vers_flags: 'VersionFlags' = BitField(length=1, namespace={
        'version': (0, 4),
        'flags': (4, 4),
    })
    #: Message type.
    type: 'Enum_MessageType' = EnumField(length=1, namespace=Enum_MessageType)
    #: Checksum.
    checksum: 'bytes' = BytesField(length=2)
    #: Send_TTL.
    ttl: 'int' = UInt8Field()
    #: Reserved.
    reserved: 'int' = UInt8Field()
    #: RSVP Length, the header included.
    length: 'int' = UInt16Field()
    #: Octets of the message past its header, its objects.
    body: 'bytes' = BytesField(length=rsvp_body_length)
    #: Octets after the message.
    payload: 'bytes' = PayloadField()

    if TYPE_CHECKING:
        def __init__(self, vers_flags: 'VersionFlags', type: 'Enum_MessageType | int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin
                     checksum: 'bytes', ttl: 'int', reserved: 'int', length: 'int', body: 'bytes',
                     payload: 'bytes | ProtocolBase | Schema' = b'') -> 'None': ...
