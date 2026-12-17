# -*- coding: utf-8 -*-
"""data models for RSVP protocol

.. versionadded:: 1.13.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from typing import Any, Union

    from aenum import IntEnum

    from pcapkit.const.rsvp.class_num import ClassNum as Enum_ClassNum
    from pcapkit.const.rsvp.message_type import MessageType as Enum_MessageType
    from pcapkit.corekit.checksum.internet import ChecksumStatus

__all__ = ['RSVP', 'Object', 'ObjectContents']


class ObjectContents(Data):
    """Data model for the decoded contents of an object."""


@info_final
class Object(Data):
    """Data model for an RSVP object (:rfc:`2205#section-3.1.2`)."""

    #: Length of the object, its header included.
    length: 'int'
    #: Class-Num.
    class_num: 'Enum_ClassNum'
    #: C-Type, the member of the C-Type registry IANA keeps for
    #: :attr:`class_num`, where it keeps one.
    c_type: 'Union[IntEnum, int]'
    #: Contents, decoded by the format
    #: :attr:`RSVP.__object__ <pcapkit.protocols.application.rsvp.protocol.RSVP.__object__>`
    #: registers for :attr:`class_num` and :attr:`c_type`, or as raw octets
    #: where none is registered, they break it, or a capture cut ends inside
    #: them, short of :attr:`length`.
    contents: 'Union[ObjectContents, bytes]'

    if TYPE_CHECKING:
        def __init__(self, length: 'int', class_num: 'Enum_ClassNum', c_type: 'Union[IntEnum, int]',
                     contents: 'Union[ObjectContents, bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class RSVP(Protocol):
    """Data model for RSVP messages (:rfc:`2205#section-3.1.1`)."""

    #: Version.
    version: 'int'
    #: Flags.
    flags: 'int'
    #: Message Type.
    type: 'Enum_MessageType'
    #: Checksum.
    checksum: 'bytes'
    #: Send_TTL.
    ttl: 'int'
    #: Reserved.
    reserved: 'int'
    #: RSVP Length, the header included.
    length: 'int'
    #: The body, as the format
    #: :attr:`RSVP.__message__ <pcapkit.protocols.application.rsvp.protocol.RSVP.__message__>`
    #: registers for :attr:`type` reads it: for a Message Type of objects, the
    #: objects in the order of the message, the last the octets captured where
    #: a capture cut ends inside its header; raw octets where none is
    #: registered.
    body: 'Any'

    if TYPE_CHECKING:
        #: Outcome of verifying :attr:`checksum`, present only when
        #: :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY` is on.
        checksum_status: 'ChecksumStatus'

        def __init__(self, version: 'int', flags: 'int', type: 'Enum_MessageType',  # pylint: disable=redefined-builtin
                     checksum: 'bytes', ttl: 'int', reserved: 'int', length: 'int',
                     body: 'Any') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
