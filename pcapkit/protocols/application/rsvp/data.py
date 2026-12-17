# -*- coding: utf-8 -*-
"""data models for RSVP protocol

.. versionadded:: 1.13.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Protocol

if TYPE_CHECKING:
    from typing import Any

    from pcapkit.const.rsvp.message_type import MessageType as Enum_MessageType
    from pcapkit.corekit.checksum.internet import ChecksumStatus

__all__ = ['RSVP']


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
    #: registers for :attr:`type` reads it; raw octets where none is registered.
    body: 'Any'

    if TYPE_CHECKING:
        #: Outcome of verifying :attr:`checksum`, present only when
        #: :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY` is on.
        checksum_status: 'ChecksumStatus'

        def __init__(self, version: 'int', flags: 'int', type: 'Enum_MessageType',  # pylint: disable=redefined-builtin
                     checksum: 'bytes', ttl: 'int', reserved: 'int', length: 'int',
                     body: 'Any') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
