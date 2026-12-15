# -*- coding: utf-8 -*-
"""data models for L2F protocol

.. versionadded:: 1.12.0

"""

# NOTE: ``Optional`` is imported at run time so that ``from_dict`` can resolve the
# nested annotation below and rebuild it as its own class.
from typing import TYPE_CHECKING, Optional  # pylint: disable=unused-import

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from typing import Any

    from pcapkit.const.l2f.message_type import MessageType
    from pcapkit.const.l2f.protocol import Protocol as Enum_Protocol

__all__ = ['L2F', 'Flags', 'Message', 'Suboption']


@info_final
class Flags(Data):
    """Data model for the flags of an L2F header (:rfc:`2341#section-4.2.2`)."""

    #: Offset bit (``F``), whether :attr:`L2F.offset` is present.
    offset: 'bool'
    #: Key bit (``K``), whether :attr:`L2F.key` is present.
    key: 'bool'
    #: Priority bit (``P``).
    prio: 'bool'
    #: Sequence bit (``S``), whether :attr:`L2F.sequence` is present.
    seq: 'bool'
    #: Checksum bit (``C``), whether :attr:`L2F.checksum` is present.
    checksum: 'bool'
    #: Bits 4 to 11, in their on-wire positions (i.e. masked by ``0x0FF0``).
    #: :rfc:`2341#section-4.2.3` makes a packet setting any invalid; they are
    #: carried verbatim so that a rebuild reproduces the word.
    reserved: 'int'

    if TYPE_CHECKING:
        def __init__(self, offset: 'bool', key: 'bool', prio: 'bool', seq: 'bool', checksum: 'bool', reserved: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class Suboption(Data):
    """Data model for a sub-option of an L2F management message (:rfc:`2341#section-4.4`)."""

    #: Sub-option value, of the message type's own enumeration.
    type: 'int'
    #: Its value, the octets after its length; an :class:`int` for
    #: ``L2F_CONF_CLID`` and ``L2F_OPEN_ID``, an
    #: :class:`~pcapkit.const.l2f.auth_type.AuthType` for ``L2F_OPEN_TYPE`` and a
    #: :class:`~pcapkit.const.l2f.close_reason.CloseReason` for ``L2F_CLOSE_WHY``.
    value: 'Any'

    if TYPE_CHECKING:
        def __init__(self, type: 'int', value: 'Any') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,redefined-builtin,multiple-statements


@info_final
class Message(Data):
    """Data model for an L2F management message (:rfc:`2341#section-4.4`)."""

    #: Message type.
    type: 'MessageType'
    #: Sub-options, in their order in the packet.
    suboptions: 'tuple[Suboption, ...]'
    #: Octets after the sub-options, the payload of an ``L2F_ECHO`` or
    #: ``L2F_ECHO_RESP``, and those of a message type, or from a sub-option on,
    #: with no layout to read them by.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'MessageType', suboptions: 'tuple[Suboption, ...]', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,redefined-builtin,multiple-statements,line-too-long


@info_final
class L2F(Protocol):
    """Data model for L2F packet."""

    #: Flags; ``Ver`` is :attr:`version`.
    flags: 'Flags'
    #: Version, ``1``.
    version: 'int'
    #: Protocol.
    protocol: 'Enum_Protocol'
    #: Sequence number; :data:`None` where ``S`` is clear.
    sequence: 'Optional[int]'
    #: Multiplex ID.
    mid: 'int'
    #: Client ID.
    clid: 'int'
    #: Length of the packet, header included and checksum not.
    length: 'int'
    #: Payload offset; :data:`None` where ``F`` is clear.
    offset: 'Optional[int]'
    #: Octets the offset skips; :data:`None` where ``F`` is clear.
    padding: 'Optional[bytes]'
    #: Packet key; :data:`None` where ``K`` is clear.
    key: 'Optional[int]'
    #: Management message of an ``L2F_PROTO`` packet; :data:`None` for another
    #: protocol, or one with no body.
    message: 'Optional[Message]'
    #: Checksum; :data:`None` where ``C`` is clear.
    checksum: 'Optional[int]'

    if TYPE_CHECKING:
        #: Octets before the payload, the header, what the offset skips, and the
        #: message of an ``L2F_PROTO`` packet.
        hdr_len: 'int'
        #: Outcome of verifying the checksum, present only when
        #: :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY` is on.
        checksum_status: 'Any'
        #: Octets captured past the packet and its checksum, present only when
        #: there are any.
        trailer: 'bytes'

        def __init__(self, flags: 'Flags', version: 'int', protocol: 'Enum_Protocol', sequence: 'Optional[int]',
                     mid: 'int', clid: 'int', length: 'int', offset: 'Optional[int]', padding: 'Optional[bytes]',
                     key: 'Optional[int]', message: 'Optional[Message]', checksum: 'Optional[int]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long
