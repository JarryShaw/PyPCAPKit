# -*- coding: utf-8 -*-
"""data models for BGPv3 protocol

Fields are named as :rfc:`1267#section-4` names them; the messages past the header
are those :mod:`pcapkit.protocols.application.bgp.data` holds.

.. versionadded:: 1.13.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.application.bgp.data import Message
from pcapkit.protocols.data import Protocol

if TYPE_CHECKING:
    from typing import Union

    from pcapkit.const.bgpv2.message_type import MessageType as Enum_MessageType

__all__ = ['BGPv3']


@info_final
class BGPv3(Protocol):
    """Data model for BGP-3 messages."""

    #: Marker.
    marker: 'bytes'
    #: Length of the message, the header included.
    length: 'int'
    #: Type.
    type: 'Enum_MessageType'
    #: The message past its header, a NOTIFICATION by its fields and any other Type
    #: as raw octets; none for a KEEPALIVE, whose message is the header alone.
    message: 'Union[Message, bytes]'

    if TYPE_CHECKING:
        def __init__(self, marker: 'bytes', length: 'int', type: 'Enum_MessageType',  # pylint: disable=redefined-builtin
                     message: 'Union[Message, bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
