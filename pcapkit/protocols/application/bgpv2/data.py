# -*- coding: utf-8 -*-
"""data models for BGPv2 protocol

Fields are named as :rfc:`1163#section-4` names them.

.. versionadded:: 1.13.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Protocol

if TYPE_CHECKING:
    from pcapkit.const.bgpv2.message_type import MessageType as Enum_MessageType

__all__ = ['BGPv2']


@info_final
class BGPv2(Protocol):
    """Data model for BGP-2 messages."""

    #: Marker.
    marker: 'bytes'
    #: Length of the message, the header included.
    length: 'int'
    #: Type.
    type: 'Enum_MessageType'
    #: The message past its header, as raw octets; none for a KEEPALIVE, whose
    #: message is the header alone.
    message: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, marker: 'bytes', length: 'int', type: 'Enum_MessageType',  # pylint: disable=redefined-builtin
                     message: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
