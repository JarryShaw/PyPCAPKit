# -*- coding: utf-8 -*-
"""data models for BGPv3 protocol

Fields are named as :rfc:`1267#section-4` names them; the messages but the OPEN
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

__all__ = ['BGPv3', 'Open']


@info_final
class BGPv3(Protocol):
    """Data model for BGP-3 messages."""

    #: Marker.
    marker: 'bytes'
    #: Length of the message, the header included.
    length: 'int'
    #: Type.
    type: 'Enum_MessageType'
    #: The message past its header, an OPEN or a NOTIFICATION by its fields and any
    #: other Type as raw octets; none for a KEEPALIVE, whose message is the header
    #: alone.
    message: 'Union[Message, bytes]'

    if TYPE_CHECKING:
        def __init__(self, marker: 'bytes', length: 'int', type: 'Enum_MessageType',  # pylint: disable=redefined-builtin
                     message: 'Union[Message, bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Open(Message):
    """Data model for an OPEN message (:rfc:`1267#section-4.2`)."""

    #: Version.
    version: 'int'
    #: My Autonomous System.
    my_as: 'int'
    #: Hold Time, in seconds.
    hold_time: 'int'
    #: BGP Identifier, a 4-octet unsigned integer.
    bgp_identifier: 'int'
    #: Authentication Code.
    authentication_code: 'int'
    #: Authentication Data.
    authentication_data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, version: 'int', my_as: 'int', hold_time: 'int', bgp_identifier: 'int',
                     authentication_code: 'int', authentication_data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
