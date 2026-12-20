# -*- coding: utf-8 -*-
"""data models for BGPv1 protocol

Fields are named as :rfc:`1105#section-3` names them.

.. versionadded:: 1.13.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.application.bgp.data import Message
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from ipaddress import IPv4Address
    from typing import Optional, Union

    from pcapkit.const.bgpv1.message_type import MessageType as Enum_MessageType
    from pcapkit.const.bgpv1.opcode import Opcode as Enum_Opcode
    from pcapkit.const.bgpv1.update_error import UpdateError as Enum_UpdateError

__all__ = ['BGPv1', 'Open', 'Update', 'Hop', 'Route', 'Notification']


@info_final
class BGPv1(Protocol):
    """Data model for BGP-1 messages."""

    #: Marker.
    marker: 'bytes'
    #: Length of the message, the header included.
    length: 'int'
    #: Version.
    version: 'int'
    #: Type.
    type: 'Enum_MessageType'
    #: Hold Time, in seconds.
    hold_time: 'int'
    #: The message past its header, decoded by :attr:`type`; raw octets for a
    #: KEEPALIVE and an OPEN CONFIRM, whose message is the header alone, and for
    #: a type with no format.
    message: 'Union[Message, bytes]'

    if TYPE_CHECKING:
        def __init__(self, marker: 'bytes', length: 'int', version: 'int', type: 'Enum_MessageType',  # pylint: disable=redefined-builtin
                     hold_time: 'int', message: 'Union[Message, bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Open(Message):
    """Data model for an OPEN message (:rfc:`1105#section-3.2`)."""

    #: My Autonomous System.
    my_as: 'int'
    #: Link Type, 0 INTERNAL, 1 UP, 2 DOWN or 3 H-LINK.
    link_type: 'int'
    #: Authentication Code.
    authentication_code: 'int'
    #: Authentication Data.
    authentication_data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, my_as: 'int', link_type: 'int', authentication_code: 'int',
                     authentication_data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Hop(Data):
    """Data model for a Direction and AS Number pair of an UPDATE (:rfc:`1105#section-3.4`)."""

    #: Direction, 1 UP, 2 DOWN, 3 H_LINK, 4 EGP_LINK or 5 INCOMPLETE.
    direction: 'int'
    #: AS Number.
    as_number: 'int'

    if TYPE_CHECKING:
        def __init__(self, direction: 'int', as_number: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Route(Data):
    """Data model for a Network and Metric pair of an UPDATE (:rfc:`1105#section-3.4`)."""

    #: Network.
    network: 'IPv4Address'
    #: Metric; all ones is unreachable.
    metric: 'int'

    if TYPE_CHECKING:
        def __init__(self, network: 'IPv4Address', metric: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Update(Message):
    """Data model for an UPDATE message (:rfc:`1105#section-3.4`)."""

    #: Gateway.
    gateway: 'IPv4Address'
    #: AS count.
    as_count: 'int'
    #: The AS path, a Direction and AS Number pair for each of :attr:`as_count`.
    as_path: 'tuple[Hop, ...]'
    #: Net Count.
    net_count: 'int'
    #: The networks, a Network and Metric pair for each of :attr:`net_count`; the
    #: raw octets where the message holds another number of them.
    networks: 'Union[tuple[Route, ...], bytes]'

    if TYPE_CHECKING:
        def __init__(self, gateway: 'IPv4Address', as_count: 'int', as_path: 'tuple[Hop, ...]', net_count: 'int',
                     networks: 'Union[tuple[Route, ...], bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Notification(Message):
    """Data model for a NOTIFICATION message (:rfc:`1105#section-3.5`)."""

    #: Opcode.
    opcode: 'Enum_Opcode'
    #: Subcode, the first 16 bits of an update error's Data; :obj:`None` for
    #: another Opcode.
    subcode: 'Optional[Enum_UpdateError]'
    #: Data, past the subcode of an update error.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, opcode: 'Enum_Opcode', subcode: 'Optional[Enum_UpdateError]',
                     data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
