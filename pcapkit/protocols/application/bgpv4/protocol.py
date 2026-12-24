# -*- coding: utf-8 -*-
# mypy: disable-error-code=dict-item
"""BGPv4 - Border Gateway Protocol 4
=======================================

.. module:: pcapkit.protocols.application.bgpv4.protocol

:mod:`pcapkit.protocols.application.bgpv4.protocol` contains
:class:`~pcapkit.protocols.application.bgpv4.protocol.BGPv4`, which implements the
extractor for the Border Gateway Protocol 4 (BGP-4) [*]_ message of :rfc:`4271`, a
member of the :class:`~pcapkit.protocols.application.bgp.protocol.BGP` family, at TCP
port 179 (:rfc:`4271#section-8.2.1`). The message header is:

.. table::

   ====== ===== ========================== ====================================
   Octets Bits  Name                       Description
   ====== ===== ========================== ====================================
   0          0 ``bgp.marker``             Marker
   ------ ----- -------------------------- ------------------------------------
   16       128 ``bgp.length``             Length of the message
   ------ ----- -------------------------- ------------------------------------
   18       144 ``bgp.type``               Type
   ------ ----- -------------------------- ------------------------------------
   19       152 ``bgp.message``            Message, by Type
   ====== ===== ========================== ====================================

.. [*] https://en.wikipedia.org/wiki/Border_Gateway_Protocol

Messages in One Segment
-----------------------

A whole message after the first in a TCP segment is dissected as a further
:class:`BGPv4` layer, the previous message's payload, as
:class:`~pcapkit.protocols.application.httpv2.protocol.HTTPv2` chains frames
(:issue:`2536`): an UPDATE followed by a KEEPALIVE reads ``TCP:BGP-4:BGP-4``. The
exceptions:

* A whole message that fails to decode becomes
  :class:`~pcapkit.protocols.misc.raw.protocol.Raw` together with everything after it,
  with the parser's ``error``.
* A message the segment ends inside stays raw, with no error, after another; one
  that opens the segment is refused, so TCP keeps it raw.
* A parse told to stop at BGP (``protocol='BGP'`` or ``layer='Application'``) keeps
  the rest of the segment raw.
* Each message is a layer, so :data:`~pcapkit.utilities.config.FRAME_LAYER_LIMIT`
  bounds how many are dissected.

Session State
-------------

The capabilities both speakers advertise in their OPEN messages settle what the
octets of a later message do not say (:rfc:`5492#section-3`): the octets of an AS
number (:rfc:`6793#section-4`), whether a message other than an OPEN or a KEEPALIVE
may be longer than 4096 octets (:rfc:`8654#section-4`), and the address families
whose prefixes carry a Path Identifier (:rfc:`7911#section-3`). A
:class:`~pcapkit.protocols.application.bgp.protocol.BGPContext` gives them:

.. code-block:: python

   import pcapkit
   from pcapkit.protocols.application.bgp.protocol import BGPContext

   extraction = pcapkit.extract('bgp.pcap', context=BGPContext(four_octet_as=True))

Without one, an AS_PATH is read at the width that alone lays it out, an AGGREGATOR
in the same UPDATE picking it where both do, and is kept as raw octets where both
do and nothing picks one; a Length up to 65535 is taken; and no prefix carries a
Path Identifier.

.. versionadded:: 1.13.0

"""
import collections
import ipaddress
from collections.abc import Iterable, Mapping
from typing import TYPE_CHECKING

from pcapkit.const.bgp.afi import AFI as Enum_AFI
from pcapkit.const.bgp.as_path_segment import ASPathSegment as Enum_ASPathSegment
from pcapkit.const.bgp.capability import Capability as Enum_Capability
from pcapkit.const.bgp.error_code import ErrorCode as Enum_ErrorCode
from pcapkit.const.bgp.message_type import MessageType as Enum_MessageType
from pcapkit.const.bgp.optional_parameter import OptionalParameter as Enum_OptionalParameter
from pcapkit.const.bgp.origin import Origin as Enum_Origin
from pcapkit.const.bgp.path_attribute import PathAttribute as Enum_PathAttribute
from pcapkit.const.bgp.route_refresh_subtype import RouteRefreshSubtype as Enum_RouteRefreshSubtype
from pcapkit.const.bgp.safi import SAFI as Enum_SAFI
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.schema.ipaddress import parse_ip_address
from pcapkit.corekit.schema.option_length import check_length
from pcapkit.protocols.application.bgp.const import (BGP_FLAG_EXTENDED_LENGTH, BGP_FLAG_OPTIONAL,
                                                     BGP_FLAG_PARTIAL, BGP_FLAG_TRANSITIVE,
                                                     BGP_FLAG_UNUSED, BGP_HEADER_LENGTH, BGP_MARKER,
                                                     BGP_MAX_LENGTH, BGPV4_MINIMUM)
from pcapkit.protocols.application.bgp.protocol import BGP, BGPContext, _wireshark_marker
from pcapkit.protocols.application.bgpv4.const import (BGP_ATTRIBUTE_LENGTH, BGP_CAPABILITY_LENGTH,
                                                       BGP_EXTENDED_LENGTH,
                                                       BGP_OPTIONAL_NON_TRANSITIVE,
                                                       BGP_OPTIONAL_TRANSITIVE, BGP_PREFIX_FAMILIES,
                                                       BGP_PREFIX_SAFIS, BGP_SCAPY_ATTRIBUTE_FIXED,
                                                       BGP_SCAPY_ATTRIBUTES,
                                                       BGP_SCAPY_CAPABILITY_FIXED,
                                                       BGP_SCAPY_EXTENDED_COMMUNITY_FIXED,
                                                       BGP_SCAPY_NEXT_HOPS, BGP_VERSION,
                                                       BGP_WELL_KNOWN,
                                                       BGP_WIRESHARK_ATTRIBUTE_FIXED,
                                                       BGP_WIRESHARK_ATTRIBUTE_ITEM,
                                                       BGP_WIRESHARK_CAPABILITY_FIXED,
                                                       BGP_WIRESHARK_ERROR_CODES)
from pcapkit.protocols.application.bgpv4.data import AddPath as Data_AddPath
from pcapkit.protocols.application.bgpv4.data import AddPathFamily as Data_AddPathFamily
from pcapkit.protocols.application.bgpv4.data import Address as Data_Address
from pcapkit.protocols.application.bgpv4.data import Aggregator as Data_Aggregator
from pcapkit.protocols.application.bgpv4.data import ASPath as Data_ASPath
from pcapkit.protocols.application.bgpv4.data import ASPathSegment as Data_ASPathSegment
from pcapkit.protocols.application.bgpv4.data import AttributeValue as Data_AttributeValue
from pcapkit.protocols.application.bgpv4.data import BGPv4 as Data_BGPv4
from pcapkit.protocols.application.bgpv4.data import Capability as Data_Capability
from pcapkit.protocols.application.bgpv4.data import CapabilityValue as Data_CapabilityValue
from pcapkit.protocols.application.bgpv4.data import ClusterList as Data_ClusterList
from pcapkit.protocols.application.bgpv4.data import Communities as Data_Communities
from pcapkit.protocols.application.bgpv4.data import ExtendedCommunities as Data_ExtendedCommunities
from pcapkit.protocols.application.bgpv4.data import FourOctetAS as Data_FourOctetAS
from pcapkit.protocols.application.bgpv4.data import GracefulRestart as Data_GracefulRestart
from pcapkit.protocols.application.bgpv4.data import \
    GracefulRestartFamily as Data_GracefulRestartFamily
from pcapkit.protocols.application.bgpv4.data import Integer as Data_Integer
from pcapkit.protocols.application.bgpv4.data import LargeCommunities as Data_LargeCommunities
from pcapkit.protocols.application.bgpv4.data import LargeCommunity as Data_LargeCommunity
from pcapkit.protocols.application.bgpv4.data import Message as Data_Message
from pcapkit.protocols.application.bgpv4.data import MPReachNLRI as Data_MPReachNLRI
from pcapkit.protocols.application.bgpv4.data import MPUnreachNLRI as Data_MPUnreachNLRI
from pcapkit.protocols.application.bgpv4.data import \
    MultiprotocolExtensions as Data_MultiprotocolExtensions
from pcapkit.protocols.application.bgpv4.data import Notification as Data_Notification
from pcapkit.protocols.application.bgpv4.data import Open as Data_Open
from pcapkit.protocols.application.bgpv4.data import OptionalParameter as Data_OptionalParameter
from pcapkit.protocols.application.bgpv4.data import Origin as Data_Origin
from pcapkit.protocols.application.bgpv4.data import PathAttribute as Data_PathAttribute
from pcapkit.protocols.application.bgpv4.data import Prefix as Data_Prefix
from pcapkit.protocols.application.bgpv4.data import RouteRefresh as Data_RouteRefresh
from pcapkit.protocols.application.bgpv4.data import Update as Data_Update
from pcapkit.protocols.application.bgpv4.schema import BGPv4 as Schema_BGPv4
from pcapkit.utilities import config
from pcapkit.utilities.conformance import Rule, Rules, engine_verdict, report
from pcapkit.utilities.exceptions import CaughtByCaller, ProtocolError
from pcapkit.utilities.warnings import RegistryWarning, warn

if TYPE_CHECKING:
    from typing import Any, Callable, DefaultDict, Optional, Union

    from aenum import IntEnum
    from typing_extensions import Literal

    from pcapkit.corekit.schema.option_length import Rule as LengthRule
    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema
    from pcapkit.utilities.conformance import Verdict

    #: Parser of a message registered as a callable -- its Type and the octets past
    #: the header, to its data model or its octets.
    MessageParser = Callable[[Enum_MessageType, bytes], Union[Data_Message, bytes]]
    #: Constructor of a message registered as a callable -- its Type and a data model
    #: or a mapping of its fields, to the octets past the header.
    MessageConstructor = Callable[[Enum_MessageType, Union[Data_Message, 'Mapping[str, Any]']], bytes]
    #: Parser of a capability value registered as a callable -- its Capability Code
    #: and the value's octets, to its data model or its octets.
    CapabilityParser = Callable[[Enum_Capability, bytes], Union[Data_CapabilityValue, bytes]]
    #: Constructor of a capability value registered as a callable -- its Capability
    #: Code and a data model or a mapping of its fields, to the value's octets.
    CapabilityConstructor = Callable[[Enum_Capability, Union[Data_CapabilityValue, 'Mapping[str, Any]']], bytes]
    #: Parser of an attribute value registered as a callable -- its Attribute Type
    #: Code and the value's octets, to its data model or its octets.
    AttributeParser = Callable[[Enum_PathAttribute, bytes], Union[Data_AttributeValue, bytes]]
    #: Constructor of an attribute value registered as a callable -- its Attribute
    #: Type Code and a data model or a mapping of its fields, to the value's octets.
    AttributeConstructor = Callable[[Enum_PathAttribute, Union[Data_AttributeValue, 'Mapping[str, Any]']], bytes]

__all__ = ['BGPv4']

#: The Error Subcode registry of each Error Code IANA keeps one for, resolved at
#: the parse, as :data:`~pcapkit.protocols.application.bgp.protocol._TCP` is.
_SUBCODES = {
    Enum_ErrorCode.Message_Header_Error: ModuleDescriptor('pcapkit.const.bgp.message_header_error',
                                                          'MessageHeaderError'),
    Enum_ErrorCode.OPEN_Message_Error: ModuleDescriptor('pcapkit.const.bgp.open_message_error', 'OpenMessageError'),
    Enum_ErrorCode.UPDATE_Message_Error: ModuleDescriptor('pcapkit.const.bgp.update_message_error',
                                                          'UpdateMessageError'),
    Enum_ErrorCode.Finite_State_Machine_Error: ModuleDescriptor('pcapkit.const.bgp.fsm_error', 'FSMError'),
    Enum_ErrorCode.Cease: ModuleDescriptor('pcapkit.const.bgp.cease', 'Cease'),
    Enum_ErrorCode.ROUTE_REFRESH_Message_Error: ModuleDescriptor('pcapkit.const.bgp.route_refresh_error',
                                                                 'RouteRefreshError'),
}  # type: dict[Enum_ErrorCode, ModuleDescriptor[IntEnum]]


def _as_path_segments(data: 'bytes', width: 'int') -> 'Optional[list[tuple[int, int, tuple[int, ...]]]]':
    """Split an AS path into its segments at AS numbers of ``width`` octets.

    Args:
        data: The attribute's value.
        width: Octets of an AS number.

    Returns:
        Each segment's type, length and AS numbers; :obj:`None` if a segment runs
        past ``data`` or a single octet is left after the last
        (:rfc:`7606#section-7.2`).

    """
    segments = []  # type: list[tuple[int, int, tuple[int, ...]]]
    offset = 0
    while offset < len(data):
        if offset + 2 > len(data):
            return None
        end = offset + 2 + data[offset + 1] * width
        if end > len(data):
            return None
        segments.append((data[offset], data[offset + 1],
                         tuple(int.from_bytes(data[index:index + width], 'big')
                               for index in range(offset + 2, end, width))))
        offset = end
    return segments


def _lays_out(data: 'bytes', width: 'int') -> 'bool':
    """Whether AS numbers of ``width`` octets lay an AS path out well-formed.

    Args:
        data: The attribute's value.
        width: Octets of an AS number.

    Returns:
        Whether its segments fill it exactly, each of a known type and holding
        an AS number (:rfc:`7606#section-7.2`).

    """
    segments = _as_path_segments(data, width)
    return segments is not None and all(1 <= type_ <= 4 and count for type_, count, _ in segments)


def _wireshark_add_path(data: 'bytes', offset: 'int', end: 'int', bits: 'int') -> 'bool':
    """Whether Wireshark reads the prefixes from ``offset`` to ``end`` as carrying Path Identifiers.

    Args:
        data: The octets holding the prefixes.
        offset: Where they start.
        end: Where they end.
        bits: Bits of an address of their family.

    Returns:
        What ``detect_add_path_prefix46`` in :file:`epan/dissectors/packet-bgp.c`
        returns: whether every prefix reads well-formed after a Path Identifier,
        and the prefixes do not without one.

    """
    index = offset + 4
    while index < end:
        length = data[index]
        if length > bits:
            return False
        index += 1 + (length + 7) // 8
        if index > end:
            return False
        if length % 8 and data[index - 1] & (0xFF >> (length % 8)):
            return False
        index += 4
    index = offset
    while index < end:
        length = data[index]
        if not length and end - index > 1:
            return True
        if length > bits:
            return True
        index += 1 + (length + 7) // 8
        if index > end:
            return True
        if length % 8 and data[index - 1] & (0xFF >> (length % 8)):
            return True
    return False


def _wireshark_prefix_walk(data: 'bytes', rest: 'bytes', bits: 'int', *,
                           each: 'bool' = False, detect: 'bool' = True) -> 'tuple[Verdict, int]':
    """How Wireshark reads prefixes, and where it stops.

    Args:
        data: The prefixes' octets.
        rest: The octets after them, to the end of the message.
        bits: Bits of an address of their family.
        each: Whether Path Identifiers are detected at each prefix, as
            ``decode_prefix_MP`` does, rather than once for all, as
            ``dissect_bgp_update`` does.
        detect: Whether they are detected at all.

    Returns:
        ``'refuse'`` where ``decode_prefix4`` or ``decode_prefix6`` reads past the
        message, which throws; ``'flag'`` where a prefix length past ``bits`` is
        flagged with ``ei_bgp_length_invalid``; ``'accept'`` otherwise; and the
        offset in ``data`` the reading stops at, past it where the last prefix
        runs past ``data``.

    """
    octets = data + rest
    end = len(data)
    path = detect and _wireshark_add_path(data, 0, end, bits)
    offset = 0
    # NOTE: ``decode_prefix_MP`` takes an unsigned length, so an overrun reads on
    # past the attribute, as the loop does here.
    while offset < end or (each and offset > end):
        if each:
            path = offset < end and _wireshark_add_path(data, offset, end, bits)
        start = offset + 4 if path else offset
        if start >= len(octets):
            return 'refuse', offset
        if octets[start] > bits:
            return 'flag', offset
        offset = start + 1 + (octets[start] + 7) // 8
        if offset > len(octets):
            return 'refuse', offset
    return 'accept', offset


def _wireshark_prefixes(data: 'bytes', rest: 'bytes', bits: 'int', *,
                        each: 'bool' = False, detect: 'bool' = True) -> 'Verdict':
    """What Wireshark does with prefixes.

    Args:
        data: The prefixes' octets.
        rest: The octets after them, to the end of the message.
        bits: Bits of an address of their family.
        each: As :func:`_wireshark_prefix_walk` takes it.
        detect: As :func:`_wireshark_prefix_walk` takes it.

    Returns:
        As :func:`_wireshark_prefix_walk` works it out, but ``'flag'`` where the
        last prefix runs past ``data``.

    """
    verdict, offset = _wireshark_prefix_walk(data, rest, bits, each=each, detect=detect)
    return 'flag' if verdict == 'accept' and offset > len(data) else verdict


def _wireshark_as_width(data: 'bytes') -> 'Optional[int]':
    """The octets of an AS number ``heuristic_as2_or_4_from_as_path`` guesses for an AS_PATH.

    Args:
        data: The attribute's value.

    Returns:
        :obj:`None` where the value is empty or its first segment, at AS numbers
        of two octets, runs past it; else two where that segment ends the value,
        or is followed by the type of an AS_SET, AS_SEQUENCE, AS_CONFED_SEQUENCE
        or AS_CONFED_SET and holds no AS number 0; four otherwise
        (:file:`epan/dissectors/packet-bgp.c`).

    """
    if len(data) < 2 or 2 + 2 * data[1] > len(data):
        return None
    check = 2 + 2 * data[1]
    if check == len(data):
        return 2
    if data[check] in (1, 2, 3, 4):
        return 4 if any(data[index:index + 2] == b'\x00\x00' for index in range(2, check, 2)) else 2
    return 4


def _wireshark_as_path(data: 'bytes', rest: 'bytes', width: 'Optional[int]') -> 'Verdict':
    """What Wireshark does with an AS_PATH or an AS4_PATH.

    Args:
        data: The attribute's value.
        rest: The octets after it, to the end of the message.
        width: The octets of an AS number it takes: four for an AS4_PATH, those
            of the ``bgp_asn_len`` preference, or :obj:`None` where
            ``heuristic_as2_or_4_from_as_path`` guesses them, as
            :func:`_wireshark_as_width` does.

    Returns:
        ``'refuse'`` where the heuristic or the segments' items read past the
        message, which throws; ``'flag'`` where the segments at the width it
        guesses do not end at the value's end, which ``dissect_bgp_path_attr``
        flags with ``ei_bgp_attr_as_path_as_len_err``; ``'accept'`` otherwise.

    """
    octets = data + rest
    guessed = width is None
    if width is None:
        if not data:
            return 'accept'
        if len(octets) < 2 or 2 + 2 * octets[1] >= len(octets):
            return 'refuse'
        width = _wireshark_as_width(data)
        if width is None:
            # NOTE: Its first segment runs past the value, so the walk ends past it at either
            # width, reading no octet the heuristic has not.
            return 'flag'
    offset = 0
    while offset < len(data):
        if offset + 1 >= len(octets):
            return 'refuse'
        offset += 2 + octets[offset + 1] * width
    if guessed:
        return 'accept' if offset == len(data) else 'flag'
    return 'refuse' if offset > len(octets) else 'accept'


def _wireshark_mp_reach(data: 'bytes', rest: 'bytes') -> 'Verdict':
    """What Wireshark does with an MP_REACH_NLRI.

    Args:
        data: The attribute's value.
        rest: The octets after it, to the end of the message.

    Returns:
        ``'refuse'`` where ``dissect_bgp_path_attr`` reads past the message, which
        throws; ``'flag'`` where it reads the Reserved octet as a Number of SNPAs
        other than 0, runs its NLRI past the attribute, or flags the next hop's
        length or scope or a prefix; ``'accept'`` otherwise, the NLRI of a family
        :class:`BGPv4` keeps as raw octets included.

    """
    octets = data + rest
    if len(octets) < 4 or 5 + octets[3] > len(octets):
        return 'refuse'
    afi, safi, size = int.from_bytes(octets[:2], 'big'), octets[2], octets[3]
    offset = 5 + size
    for _ in range(octets[4 + size]):
        if offset >= len(octets) or offset + 1 + octets[offset] > len(octets):
            return 'refuse'
        offset += 1 + octets[offset]
    if offset > len(data) + 1:
        return 'refuse'
    if offset > len(data) or octets[4 + size]:
        return 'flag'
    if afi in BGP_PREFIX_FAMILIES and safi in BGP_PREFIX_SAFIS:
        flagged = size not in ((4, 16, 32) if afi == 1 else (16, 32)) or (
            size == 32 and not ipaddress.IPv6Address(octets[20:36]).is_link_local)
        verdict = _wireshark_prefixes(data[offset:], rest, BGP_PREFIX_FAMILIES[afi] * 8, each=True)
        return 'refuse' if verdict == 'refuse' else ('flag' if flagged else verdict)
    return 'accept'


def _wireshark_mp_unreach(data: 'bytes', rest: 'bytes') -> 'Verdict':
    """What Wireshark does with an MP_UNREACH_NLRI.

    Args:
        data: The attribute's value.
        rest: The octets after it, to the end of the message.

    Returns:
        ``'refuse'`` where ``dissect_bgp_path_attr`` reads past the message, which
        throws; ``'flag'`` where it reads its withdrawn routes from past the
        attribute, or flags a prefix; ``'accept'`` otherwise.

    """
    if len(data) < 3:
        return 'flag' if len(data) == 2 and rest else 'refuse'
    afi, safi = int.from_bytes(data[:2], 'big'), data[2]
    if afi in BGP_PREFIX_FAMILIES and safi in BGP_PREFIX_SAFIS:
        return _wireshark_prefixes(data[3:], rest, BGP_PREFIX_FAMILIES[afi] * 8, each=True)
    return 'accept'


def _wireshark_orfs(data: 'bytes') -> 'Verdict':
    """What Wireshark does with octets past the SAFI of a ROUTE-REFRESH message.

    Args:
        data: The octets.

    Returns:
        ``'refuse'`` where ``dissect_bgp_route_refresh`` reads them past the
        message as ORF entries (:rfc:`5291#section-4`), which throws; ``'flag'``
        where it flags an ORF type, an action or a prefix length; ``'accept'``
        otherwise.

    """
    flagged = False
    offset = 0
    while offset < len(data):
        if offset + 4 > len(data):
            return 'refuse'
        kind, size = data[offset + 1], int.from_bytes(data[offset + 2:offset + 4], 'big')
        offset += 4
        end = offset + size
        if kind not in (0x40, 0x80):
            flagged = True
        while kind in (0x40, 0x80) and offset < end:
            if offset >= len(data):
                return 'refuse'
            action = data[offset] >> 6
            offset += 1
            if action == 2:
                continue
            if action > 2:
                flagged = True
                continue
            if offset + 7 > len(data):
                return 'refuse'
            length = data[offset + 6]
            if length > 32:
                flagged = True
                break
            offset += 7 + (length + 7) // 8
            if offset > len(data):
                return 'refuse'
        offset = end
    return 'flag' if flagged else 'accept'


def _scapy_capability(code: 'int', room: 'Optional[int]') -> 'Verdict':
    """What Scapy 2.8.0 does with the first capability of a Capabilities parameter.

    ``BGPOptParam`` reads a parameter's first capability alone, keeping the rest
    as ``Raw``, and Scapy knows no extended format, so it reads every other
    capability silently.

    Args:
        code: Capability Code.
        room: Octets of the parameter's value.

    Returns:
        ``'refuse'`` where the parameter is short of the Capability Code and
        Length, or of the fixed fields the class it reads the capability by
        reads (:data:`~pcapkit.protocols.application.bgpv4.const.BGP_SCAPY_CAPABILITY_FIXED`),
        which fails Scapy's dissector (:file:`scapy/contrib/bgp.py`); ``'accept'``
        otherwise, as Scapy reads it without a warning, even where that class
        reads its fields on past its Length or ``BGPCapGeneric`` keeps its value
        as octets. Where ``BGPCapORF`` fails on an Outbound Route Filtering
        capability, :mod:`pcapkit` departs from it, decoding no format of one.

    """
    if room is None:
        return 'accept'
    return 'refuse' if room < 2 + BGP_SCAPY_CAPABILITY_FIXED.get(code, 0) else 'accept'


def _scapy_attribute(code: 'int', data: 'bytes', width: 'int' = 2) -> 'Verdict':
    """What Scapy 2.8.0 does with an attribute value.

    Args:
        code: Attribute Type Code.
        data: Value.
        width: The octets of an AS number it reads an AS_PATH at: two, as
            ``bgp_module_conf.use_2_bytes_asn`` has it by default, or four with
            it cleared.

    Returns:
        ``'refuse'`` where its class reads a field past it, which fails Scapy's
        dissector (:file:`scapy/contrib/bgp.py`); ``'accept'`` otherwise, as
        Scapy reads the value without a warning, even where
        ``_PathAttrPacketField`` keeps it as ``Raw``, its class reads a segment
        on past it, ``BGPPAMPReachNLRI`` reads no next hop, or it or
        ``BGPPAMPUnreachNLRI`` keeps the prefixes as ``Raw``.

    """
    if code not in BGP_SCAPY_ATTRIBUTES or not data:
        return 'accept'
    if code == Enum_PathAttribute.AS_PATH:
        # NOTE: ``ASPathSegmentPacketListField`` reads each segment as far as the value
        # holds it, failing on octets over that are no whole AS number.
        offset = 0
        while offset < len(data):
            end = offset + 2 + width * data[offset + 1] if offset + 2 <= len(data) else len(data) + 1
            if end > len(data) and (len(data) - offset - 2) % width:
                return 'refuse'
            offset = end
        return 'accept'
    if code == Enum_PathAttribute.AS4_PATH:
        # NOTE: ``BGPPAAS4Path`` reads one segment, its AS numbers to the end of the value.
        return 'refuse' if len(data) < 2 or (len(data) - 2) % 4 else 'accept'
    if code == Enum_PathAttribute.CLUSTER_LIST:
        return 'refuse' if len(data) % 4 else 'accept'
    if code == Enum_PathAttribute.EXTENDED_COMMUNITIES:
        for offset in range(0, len(data), 8):
            community = data[offset:offset + 8]
            if len(community) < 2:
                return 'refuse'
            high, low = community[0], community[1]
            lows = BGP_SCAPY_EXTENDED_COMMUNITY_FIXED.get(high, frozenset())
            named = lows is None or low in lows
            if (high in (0x81, 0x82) and not named) or (named and 2 < len(community) < 8):
                return 'refuse'
        return 'accept'
    if code == Enum_PathAttribute.MP_REACH_NLRI:
        if len(data) < 4:
            return 'refuse'
        hop = data[3] if (int.from_bytes(data[:2], 'big'), data[3]) in BGP_SCAPY_NEXT_HOPS else 0
        return 'refuse' if len(data) < 5 + hop else 'accept'
    if code == Enum_PathAttribute.MP_UNREACH_NLRI:
        return 'refuse' if len(data) < 3 else 'accept'
    return 'refuse' if len(data) < BGP_SCAPY_ATTRIBUTE_FIXED.get(code, 0) else 'accept'


def _scapy_orfs(data: 'bytes') -> 'bool':
    """Whether Scapy 2.8.0 refuses octets past the SAFI of a ROUTE-REFRESH message.

    Args:
        data: The octets.

    Returns:
        :data:`True` where ``BGPORF`` fails on them, read as one ORF: short of its
        four-octet header, holding a CP-ORF entry, or short of an Address Prefix
        ORF entry's fixed fields (``BGPORFEntryPacketListField``,
        :file:`scapy/contrib/bgp.py`); :data:`False` otherwise.

    """
    if not data:
        return False
    if len(data) < 4:
        return True
    kind = data[1]
    remain = data[4:4 + int.from_bytes(data[2:4], 'big')]
    while remain and kind in (64, 65, 128):
        # NOTE: Scapy reads a CP-ORF entry by an AFI its ORF does not hold, which fails, and
        # sizes an Address Prefix ORF entry by its Maximum Length octet.
        if kind == 65 or len(remain) < 7:
            return True
        remain = remain[8 + (remain[6] + 7) // 8:]
    return False


def _wireshark_error_code(code: 'int') -> 'bool':
    """Whether Wireshark flags an Error Code the RFCs allow: :data:`True` where
    :data:`BGP_WIRESHARK_ERROR_CODES` does not list it, as
    ``dissect_bgp_notification`` knows no subcodes of it."""
    return code not in BGP_WIRESHARK_ERROR_CODES


def _wireshark_helper_mode(extended: 'bool') -> 'bool':
    """Whether Wireshark flags a Graceful Restart capability of no address family,
    which the RFC allows and pcapkit warns of and builds (:issue:`3354`): :data:`True`,
    but not in an OPEN of the extended format, whose parameters it misreads."""
    return not extended


def _wireshark_extended(extended: 'bool', *_: 'Any') -> 'bool':
    """Whether Wireshark flags a parameter or capability breaking a rule:
    :data:`True` in an OPEN of the extended format, as it reads a one-octet
    Parameter Length there too, misreading each parameter, and :data:`False`
    otherwise."""
    return extended


def _wireshark_parameter(extended: 'bool', size: 'int') -> 'bool':
    """Whether Wireshark flags an Optional Parameter of a Type it does not know:
    one not empty, as it never steps past its value and misreads it as further
    parameters, and otherwise as :func:`_wireshark_extended` has it."""
    return bool(size) or _wireshark_extended(extended)


def _as_read(verdict: 'Optional[Verdict]', them: 'bool' = False) -> 'str':
    """What a value the engine set refuses or flags as it reads it is said to be.

    Args:
        verdict: The engine's verdict.
        them: Whether the value is plural.

    Returns:
        ``flagged`` as Wireshark reads it, else ``refused`` as Scapy reads it, or
        read past the message as Wireshark reads it.

    """
    which = 'them' if them else 'it'
    if verdict == 'flag':
        return f'flagged, as Wireshark reads {which}'
    if config.MIMIC == 'scapy':
        return f'refused, as Scapy reads {which}'
    return f'read past the message, as Wireshark reads {which}'


class BGPv4(BGP[Data_BGPv4, Schema_BGPv4],
            schema=Schema_BGPv4, data=Data_BGPv4):
    """This class implements Border Gateway Protocol 4.

    A message is its header, the Marker, Length and Type, then the octets its
    Length leaves (:rfc:`4271#section-4.1`), read by the method
    :attr:`self.__message__ <pcapkit.protocols.application.bgpv4.protocol.BGPv4.__message__>`
    registers for its Type: an OPEN (:rfc:`4271#section-4.2`), of the extended
    Optional Parameters format too (:rfc:`9072#section-2`), an UPDATE
    (:rfc:`4271#section-4.3`), a NOTIFICATION (:rfc:`4271#section-4.5`), a
    KEEPALIVE (:rfc:`4271#section-4.4`) and a ROUTE-REFRESH (:rfc:`2918#section-3`,
    :rfc:`7313#section-3.2`); that of a Type with none is kept as raw octets. The
    capabilities of an OPEN (:rfc:`5492#section-4`) and the path attributes of an
    UPDATE are decoded so, by
    :attr:`self.__capability__ <pcapkit.protocols.application.bgpv4.protocol.BGPv4.__capability__>`
    and :attr:`self.__attribute__ <pcapkit.protocols.application.bgpv4.protocol.BGPv4.__attribute__>`,
    and kept as raw octets where none is registered or the value breaks its
    format. A Length below 19, a message shorter on the wire than its Length or
    than the fixed fields of its Type, an OPEN of a version other than 4, and an
    Optional Parameter, Withdrawn Routes, path attributes or a path attribute
    running past what holds them are refused, as no layout is known past them.
    A message opening its segment that the capture cut short, inside a frame whose
    lengths hold it, is read, the octets past its header kept as captured, zeros
    past the cut, and not by its Type, and rebuilt as captured (:issue:`3842`),
    save an OPEN holding a Version other than 4, refused as a whole one is;
    parsed on its own, one the data ends inside is refused (:issue:`3835`).

    A message breaking one of these format and value rules warns on a parse and
    is refused on a construction, as :ref:`rfc-conformance` has it:

    * a Marker not all ones, and a Type IANA leaves unassigned or reserves
      (:rfc:`4271#section-6.1`);
    * a Length over 4096 of an OPEN, other than 19 of a KEEPALIVE, and over 4096
      of another message where the
      :class:`~pcapkit.protocols.application.bgp.protocol.BGPContext` says the BGP
      Extended Message capability is not in effect (:rfc:`4271#section-6.1`,
      :rfc:`8654#section-4`);
    * in an OPEN, My Autonomous System 0 (:rfc:`7607#section-2`), a Hold Time of
      1 or 2 (:rfc:`4271#section-6.2`), BGP Identifier 0 (:rfc:`6286#section-2.2`),
      and an Optional Parameter other than Capabilities (:rfc:`4271#section-6.2`,
      :rfc:`9072#section-3`), Authentication Information being deprecated
      (:rfc:`4271#appendix-A`);
    * an empty Capabilities parameter and one a capability runs past
      (:rfc:`5492#section-4`), which is kept as raw octets; a capability value
      breaking its format; a Send/Receive outside 1 to 3 (:rfc:`7911#section-4`);
      AS number 0 (:rfc:`7607#section-2`); and reserved bits set in a Graceful
      Restart capability (:rfc:`4724#section-3`);
    * Attribute Flags whose unused bits are set, or whose Optional, Transitive or
      Partial bit conflicts with the Attribute Type Code (:rfc:`4271#section-4.3`,
      :rfc:`7606#section-3`); an attribute value breaking its format
      (:rfc:`7606#section-7`), the MP_REACH_NLRI or MP_UNREACH_NLRI of a malformed
      prefix included; an ORIGIN IANA leaves unassigned (:rfc:`4271#section-6.3`);
      AS number 0 in an AS path or an aggregator (:rfc:`7607#section-2`); a
      confederation segment in an AS4_PATH, and either AS4 attribute where AS
      numbers are of four octets (:rfc:`6793#section-6`); a non-zero Reserved, and
      a second next hop that is no link-local address, in an MP_REACH_NLRI
      (:rfc:`4760#section-3`, :rfc:`2545#section-3`);
    * an attribute appearing twice, and an UPDATE whose NLRI, or MP_REACH_NLRI,
      misses a mandatory attribute (:rfc:`4271#section-6.3`,
      :rfc:`4760#section-3`);
    * Withdrawn Routes or NLRI holding a malformed prefix, which are kept as raw
      octets (:rfc:`7606#section-5.3`);
    * an Error Code IANA leaves unassigned or reserves, and an Error Subcode it
      leaves unassigned or deprecates, in a NOTIFICATION
      (:rfc:`4271#section-4.5`);
    * a ROUTE-REFRESH Message Subtype IANA leaves unassigned or reserves, and
      octets past the SAFI of a BoRR or an EoRR (:rfc:`7313#section-5`).

    Octets past an OPEN's Optional Parameters, which no rule covers, are kept as
    ``remainder``, and warned of on a construction too.

    Under :envvar:`PCAPKIT_MIMIC`, each follows the engine it names, as
    :ref:`mimic-mode-bgpv4` tabulates.

    .. versionadded:: 1.13.0

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Message Type to message method mapping, see :meth:`read` and :meth:`make`.
    #: A :obj:`str` value names the methods ``_read_msg_${name}`` and
    #: ``_make_msg_${name}``; any other value is a ``(parser, constructor)`` pair;
    #: a Type with no entry is read by :meth:`_read_msg_unknown`. An entry is
    #: registered with :meth:`register_message` and
    #: :func:`~pcapkit.foundation.registry.protocols.application.register_bgp_message`.
    __message__ = collections.defaultdict(
        lambda: 'unknown',
        {
            Enum_MessageType.OPEN: 'open',                    # [RFC 4271]
            Enum_MessageType.UPDATE: 'update',                # [RFC 4271]
            Enum_MessageType.NOTIFICATION: 'notification',    # [RFC 4271]
            Enum_MessageType.KEEPALIVE: 'keepalive',          # [RFC 4271]
            Enum_MessageType.ROUTE_REFRESH: 'route_refresh',  # [RFC 2918][RFC 7313]
        },
    )  # type: DefaultDict[Enum_MessageType | int, str | tuple[MessageParser, MessageConstructor]]

    #: Capability Code to capability value method mapping, see :meth:`read` and
    #: :meth:`make`, as :attr:`__message__` is; a code with no entry is read by
    #: :meth:`_read_cap_unknown`. An entry is registered with
    #: :meth:`register_capability` and
    #: :func:`~pcapkit.foundation.registry.protocols.application.register_bgp_capability`.
    __capability__ = collections.defaultdict(
        lambda: 'unknown',
        {
            Enum_Capability.Multiprotocol_Extensions_for_BGP_4: 'multiprotocol',          # [RFC 2858]
            Enum_Capability.Route_Refresh_Capability_for_BGP_4: 'empty',                  # [RFC 2918]
            Enum_Capability.BGP_Extended_Message: 'empty',                                # [RFC 8654]
            Enum_Capability.Graceful_Restart_Capability: 'graceful_restart',              # [RFC 4724]
            Enum_Capability.Support_for_4_octet_AS_number_capability: 'four_octet_as',    # [RFC 6793]
            Enum_Capability.ADD_PATH_Capability: 'add_path',                              # [RFC 7911]
            Enum_Capability.Enhanced_Route_Refresh_Capability: 'empty',                   # [RFC 7313]
        },
    )  # type: DefaultDict[Enum_Capability | int, str | tuple[CapabilityParser, CapabilityConstructor]]

    #: Attribute Type Code to attribute value method mapping, see :meth:`read` and
    #: :meth:`make`, as :attr:`__message__` is; a code with no entry is read by
    #: :meth:`_read_attr_unknown`. An entry is registered with
    #: :meth:`register_attribute` and
    #: :func:`~pcapkit.foundation.registry.protocols.application.register_bgp_attribute`.
    __attribute__ = collections.defaultdict(
        lambda: 'unknown',
        {
            Enum_PathAttribute.ORIGIN: 'origin',                                # [RFC 4271]
            Enum_PathAttribute.AS_PATH: 'as_path',                              # [RFC 4271]
            Enum_PathAttribute.NEXT_HOP: 'next_hop',                            # [RFC 4271]
            Enum_PathAttribute.MULTI_EXIT_DISC: 'integer',                      # [RFC 4271]
            Enum_PathAttribute.LOCAL_PREF: 'integer',                           # [RFC 4271]
            Enum_PathAttribute.ATOMIC_AGGREGATE: 'empty',                       # [RFC 4271]
            Enum_PathAttribute.AGGREGATOR: 'aggregator',                        # [RFC 4271]
            Enum_PathAttribute.COMMUNITIES: 'communities',                      # [RFC 1997]
            Enum_PathAttribute.ORIGINATOR_ID: 'integer',                        # [RFC 4456]
            Enum_PathAttribute.CLUSTER_LIST: 'cluster_list',                    # [RFC 4456]
            Enum_PathAttribute.MP_REACH_NLRI: 'mp_reach_nlri',                  # [RFC 4760]
            Enum_PathAttribute.MP_UNREACH_NLRI: 'mp_unreach_nlri',              # [RFC 4760]
            Enum_PathAttribute.EXTENDED_COMMUNITIES: 'extended_communities',    # [RFC 4360]
            Enum_PathAttribute.AS4_PATH: 'as_path',                             # [RFC 6793]
            Enum_PathAttribute.AS4_AGGREGATOR: 'aggregator',                    # [RFC 6793]
            Enum_PathAttribute.LARGE_COMMUNITY: 'large_communities',            # [RFC 8092]
            Enum_PathAttribute.Only_to_Customer: 'integer',                     # [RFC 9234]
        },
    )  # type: DefaultDict[Enum_PathAttribute | int, str | tuple[AttributeParser, AttributeConstructor]]

    #: Octets of an AS number in the UPDATE being read, as :meth:`_read_bgp_width`
    #: settles them, or built, as :meth:`_make_bgp_width` records them; :obj:`None`
    #: where nothing settles them.
    _asn_length = None  # type: Optional[int]
    #: Whether the prefixes of each ``(AFI, SAFI)`` pair a construction built carry
    #: Path Identifiers; :obj:`None` outside one.
    _add_path = None  # type: Optional[dict[tuple[int, int], bool]]

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Border Gateway Protocol 4"]':
        """Name of current protocol."""
        return 'Border Gateway Protocol 4'

    @property
    def length(self) -> 'int':
        """Header length of current protocol, the whole message."""
        return self._info.length

    @property
    def type(self) -> 'Enum_MessageType':
        """Type of current message."""
        return self._info.type

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["BGP-4"]]':  # type: ignore[override]
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol, narrowed to this member's name, ``BGP-4``, as
            :rfc:`4271` names it.

        """
        return ('BGP-4',)

    def read(self, length: 'Optional[int]' = None, *, chained: 'bool' = False,  # pylint: disable=arguments-differ
             **kwargs: 'Any') -> 'Data_BGPv4':  # pylint: disable=unused-argument
        """Read Border Gateway Protocol.

        Structure of BGP message header [:rfc:`4271`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           +                                                               +
           |                                                               |
           +                                                               +
           |                           Marker                              |
           +                                                               +
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |          Length               |      Type     |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            length: Length of packet data.
            chained: Whether the message follows another in its segment.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the message is one the class docstring refuses; on
                a construction, as the warnings below are.

        Warns:
            ProtocolWarning: On a rebuild as on a parse.

        """
        if length is None:
            length = len(self)
        schema = self.__header__

        # NOTE: A cut message's octets are kept as read, zeros past the cut, as a cut HTTP/2 DATA
        # frame's are (#3842).
        cut = self._check_bgp_header(schema, length, BGPV4_MINIMUM)
        octets = schema.message if cut is None else schema.message[:cut]
        type_ = schema.type

        if schema.marker != BGP_MARKER:
            # NOTE: Wireshark finds no message where the Marker is not all ones, and flags one after
            # another; Scapy takes it for no BGP.
            report(f'{self.alias}: invalid marker: {schema.marker.hex()}',
                   verdict=engine_verdict(_MIMIC_RULES, 'marker', chained))
        if type_.name == 'Unassigned' or type_.name.startswith('Reserved'):
            # NOTE: Wireshark reads Type 6 as a dynamic capability message, and Type 128 as a
            # ROUTE-REFRESH, as far as the capture holds it.
            report(f'{self.alias}: invalid message type: {int(type_)}',
                   verdict=engine_verdict(_MIMIC_RULES, 'type', self, int(type_), schema.length, octets))
        self._check_bgp_length(type_, schema.length)
        if cut is not None:
            self._check_bgp_version(type_, octets, BGP_VERSION)

        bgp = Data_BGPv4(
            marker=schema.marker,
            length=schema.length,
            type=type_,
            message=self._read_bgp_message(type_, octets) if cut is None else schema.message,
        )
        # NOTE: The rest of the segment may open with a further message (#2536).
        return self._decode_next_layer(bgp, -1, length - schema.length)

    def make(self, *,
             marker: 'bytes' = BGP_MARKER,
             total_length: 'Optional[int]' = None,
             type: 'Enum_MessageType | int' = Enum_MessageType.KEEPALIVE,  # pylint: disable=redefined-builtin
             message: 'Optional[bytes | Data_Message | Mapping[str, Any]]' = None,
             payload: 'bytes | ProtocolBase | Schema' = b'',
             **kwargs: 'Any') -> 'Schema_BGPv4':  # pylint: disable=unused-argument
        """Make (construct) packet data.

        Args:
            marker: Marker, of 16 octets.
            total_length: Length field, the header included; the length of the
                message when :data:`None`, which it has to be when given.
            type: Type.
            message: The message past the header: raw octets, or the data model
                of its Type's format or a mapping of its fields, as the methods
                :attr:`__message__` registers for ``type`` take them; omitted
                (:data:`None`), the Type's own default is built, as for ``{}``.
            payload: Octets after the message, e.g. the next one in the segment.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``type``, or a code among the fields, is a name or
                a value its field cannot carry; if ``marker`` is not of 16
                octets; if ``message`` is none of the forms above, or a field of
                it does not fit or is not its own; or if ``total_length`` is not
                the length of the message.
            UnexpectedKeyword: If ``message``, or a mapping nested in it, holds a
                key its builder never reads (:issue:`3572`).

        Note:
            The rules the class docstring lists are not checked here but by
            :meth:`read`, so :meth:`~pcapkit.protocols.protocol.Protocol.from_fields`
            and a call of the class refuse a message breaking them, while a direct
            call of this method or of :meth:`~pcapkit.protocols.protocol.Protocol.pack`,
            which reads nothing back, makes it.

        """
        # NOTE: A construction reads its UPDATE back at the AS number width it records and the
        # Path Identifiers it built, not at those the context gives.
        self._asn_length = None
        self._add_path = {}

        marker = self._make_octets(marker, size=16, name='marker')
        type_ = self._make_index(type, Enum_MessageType, bits=8, name='type')
        body = self._make_bgp_message(type_, message)

        size = BGP_HEADER_LENGTH + len(body)
        if total_length is None:
            total_length = size
        total_length = self._make_uint(total_length, bits=16, name='length')
        if total_length != size:
            raise ProtocolError(f'{self.alias}: length {total_length} is not the {size} octet(s) of the message')

        return Schema_BGPv4(
            marker=marker,
            length=total_length,
            type=type_,
            message=body,
            payload=payload,
        )

    @classmethod
    def register_message(cls, code: 'Enum_MessageType',
                         meth: 'str | tuple[MessageParser, MessageConstructor]') -> 'None':
        """Register a message parser.

        Args:
            code: Message Type.
            meth: Method name, or a ``(parser, constructor)`` pair of callables,
                to parse and construct the message; see :attr:`__message__`.

        Warns:
            RegistryWarning: If a different entry is already registered for
                ``code``; it is overwritten. Handing back the entry already
                stored, or one equal to it, is a silent no-op, so an override
                can be undone.

        """
        incumbent = cls.__message__.get(code)
        if incumbent is not None and incumbent == meth:
            return
        if incumbent is not None:
            warn(f'BGP message {code} already registered, overwriting', RegistryWarning)
        cls.__message__[code] = meth

    @classmethod
    def register_capability(cls, code: 'Enum_Capability',
                            meth: 'str | tuple[CapabilityParser, CapabilityConstructor]') -> 'None':
        """Register a capability value parser.

        Args:
            code: Capability Code.
            meth: Method name, or a ``(parser, constructor)`` pair of callables,
                to parse and construct its value; see :attr:`__capability__`.

        Warns:
            RegistryWarning: If a different entry is already registered for
                ``code``; it is overwritten. Handing back the entry already
                stored, or one equal to it, is a silent no-op, so an override
                can be undone.

        """
        incumbent = cls.__capability__.get(code)
        if incumbent is not None and incumbent == meth:
            return
        if incumbent is not None:
            warn(f'BGP capability {code} already registered, overwriting', RegistryWarning)
        cls.__capability__[code] = meth

    @classmethod
    def register_attribute(cls, code: 'Enum_PathAttribute',
                           meth: 'str | tuple[AttributeParser, AttributeConstructor]') -> 'None':
        """Register a path attribute value parser.

        Args:
            code: Attribute Type Code.
            meth: Method name, or a ``(parser, constructor)`` pair of callables,
                to parse and construct its value; see :attr:`__attribute__`.

        Warns:
            RegistryWarning: If a different entry is already registered for
                ``code``; it is overwritten. Handing back the entry already
                stored, or one equal to it, is a silent no-op, so an override
                can be undone.

        """
        incumbent = cls.__attribute__.get(code)
        if incumbent is not None and incumbent == meth:
            return
        if incumbent is not None:
            warn(f'BGP attribute {code} already registered, overwriting', RegistryWarning)
        cls.__attribute__[code] = meth

    ##########################################################################
    # Utilities.
    ##########################################################################

    def _check_bgp_length(self, type_: 'Enum_MessageType', length: 'int') -> 'None':
        """Check a message's Length against those its Type takes.

        Args:
            type_: Type.
            length: Length.

        Warns:
            ProtocolWarning: On a parse or a rebuild, for a KEEPALIVE whose Length
                is not 19, an OPEN's over 4096, and another message's over 4096
                where the
                :class:`~pcapkit.protocols.application.bgp.protocol.BGPContext`
                says the BGP Extended Message capability is not in effect
                (:rfc:`4271#section-6.1`, :rfc:`8654#section-4`).

        """
        name = self._bgp_name('Type', type_)
        if type_ == Enum_MessageType.KEEPALIVE:
            if length != BGP_HEADER_LENGTH:
                report(f'{self.alias}: {name} invalid length: {length}',
                       verdict=engine_verdict(_MIMIC_RULES, 'flagged'))
        elif type_ == Enum_MessageType.OPEN:
            if length > BGP_MAX_LENGTH:
                report(f'{self.alias}: {name} invalid length: {length}',
                       verdict=engine_verdict(_MIMIC_RULES, 'flagged'))
        elif length > BGP_MAX_LENGTH:
            context = self._get_context(BGPContext)
            if context is not None and context.extended_message is False:
                report(f'{self.alias}: {name} invalid length: {length}, with no BGP Extended Message',
                       verdict=engine_verdict(_MIMIC_RULES, 'rule'))

    def _read_bgp_message(self, type_: 'Enum_MessageType', data: 'bytes') -> 'Data_Message | bytes':
        """Read a message by the method :attr:`__message__` registers for its Type.

        Args:
            type_: Type.
            data: The octets past the header.

        Returns:
            Parsed message.

        Raises:
            ProtocolError: If :attr:`__message__` names a method the class does
                not have, or the message is one the class docstring refuses.

        """
        parser, _ = self._lookup_bgp('message', type_)
        return parser(type_, data)

    def _make_bgp_message(self, type_: 'Enum_MessageType', message: 'Any') -> 'bytes':
        """Make a message by the method :attr:`__message__` registers for its Type.

        Args:
            type_: Type.
            message: Raw octets, or the message's data model or a mapping of its
                fields; :obj:`None` for its default.

        Returns:
            The octets past the header.

        Raises:
            ProtocolError: If ``message`` is none of those, or
                :attr:`__message__` names a method the class does not have.
            UnexpectedKeyword: If ``message`` holds a key its builder never
                reads (:issue:`3572`).

        """
        if message is None:
            message = {}
        if isinstance(message, (bytes, bytearray)):
            return bytes(message)
        name = self._bgp_name('Type', type_)
        if not isinstance(message, Mapping):
            raise ProtocolError(f'{self.alias}: {name} invalid message: {message!r}')
        _, constructor = self._lookup_bgp('message', type_)
        with self._read_fields(message, constructor, name=name) as fields:
            octets = constructor(type_, fields)
        return octets

    def _read_msg_unknown(self, type_: 'Enum_MessageType', data: 'bytes') -> 'bytes':  # pylint: disable=unused-argument
        """Read a message with no format registered: its raw octets.

        Args:
            type_: Type.
            data: The octets past the header.

        Returns:
            ``data`` itself.

        """
        return data

    def _read_msg_open(self, type_: 'Enum_MessageType', data: 'bytes') -> 'Data_Open':  # pylint: disable=unused-argument
        """Read an OPEN message (:rfc:`4271#section-4.2`, :rfc:`9072#section-2`).

        Structure of BGP OPEN message:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |    Version    |     My Autonomous System      |   Hold Time   :
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           :               |                BGP Identifier                 :
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           :               | Opt Parm Len  |   Optional Parameters (var)   :
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            type_: Type.
            data: The octets past the header.

        Returns:
            Parsed message.

        Raises:
            ProtocolError: If the Version is not 4, or the Optional Parameters
                or one of them run past the message.

        Warns:
            ProtocolWarning: On a parse or a rebuild, as the class docstring
                lists.

        """
        version = data[0]
        if version != BGP_VERSION:
            raise ProtocolError(f'{self.alias}: [Type 1] unsupported version: {version}')
        my_as = int.from_bytes(data[1:3], 'big')
        hold_time = int.from_bytes(data[3:5], 'big')
        identifier = int.from_bytes(data[5:9], 'big')
        size = data[9]

        # NOTE: The format is extended where a non-zero Non-Ext OP Len is followed by a
        # Non-Ext OP Type of 255, wherever else that Type stands (RFC 9072, section 2).
        extended = bool(size) and len(data) > 10 and data[10] == BGP_EXTENDED_LENGTH
        if extended:
            if len(data) < 13:
                raise ProtocolError(f'{self.alias}: [Type 1] Extended Opt. Parm. Length past the message')
            ext_length = int.from_bytes(data[11:13], 'big')  # type: Optional[int]
            start, end = 13, 13 + int.from_bytes(data[11:13], 'big')
        else:
            ext_length = None
            start, end = 10, 10 + size
        if end > len(data):
            raise ProtocolError(f'{self.alias}: [Type 1] Optional Parameters of {end - start} octet(s) past the '
                                'message')

        if not my_as:
            report(f'{self.alias}: [Type 1] invalid My Autonomous System: 0',
                   verdict=engine_verdict(_MIMIC_RULES, 'rule'))
        if hold_time in (1, 2):
            report(f'{self.alias}: [Type 1] invalid Hold Time: {hold_time}',
                   verdict=engine_verdict(_MIMIC_RULES, 'rule'))
        if not identifier:
            report(f'{self.alias}: [Type 1] invalid BGP Identifier: 0', verdict=engine_verdict(_MIMIC_RULES, 'rule'))

        open_ = Data_Open(
            version=version,
            my_as=my_as,
            hold_time=hold_time,
            bgp_identifier=identifier,
            parameters_length=size,
            extended_length=ext_length,
            parameters=self._read_bgp_parameters(data[start:end], data[end:], extended),
        )
        if end < len(data):
            report(f'{self.alias}: [Type 1] {len(data) - end} octet(s) past the Optional Parameters', refused=False,
                   verdict=engine_verdict(_MIMIC_RULES, 'rule'))
            open_.__update__([
                ('remainder', data[end:]),
            ])
        return open_

    def _read_msg_update(self, type_: 'Enum_MessageType', data: 'bytes') -> 'Data_Update':  # pylint: disable=unused-argument
        """Read an UPDATE message (:rfc:`4271#section-4.3`).

        Structure of BGP UPDATE message:

        .. code-block:: text

           +-----------------------------------------------------+
           |   Withdrawn Routes Length (2 octets)                |
           +-----------------------------------------------------+
           |   Withdrawn Routes (variable)                       |
           +-----------------------------------------------------+
           |   Total Path Attribute Length (2 octets)            |
           +-----------------------------------------------------+
           |   Path Attributes (variable)                        |
           +-----------------------------------------------------+
           |   Network Layer Reachability Information (variable) |
           +-----------------------------------------------------+

        Args:
            type_: Type.
            data: The octets past the header.

        Returns:
            Parsed message.

        Raises:
            ProtocolError: If the Withdrawn Routes, the path attributes or one of
                them run past what holds them (:rfc:`4271#section-6.3`).

        Warns:
            ProtocolWarning: On a parse or a rebuild, as the class docstring
                lists.

        """
        withdrawn_length = int.from_bytes(data[:2], 'big')
        if 2 + withdrawn_length + 2 > len(data):
            raise ProtocolError(f'{self.alias}: [Type 2] Withdrawn Routes Length {withdrawn_length} past the '
                                'message')
        offset = 2 + withdrawn_length
        attribute_length = int.from_bytes(data[offset:offset + 2], 'big')
        if offset + 2 + attribute_length > len(data):
            raise ProtocolError(f'{self.alias}: [Type 2] Total Path Attribute Length {attribute_length} past the '
                                'message')
        withdrawn = data[2:offset]
        attributes = data[offset + 2:offset + 2 + attribute_length]
        nlri = data[offset + 2 + attribute_length:]

        update = Data_Update(
            withdrawn_routes_length=withdrawn_length,
            withdrawn_routes=self._read_bgp_routes(withdrawn, data[offset:], '[Type 2] Withdrawn Routes',
                                                   detect=True),
            total_path_attribute_length=attribute_length,
            path_attributes=self._read_bgp_attributes(attributes, nlri),
            # NOTE: Wireshark reads the NLRI only after path attributes, and detects Path Identifiers in
            # them only past four octets.
            nlri=self._read_bgp_routes(nlri, b'', '[Type 2] NLRI', detect=len(nlri) > 4, read=attribute_length > 0),
        )
        self._check_bgp_attributes(update.path_attributes, bool(nlri))
        return update

    def _read_msg_notification(self, type_: 'Enum_MessageType', data: 'bytes') -> 'Data_Notification':  # pylint: disable=unused-argument
        """Read a NOTIFICATION message (:rfc:`4271#section-4.5`).

        Structure of BGP NOTIFICATION message:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           | Error code    | Error subcode |   Data (variable)             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            type_: Type.
            data: The octets past the header.

        Returns:
            Parsed message, its Error Subcode the member of the registry of its
            Error Code's subcodes where IANA keeps one.

        Raises:
            ProtocolError: Under :envvar:`PCAPKIT_MIMIC` ``wireshark``, for Data
                Wireshark reads past the message.

        Warns:
            ProtocolWarning: On a parse or a rebuild, as the class docstring
                lists; under :envvar:`PCAPKIT_MIMIC` ``wireshark``, on a
                construction too, for Data Wireshark flags.

        """
        code = Enum_ErrorCode.get(data[0])
        registry = _SUBCODES.get(code)
        subcode = data[1] if registry is None else registry.klass.get(data[1])  # type: int
        if code.name == 'Unassigned' or code.name.startswith('Reserved'):
            report(f'{self.alias}: [Type 3] invalid error code: {int(code)}',
                   verdict=engine_verdict(_MIMIC_RULES, 'flagged'))
        else:
            # NOTE: The RFCs allow the Error Code; Wireshark knows no subcodes of it and flags
            # it, which the mimic owes as a warning (#3359).
            report(f'{self.alias}: [Type 3] unknown error code: {int(code)}, which Wireshark flags', refused=None,
                   verdict=engine_verdict(_MIMIC_RULES, 'error_code', int(code)))
        if registry is not None and (subcode.name == 'Unassigned'  # type: ignore[attr-defined]
                                     or subcode.name.startswith('Deprecated')):  # type: ignore[attr-defined]
            report(f'{self.alias}: [Type 3] invalid error subcode: {int(subcode)}',
                   verdict=engine_verdict(_MIMIC_RULES, 'rule'))
        # NOTE: Wireshark reads the Data of an Unsupported Capability error as capabilities, and
        # that of a Bad Peer AS error as one integer.
        verdict = engine_verdict(_MIMIC_RULES, 'notification',
                                 self, data[0], data[1], data[2:])  # type: Optional[Verdict]
        report(f'{self.alias}: [Type 3] Data {_as_read(verdict)}', refused=None, verdict=verdict)
        return Data_Notification(
            code=code,
            subcode=subcode,
            data=data[2:],
        )

    def _read_msg_keepalive(self, type_: 'Enum_MessageType', data: 'bytes') -> 'bytes':  # pylint: disable=unused-argument
        """Read a KEEPALIVE message (:rfc:`4271#section-4.4`), its header alone.

        Args:
            type_: Type.
            data: The octets past the header, which a well-formed one has none
                of.

        Returns:
            ``data`` itself.

        """
        return data

    def _read_msg_route_refresh(self, type_: 'Enum_MessageType', data: 'bytes') -> 'Data_RouteRefresh':  # pylint: disable=unused-argument
        """Read a ROUTE-REFRESH message (:rfc:`2918#section-3`, :rfc:`7313#section-3.2`).

        Structure of BGP ROUTE-REFRESH message:

        .. code-block:: text

            0       7      15      23      31
           +-------+-------+-------+-------+
           |      AFI      | Subtyp| SAFI  |
           +-------+-------+-------+-------+

        Args:
            type_: Type.
            data: The octets past the header.

        Returns:
            Parsed message.

        Raises:
            ProtocolError: Under :envvar:`PCAPKIT_MIMIC` ``wireshark``, for octets
                past the SAFI Wireshark reads past the message, and ``scapy``, for
                those Scapy fails on.

        Warns:
            ProtocolWarning: On a parse or a rebuild, for a Message Subtype IANA
                leaves unassigned or reserves, and octets past the SAFI of a
                BoRR or an EoRR (:rfc:`7313#section-5`); under
                :envvar:`PCAPKIT_MIMIC` ``wireshark``, on a construction too, for
                those of another that Wireshark flags.

        """
        afi = int.from_bytes(data[:2], 'big')
        subtype = Enum_RouteRefreshSubtype.get(data[2])
        if subtype.name == 'Unassigned' or subtype.name.startswith('Reserved'):
            report(f'{self.alias}: [Type 5] invalid message subtype: {int(subtype)}',
                   verdict=engine_verdict(_MIMIC_RULES, 'rule'))
        rest = data[4:]
        # NOTE: Wireshark reads the octets past the SAFI as ORF entries whatever the subtype,
        # and Scapy as one ORF.
        verdict = engine_verdict(_MIMIC_RULES, 'orfs', rest)  # type: Optional[Verdict]
        name = f'[Type 5] {len(rest)} octet(s) past the SAFI'
        if rest and int(subtype) in (1, 2):
            report(f'{self.alias}: {name} of a {subtype.name}', verdict=verdict)
        else:
            report(f'{self.alias}: {name} {_as_read(verdict, them=True)}', refused=None, verdict=verdict)
        return Data_RouteRefresh(
            afi=Enum_AFI.get(afi),
            subtype=subtype,
            safi=Enum_SAFI.get(data[3]),
            data=rest,
        )

    def _read_cap_unknown(self, code: 'Enum_Capability', data: 'bytes') -> 'bytes':  # pylint: disable=unused-argument
        """Read a capability value with no format registered: its raw octets.

        Args:
            code: Capability Code.
            data: Value.

        Returns:
            ``data`` itself.

        """
        return data

    def _read_cap_multiprotocol(self, code: 'Enum_Capability', data: 'bytes') -> 'Data_MultiprotocolExtensions':
        """Read a Multiprotocol Extensions capability (:rfc:`4760#section-8`).

        Args:
            code: Capability Code.
            data: Value.

        Returns:
            Parsed value.

        Raises:
            ProtocolError: If it is not of four octets.

        """
        self._check_bgp_size(self._bgp_name('Capability', code), data, BGP_CAPABILITY_LENGTH['multiprotocol'])
        return Data_MultiprotocolExtensions(
            afi=Enum_AFI.get(int.from_bytes(data[:2], 'big')),
            reserved=data[2],
            safi=Enum_SAFI.get(data[3]),
        )

    def _read_cap_empty(self, code: 'Enum_Capability', data: 'bytes') -> 'bytes':
        """Read a capability of no value, as the Route Refresh (:rfc:`2918#section-3`),
        the BGP Extended Message (:rfc:`8654#section-3`) and the Enhanced Route Refresh
        (:rfc:`7313#section-3.1`) capabilities are.

        Args:
            code: Capability Code.
            data: Value.

        Returns:
            ``data`` itself, empty.

        Raises:
            ProtocolError: If it is not empty.

        """
        self._check_bgp_size(self._bgp_name('Capability', code), data, BGP_CAPABILITY_LENGTH['empty'])
        return data

    def _read_cap_graceful_restart(self, code: 'Enum_Capability', data: 'bytes') -> 'Data_GracefulRestart':
        """Read a Graceful Restart capability (:rfc:`4724#section-3`).

        Args:
            code: Capability Code.
            data: Value.

        Returns:
            Parsed value.

        Raises:
            ProtocolError: If it is short of the Restart Flags and Restart Time,
                or its address families are not of four octets each.

        """
        self._check_bgp_size(self._bgp_name('Capability', code), data, BGP_CAPABILITY_LENGTH['graceful_restart'])
        return Data_GracefulRestart(
            restart_flags=data[0] >> 4,
            restart_time=int.from_bytes(data[:2], 'big') & 0x0FFF,
            families=tuple(Data_GracefulRestartFamily(
                afi=Enum_AFI.get(int.from_bytes(data[offset:offset + 2], 'big')),
                safi=Enum_SAFI.get(data[offset + 2]),
                flags=data[offset + 3],
            ) for offset in range(2, len(data), 4)),
        )

    def _read_cap_four_octet_as(self, code: 'Enum_Capability', data: 'bytes') -> 'Data_FourOctetAS':
        """Read a Support for 4-octet AS number capability (:rfc:`6793#section-3`).

        Args:
            code: Capability Code.
            data: Value.

        Returns:
            Parsed value.

        Raises:
            ProtocolError: If it is not of four octets.

        """
        self._check_bgp_size(self._bgp_name('Capability', code), data, BGP_CAPABILITY_LENGTH['four_octet_as'])
        return Data_FourOctetAS(
            asn=int.from_bytes(data, 'big'),
        )

    def _read_cap_add_path(self, code: 'Enum_Capability', data: 'bytes') -> 'Data_AddPath':
        """Read an ADD-PATH capability (:rfc:`7911#section-4`).

        Args:
            code: Capability Code.
            data: Value.

        Returns:
            Parsed value.

        Raises:
            ProtocolError: If it holds no address family, or they are not of four
                octets each.

        """
        self._check_bgp_size(self._bgp_name('Capability', code), data, BGP_CAPABILITY_LENGTH['add_path'])
        return Data_AddPath(
            families=tuple(Data_AddPathFamily(
                afi=Enum_AFI.get(int.from_bytes(data[offset:offset + 2], 'big')),
                safi=Enum_SAFI.get(data[offset + 2]),
                send_receive=data[offset + 3],
            ) for offset in range(0, len(data), 4)),
        )

    def _read_attr_unknown(self, code: 'Enum_PathAttribute', data: 'bytes') -> 'bytes':  # pylint: disable=unused-argument
        """Read an attribute value with no format registered: its raw octets.

        Args:
            code: Attribute Type Code.
            data: Value.

        Returns:
            ``data`` itself.

        """
        return data

    def _read_attr_origin(self, code: 'Enum_PathAttribute', data: 'bytes') -> 'Data_Origin':
        """Read an ORIGIN attribute (:rfc:`4271#section-5.1.1`).

        Args:
            code: Attribute Type Code.
            data: Value.

        Returns:
            Parsed value.

        Raises:
            ProtocolError: If it is not of one octet (:rfc:`7606#section-7.1`).

        """
        self._check_bgp_size(self._bgp_name('Attribute', code), data, BGP_ATTRIBUTE_LENGTH['origin'])
        return Data_Origin(
            origin=Enum_Origin.get(data[0]),
        )

    def _read_attr_as_path(self, code: 'Enum_PathAttribute', data: 'bytes') -> 'Data_ASPath | bytes':
        """Read an AS_PATH or an AS4_PATH attribute (:rfc:`4271#section-4.3`, :rfc:`6793#section-3`).

        Args:
            code: Attribute Type Code.
            data: Value.

        Returns:
            Parsed value, at the AS number width :meth:`_read_bgp_width` settles
            for an AS_PATH, else, under :envvar:`PCAPKIT_MIMIC` ``wireshark``, at
            that :func:`_wireshark_as_width` guesses for it where its segments at
            it fill it, and of four octets for an AS4_PATH; ``data`` itself for an
            AS_PATH nothing settles the width of, but an empty one.

        Raises:
            ProtocolError: If its segments do not fill it, or one is of an unknown
                type or holds no AS number (:rfc:`7606#section-7.2`), or an
                AS4_PATH is empty (:rfc:`6793#section-6`); if no width lays out an
                AS_PATH nothing settles the width of.

        """
        name = self._bgp_name('Attribute', code)
        width = 4 if code == Enum_PathAttribute.AS4_PATH else self._asn_length
        if width is None and not data:
            # NOTE: An empty AS_PATH, as iBGP sends (RFC 4271 s5.1.2), needs no width; it takes
            # two, as AS numbers are of four only where both speakers advertise it (RFC 6793 s4).
            width = 2
        elif width is None:
            # NOTE: ``dissect_bgp_path_attr`` has ``heuristic_as2_or_4_from_as_path`` guess for
            # each AS_PATH, not once for an UPDATE.
            width = _wireshark_as_width(data) if config.MIMIC == 'wireshark' else None
            if width is None or _as_path_segments(data, width) is None:
                if _lays_out(data, 2) or _lays_out(data, 4):
                    return data
                raise ProtocolError(f'{self.alias}: {name} invalid AS path: no AS number width lays it out')

        segments = _as_path_segments(data, width)
        if segments is None:
            raise ProtocolError(f'{self.alias}: {name} invalid AS path: {len(data)} octet(s) at {width}-octet '
                                'AS numbers')
        for type_, count, _ in segments:
            if not 1 <= type_ <= 4:
                raise ProtocolError(f'{self.alias}: {name} invalid segment type: {type_}')
            if not count:
                raise ProtocolError(f'{self.alias}: {name} invalid segment length: 0')
        if code == Enum_PathAttribute.AS4_PATH and not segments:
            raise ProtocolError(f'{self.alias}: {name} invalid AS path: empty')
        return Data_ASPath(
            segments=tuple(Data_ASPathSegment(
                type=Enum_ASPathSegment.get(type_),
                length=count,
                asns=asns,
            ) for type_, count, asns in segments),
            asn_length=width,
        )

    def _read_attr_next_hop(self, code: 'Enum_PathAttribute', data: 'bytes') -> 'Data_Address':
        """Read a NEXT_HOP attribute (:rfc:`4271#section-5.1.3`).

        Args:
            code: Attribute Type Code.
            data: Value.

        Returns:
            Parsed value.

        Raises:
            ProtocolError: If it is not of four octets (:rfc:`7606#section-7.3`).

        """
        self._check_bgp_size(self._bgp_name('Attribute', code), data, BGP_ATTRIBUTE_LENGTH['next_hop'])
        return Data_Address(
            address=ipaddress.IPv4Address(data),
        )

    def _read_attr_integer(self, code: 'Enum_PathAttribute', data: 'bytes') -> 'Data_Integer':
        """Read an attribute of a 4-octet unsigned integer.

        Args:
            code: Attribute Type Code.
            data: Value.

        Returns:
            Parsed value.

        Raises:
            ProtocolError: If it is not of four octets (:rfc:`7606#section-7`).

        """
        self._check_bgp_size(self._bgp_name('Attribute', code), data, BGP_ATTRIBUTE_LENGTH['integer'])
        return Data_Integer(
            value=int.from_bytes(data, 'big'),
        )

    def _read_attr_empty(self, code: 'Enum_PathAttribute', data: 'bytes') -> 'bytes':
        """Read an attribute of no value, as an ATOMIC_AGGREGATE (:rfc:`4271#section-5.1.6`).

        Args:
            code: Attribute Type Code.
            data: Value.

        Returns:
            ``data`` itself, empty.

        Raises:
            ProtocolError: If it is not empty (:rfc:`7606#section-7.6`).

        """
        self._check_bgp_size(self._bgp_name('Attribute', code), data, BGP_ATTRIBUTE_LENGTH['empty'])
        return data

    def _read_attr_aggregator(self, code: 'Enum_PathAttribute', data: 'bytes') -> 'Data_Aggregator':
        """Read an AGGREGATOR or an AS4_AGGREGATOR attribute (:rfc:`4271#section-5.1.7`, :rfc:`6793#section-3`).

        Args:
            code: Attribute Type Code.
            data: Value.

        Returns:
            Parsed value, at the AS number width :meth:`_read_bgp_width` settles
            for an AGGREGATOR, or else its own length gives, and of four octets
            for an AS4_AGGREGATOR; under :envvar:`PCAPKIT_MIMIC` ``wireshark``, at
            that its own length gives, and under ``scapy``, of two octets.

        Raises:
            ProtocolError: If it is not of the AS number and four octets
                (:rfc:`7606#section-7.7`, :rfc:`6793#section-6`).

        """
        if code == Enum_PathAttribute.AS4_AGGREGATOR:
            width = 4  # type: Optional[int]
        elif config.MIMIC == 'scapy':
            # NOTE: ``BGPPAAggregator`` reads a ``ShortField``, whatever ``use_2_bytes_asn`` is.
            width = 2
        else:
            # NOTE: ``dissect_bgp_path_attr`` reads an AGGREGATOR by its own length, whatever
            # the ``bgp_asn_len`` preference or the AS_PATH.
            width = None if config.MIMIC == 'wireshark' else self._asn_length
        # NOTE: A width left unsettled is the one its Length gives, of a two- or four-octet AS number.
        self._check_bgp_size(self._bgp_name('Attribute', code), data,
                             ((6, 8), True) if width is None else (width + 4, True))
        if width is None:
            width = len(data) - 4
        return Data_Aggregator(
            asn=int.from_bytes(data[:width], 'big'),
            address=ipaddress.IPv4Address(data[width:]),
            asn_length=width,
        )

    def _read_attr_communities(self, code: 'Enum_PathAttribute', data: 'bytes') -> 'Data_Communities':
        """Read a COMMUNITIES attribute (:rfc:`1997`).

        Args:
            code: Attribute Type Code.
            data: Value.

        Returns:
            Parsed value.

        Raises:
            ProtocolError: If its length is not a non-zero multiple of four
                (:rfc:`7606#section-7.8`).

        """
        self._check_bgp_size(self._bgp_name('Attribute', code), data, BGP_ATTRIBUTE_LENGTH['communities'])
        return Data_Communities(
            communities=tuple(int.from_bytes(data[offset:offset + 4], 'big') for offset in range(0, len(data), 4)),
        )

    def _read_attr_cluster_list(self, code: 'Enum_PathAttribute', data: 'bytes') -> 'Data_ClusterList':
        """Read a CLUSTER_LIST attribute (:rfc:`4456#section-8`).

        Args:
            code: Attribute Type Code.
            data: Value.

        Returns:
            Parsed value.

        Raises:
            ProtocolError: If its length is not a non-zero multiple of four
                (:rfc:`7606#section-7.10`).

        """
        self._check_bgp_size(self._bgp_name('Attribute', code), data, BGP_ATTRIBUTE_LENGTH['cluster_list'])
        return Data_ClusterList(
            cluster_ids=tuple(int.from_bytes(data[offset:offset + 4], 'big') for offset in range(0, len(data), 4)),
        )

    def _read_attr_mp_reach_nlri(self, code: 'Enum_PathAttribute', data: 'bytes') -> 'Data_MPReachNLRI':
        """Read an MP_REACH_NLRI attribute (:rfc:`4760#section-3`).

        Args:
            code: Attribute Type Code.
            data: Value.

        Returns:
            Parsed value, its next hop and NLRI decoded for a family whose NLRI
            are prefixes (:rfc:`2545#section-3`, :rfc:`8950#section-3`), and kept
            as raw octets for another.

        Raises:
            ProtocolError: If it is short of its fixed fields, its next hop runs
                past it or is of a length its family does not take, or a prefix
                of its NLRI is malformed (:rfc:`7606#section-7.11`).

        """
        name = self._bgp_name('Attribute', code)
        self._check_bgp_size(name, data, BGP_ATTRIBUTE_LENGTH['mp_reach_nlri'])
        afi, safi, size = Enum_AFI.get(int.from_bytes(data[:2], 'big')), Enum_SAFI.get(data[2]), data[3]
        if 5 + size > len(data):
            raise ProtocolError(f'{self.alias}: {name} next hop length {size} past the attribute')
        next_hop = data[4:4 + size]  # type: Any
        nlri = data[5 + size:]  # type: Any
        if int(afi) in BGP_PREFIX_FAMILIES and int(safi) in BGP_PREFIX_SAFIS:
            next_hop = self._read_bgp_next_hop(next_hop, afi, name)
            nlri = self._read_bgp_prefixes(nlri, afi, safi, f'{name} NLRI')
        return Data_MPReachNLRI(
            afi=afi,
            safi=safi,
            next_hop_length=size,
            next_hop=next_hop,
            reserved=data[4 + size],
            nlri=nlri,
        )

    def _read_attr_mp_unreach_nlri(self, code: 'Enum_PathAttribute', data: 'bytes') -> 'Data_MPUnreachNLRI':
        """Read an MP_UNREACH_NLRI attribute (:rfc:`4760#section-4`).

        Args:
            code: Attribute Type Code.
            data: Value.

        Returns:
            Parsed value, its withdrawn routes decoded for a family whose NLRI are
            prefixes, and kept as raw octets for another.

        Raises:
            ProtocolError: If it is short of its fixed fields, or one of its
                prefixes is malformed (:rfc:`7606#section-7.12`).

        """
        name = self._bgp_name('Attribute', code)
        self._check_bgp_size(name, data, BGP_ATTRIBUTE_LENGTH['mp_unreach_nlri'])
        afi, safi = Enum_AFI.get(int.from_bytes(data[:2], 'big')), Enum_SAFI.get(data[2])
        routes = data[3:]  # type: Any
        if int(afi) in BGP_PREFIX_FAMILIES and int(safi) in BGP_PREFIX_SAFIS:
            routes = self._read_bgp_prefixes(routes, afi, safi, f'{name} Withdrawn Routes')
        return Data_MPUnreachNLRI(
            afi=afi,
            safi=safi,
            withdrawn_routes=routes,
        )

    def _read_attr_extended_communities(self, code: 'Enum_PathAttribute',
                                        data: 'bytes') -> 'Data_ExtendedCommunities':
        """Read an EXTENDED_COMMUNITIES attribute (:rfc:`4360#section-2`).

        Args:
            code: Attribute Type Code.
            data: Value.

        Returns:
            Parsed value, each community its eight octets.

        Raises:
            ProtocolError: If its length is not a non-zero multiple of eight
                (:rfc:`7606#section-7.14`).

        """
        self._check_bgp_size(self._bgp_name('Attribute', code), data, BGP_ATTRIBUTE_LENGTH['extended_communities'])
        return Data_ExtendedCommunities(
            communities=tuple(data[offset:offset + 8] for offset in range(0, len(data), 8)),
        )

    def _read_attr_large_communities(self, code: 'Enum_PathAttribute', data: 'bytes') -> 'Data_LargeCommunities':
        """Read a LARGE_COMMUNITY attribute (:rfc:`8092#section-3`).

        Args:
            code: Attribute Type Code.
            data: Value.

        Returns:
            Parsed value.

        Raises:
            ProtocolError: If its length is not a non-zero multiple of twelve
                (:rfc:`8092#section-5`).

        """
        self._check_bgp_size(self._bgp_name('Attribute', code), data, BGP_ATTRIBUTE_LENGTH['large_communities'])
        return Data_LargeCommunities(
            communities=tuple(Data_LargeCommunity(
                global_administrator=int.from_bytes(data[offset:offset + 4], 'big'),
                local_data_1=int.from_bytes(data[offset + 4:offset + 8], 'big'),
                local_data_2=int.from_bytes(data[offset + 8:offset + 12], 'big'),
            ) for offset in range(0, len(data), 12)),
        )

    def _make_msg_unknown(self, type_: 'Enum_MessageType', data: 'Mapping[str, Any]') -> 'bytes':
        """Make a message with no format registered.

        Args:
            type_: Type.
            data: Message fields; none can be written.

        Returns:
            Empty message, for no fields.

        Raises:
            ProtocolError: If ``data`` holds a field.

        """
        if data:
            raise ProtocolError(f'{self.alias}: {self._bgp_name("Type", type_)} no constructor; give its octets')
        return b''

    def _make_msg_open(self, type_: 'Enum_MessageType', data: 'Data_Open | Mapping[str, Any]') -> 'bytes':  # pylint: disable=unused-argument
        """Make an OPEN message.

        Args:
            type_: Type.
            data: Message fields, i.e. ``version``, ``my_as``, ``hold_time``,
                ``bgp_identifier``, ``parameters_length``, ``extended_length``,
                ``parameters`` and ``remainder``. The format is extended where
                ``extended_length`` is given, and where neither length is given
                but the parameters do not fit the other.

        Returns:
            The message.

        Raises:
            ProtocolError: If a field does not fit, or a length is not that of
                the parameters; if ``parameters_length`` is 0 in the extended
                format, or the first parameter's Type is 255 in the other.
            UnexpectedKeyword: If a parameter, or a capability in one, holds a
                key its builder never reads (:issue:`3572`).

        """
        version = self._make_uint(data.get('version', BGP_VERSION), bits=8, name='[Type 1] version')
        my_as = self._make_uint(data.get('my_as', 0), bits=16, name='[Type 1] My Autonomous System')
        hold_time = self._make_uint(data.get('hold_time', 0), bits=16, name='[Type 1] Hold Time')
        identifier = self._make_uint(data.get('bgp_identifier', 0), bits=32, name='[Type 1] BGP Identifier')
        size, ext_length = data.get('parameters_length'), data.get('extended_length')

        extended = None if size is None and ext_length is None else ext_length is not None
        octets, extended = self._make_bgp_parameters(data.get('parameters', ()), extended)
        if extended:
            size = self._make_uint(255 if size is None else size, bits=8, name='[Type 1] Non-Ext OP Len')
            if not size:
                raise ProtocolError(f'{self.alias}: [Type 1] Non-Ext OP Len 0 in the extended format')
            ext_length = self._make_uint(len(octets) if ext_length is None else ext_length, bits=16,
                                         name='[Type 1] Extended Opt. Parm. Length')
            if ext_length != len(octets):
                raise ProtocolError(f'{self.alias}: [Type 1] Extended Opt. Parm. Length {ext_length} is not the '
                                    f'{len(octets)} octet(s) of the parameters')
            head = bytes((size, BGP_EXTENDED_LENGTH)) + ext_length.to_bytes(2, 'big')
        else:
            size = self._make_uint(len(octets) if size is None else size, bits=8, name='[Type 1] Opt Parm Len')
            if size != len(octets):
                raise ProtocolError(f'{self.alias}: [Type 1] Opt Parm Len {size} is not the {len(octets)} '
                                    'octet(s) of the parameters')
            head = bytes((size,))
        remainder = self._make_bgp_octets(data.get('remainder', b''), '[Type 1] remainder')
        return (bytes((version,)) + my_as.to_bytes(2, 'big') + hold_time.to_bytes(2, 'big')
                + identifier.to_bytes(4, 'big') + head + octets + remainder)

    def _make_msg_update(self, type_: 'Enum_MessageType', data: 'Data_Update | Mapping[str, Any]') -> 'bytes':  # pylint: disable=unused-argument
        """Make an UPDATE message.

        Args:
            type_: Type.
            data: Message fields, i.e. ``withdrawn_routes_length``,
                ``withdrawn_routes``, ``total_path_attribute_length``,
                ``path_attributes`` and ``nlri``; the lengths are computed when
                not given.

        Returns:
            The message.

        Raises:
            ProtocolError: If a field does not fit, or a length is not that of
                what it counts.
            UnexpectedKeyword: If a path attribute, a prefix, or the fields of a
                value, hold a key its builder never reads (:issue:`3572`).

        """
        withdrawn = self._make_bgp_prefixes(data.get('withdrawn_routes', ()), 1, 1, '[Type 2] Withdrawn Routes')
        attributes = self._make_bgp_attributes(data.get('path_attributes', ()))
        nlri = self._make_bgp_prefixes(data.get('nlri', ()), 1, 1, '[Type 2] NLRI')
        for key, octets, label in (('withdrawn_routes_length', withdrawn, 'Withdrawn Routes Length'),
                                   ('total_path_attribute_length', attributes, 'Total Path Attribute Length')):
            given = data.get(key)
            if given is not None and self._make_uint(given, bits=16, name=f'[Type 2] {label}') != len(octets):
                raise ProtocolError(f'{self.alias}: [Type 2] {label} {given} is not the {len(octets)} octet(s) '
                                    'it counts')
        return (self._make_uint(len(withdrawn), bits=16, name='[Type 2] Withdrawn Routes Length').to_bytes(2, 'big')
                + withdrawn
                + self._make_uint(len(attributes), bits=16,
                                  name='[Type 2] Total Path Attribute Length').to_bytes(2, 'big')
                + attributes + nlri)

    def _make_msg_notification(self, type_: 'Enum_MessageType',  # pylint: disable=unused-argument
                               data: 'Data_Notification | Mapping[str, Any]') -> 'bytes':
        """Make a NOTIFICATION message.

        Args:
            type_: Type.
            data: Message fields, i.e. ``code``, Cease by default, ``subcode``
                and ``data``.

        Returns:
            The message.

        Raises:
            ProtocolError: If a field does not fit.

        """
        code = self._make_index(data.get('code', Enum_ErrorCode.Cease), Enum_ErrorCode, bits=8,
                                name='[Type 3] error code')
        subcode = self._make_uint(data.get('subcode', 0), bits=8, name='[Type 3] error subcode')
        return bytes((int(code), subcode)) + self._make_bgp_octets(data.get('data', b''), '[Type 3] data')

    def _make_msg_keepalive(self, type_: 'Enum_MessageType', data: 'Mapping[str, Any]') -> 'bytes':
        """Make a KEEPALIVE message, its header alone.

        Args:
            type_: Type.
            data: Message fields; none can be written.

        Returns:
            Empty message.

        Raises:
            ProtocolError: If ``data`` holds a field.

        """
        return self._make_msg_unknown(type_, data)

    def _make_msg_route_refresh(self, type_: 'Enum_MessageType',  # pylint: disable=unused-argument
                                data: 'Data_RouteRefresh | Mapping[str, Any]') -> 'bytes':
        """Make a ROUTE-REFRESH message.

        Args:
            type_: Type.
            data: Message fields, i.e. ``afi``, ``subtype``, ``safi`` and
                ``data``, the octets past the SAFI.

        Returns:
            The message.

        Raises:
            ProtocolError: If a field does not fit.

        """
        afi = self._make_index(data.get('afi', 1), Enum_AFI, bits=16, name='[Type 5] AFI')
        subtype = self._make_index(data.get('subtype', 0), Enum_RouteRefreshSubtype, bits=8, name='[Type 5] subtype')
        safi = self._make_index(data.get('safi', 1), Enum_SAFI, bits=8, name='[Type 5] SAFI')
        return (int(afi).to_bytes(2, 'big') + bytes((int(subtype), int(safi)))
                + self._make_bgp_octets(data.get('data', b''), '[Type 5] data'))

    def _make_cap_unknown(self, code: 'Enum_Capability', data: 'Mapping[str, Any]') -> 'bytes':
        """Make a capability value with no format registered.

        Args:
            code: Capability Code.
            data: Value fields; none can be written.

        Returns:
            Empty value, for no fields.

        Raises:
            ProtocolError: If ``data`` holds a field.

        """
        if data:
            raise ProtocolError(f'{self.alias}: {self._bgp_name("Capability", code)} no constructor; give its '
                                'octets')
        return b''

    def _make_cap_multiprotocol(self, code: 'Enum_Capability',
                                data: 'Data_MultiprotocolExtensions | Mapping[str, Any]') -> 'bytes':
        """Make a Multiprotocol Extensions capability.

        Args:
            code: Capability Code.
            data: Value fields, i.e. ``afi``, ``reserved`` and ``safi``.

        Returns:
            Value.

        Raises:
            ProtocolError: If a field does not fit.

        """
        name = self._bgp_name('Capability', code)
        afi = self._make_index(data.get('afi', 1), Enum_AFI, bits=16, name=f'{name} AFI')
        reserved = self._make_uint(data.get('reserved', 0), bits=8, name=f'{name} reserved')
        safi = self._make_index(data.get('safi', 1), Enum_SAFI, bits=8, name=f'{name} SAFI')
        return int(afi).to_bytes(2, 'big') + bytes((reserved, int(safi)))

    def _make_cap_empty(self, code: 'Enum_Capability', data: 'Mapping[str, Any]') -> 'bytes':
        """Make a capability of no value.

        Args:
            code: Capability Code.
            data: Value fields; none can be written.

        Returns:
            Empty value.

        Raises:
            ProtocolError: If ``data`` holds a field.

        """
        return self._make_cap_unknown(code, data)

    def _make_cap_graceful_restart(self, code: 'Enum_Capability',
                                   data: 'Data_GracefulRestart | Mapping[str, Any]') -> 'bytes':
        """Make a Graceful Restart capability.

        Args:
            code: Capability Code.
            data: Value fields, i.e. ``restart_flags``, ``restart_time`` and
                ``families``, each its ``afi``, ``safi`` and ``flags``.

        Returns:
            Value.

        Raises:
            ProtocolError: If a field does not fit.
            UnexpectedKeyword: If a family holds a key the builder never reads
                (:issue:`3572`).

        """
        name = self._bgp_name('Capability', code)
        flags = self._make_uint(data.get('restart_flags', 0), bits=4, name=f'{name} Restart Flags')
        time = self._make_uint(data.get('restart_time', 0), bits=12, name=f'{name} Restart Time')
        out = bytearray(((flags << 12) | time).to_bytes(2, 'big'))
        for family in self._bgp_sequence(data.get('families', ()), f'{name} families', entries=True):
            with self._read_fields(family, self._make_cap_graceful_restart, name=name,
                                   model=Data_GracefulRestartFamily) as fields:
                afi = self._make_index(fields.get('afi', 1), Enum_AFI, bits=16, name=f'{name} AFI')
                safi = self._make_index(fields.get('safi', 1), Enum_SAFI, bits=8, name=f'{name} SAFI')
                bits = self._make_uint(fields.get('flags', 0), bits=8, name=f'{name} flags')
            out += int(afi).to_bytes(2, 'big') + bytes((int(safi), bits))
        return bytes(out)

    def _make_cap_four_octet_as(self, code: 'Enum_Capability', data: 'Data_FourOctetAS | Mapping[str, Any]') -> 'bytes':
        """Make a Support for 4-octet AS number capability.

        Args:
            code: Capability Code.
            data: Value fields, i.e. ``asn``.

        Returns:
            Value.

        Raises:
            ProtocolError: If ``asn`` does not fit.

        """
        name = self._bgp_name('Capability', code)
        return self._make_uint(data.get('asn', 0), bits=32, name=f'{name} AS number').to_bytes(4, 'big')

    def _make_cap_add_path(self, code: 'Enum_Capability', data: 'Data_AddPath | Mapping[str, Any]') -> 'bytes':
        """Make an ADD-PATH capability.

        Args:
            code: Capability Code.
            data: Value fields, i.e. ``families``, each its ``afi``, ``safi`` and
                ``send_receive``.

        Returns:
            Value.

        Raises:
            ProtocolError: If a field does not fit.
            UnexpectedKeyword: If a family holds a key the builder never reads
                (:issue:`3572`).

        """
        name = self._bgp_name('Capability', code)
        out = bytearray()
        for family in self._bgp_sequence(data.get('families', ()), f'{name} families', entries=True):
            with self._read_fields(family, self._make_cap_add_path, name=name, model=Data_AddPathFamily) as fields:
                afi = self._make_index(fields.get('afi', 1), Enum_AFI, bits=16, name=f'{name} AFI')
                safi = self._make_index(fields.get('safi', 1), Enum_SAFI, bits=8, name=f'{name} SAFI')
                send_receive = self._make_uint(fields.get('send_receive', 1), bits=8, name=f'{name} Send/Receive')
            out += int(afi).to_bytes(2, 'big') + bytes((int(safi), send_receive))
        return bytes(out)

    def _make_attr_unknown(self, code: 'Enum_PathAttribute', data: 'Mapping[str, Any]') -> 'bytes':
        """Make an attribute value with no format registered.

        Args:
            code: Attribute Type Code.
            data: Value fields; none can be written.

        Returns:
            Empty value, for no fields.

        Raises:
            ProtocolError: If ``data`` holds a field.

        """
        if data:
            raise ProtocolError(f'{self.alias}: {self._bgp_name("Attribute", code)} no constructor; give its '
                                'octets')
        return b''

    def _make_attr_origin(self, code: 'Enum_PathAttribute', data: 'Data_Origin | Mapping[str, Any]') -> 'bytes':
        """Make an ORIGIN attribute.

        Args:
            code: Attribute Type Code.
            data: Value fields, i.e. ``origin``.

        Returns:
            Value.

        Raises:
            ProtocolError: If ``origin`` is a name, or does not fit.

        """
        name = self._bgp_name('Attribute', code)
        return bytes((int(self._make_index(data.get('origin', Enum_Origin.IGP), Enum_Origin, bits=8,
                                           name=f'{name} origin')),))

    def _make_attr_as_path(self, code: 'Enum_PathAttribute', data: 'Data_ASPath | Mapping[str, Any]') -> 'bytes':
        """Make an AS_PATH or an AS4_PATH attribute.

        Args:
            code: Attribute Type Code.
            data: Value fields, i.e. ``segments``, each its ``type``,
                AS_SEQUENCE by default, ``asns`` and optionally ``length``, and
                ``asn_length``, as :meth:`_make_bgp_width` resolves it for an
                AS_PATH, as its own under :envvar:`PCAPKIT_MIMIC` ``wireshark``
                where no
                :class:`~pcapkit.protocols.application.bgp.protocol.BGPContext`
                gives it, and 4 for an AS4_PATH.

        Returns:
            Value.

        Raises:
            ProtocolError: If an AS number does not fit its width, a segment's
                ``length`` is not its own or it holds over 255, or the width is
                not one :meth:`_make_bgp_width` takes, or not 4 for an AS4_PATH.
            UnexpectedKeyword: If a segment holds a key the builder never reads
                (:issue:`3572`).

        """
        name = self._bgp_name('Attribute', code)
        if code == Enum_PathAttribute.AS4_PATH:
            width = data.get('asn_length', 4)
            if width != 4 or isinstance(width, bool):
                raise ProtocolError(f'{self.alias}: {name} invalid AS number length: {width!r}, not 4')
        else:
            # NOTE: Where no preference sets it, Wireshark guesses the width of each AS_PATH, so
            # each is built at its own, as ``_read_attr_as_path`` reads it.
            width = self._make_bgp_width(data.get('asn_length'), name,
                                         record=config.MIMIC != 'wireshark' or self._bgp_context_width() is not None)

        out = bytearray()
        for segment in self._bgp_sequence(data.get('segments', ()), f'{name} segments', entries=True):
            with self._read_fields(segment, self._make_attr_as_path, name=name, model=Data_ASPathSegment) as fields:
                type_ = self._make_index(fields.get('type', Enum_ASPathSegment.AS_SEQUENCE), Enum_ASPathSegment,
                                         bits=8, name=f'{name} segment type')
                asns = tuple(self._make_uint(asn, bits=8 * width, name=f'{name} AS number')
                             for asn in self._bgp_sequence(fields.get('asns', ()), f'{name} AS numbers'))
                length = fields.get('length')
            if len(asns) > 255:
                raise ProtocolError(f'{self.alias}: {name} {len(asns)} AS numbers in a segment, over 255')
            if length is not None and length != len(asns):
                raise ProtocolError(f'{self.alias}: {name} invalid segment length: {length}, where it holds '
                                    f'{len(asns)}')
            out += bytes((int(type_), len(asns))) + b''.join(asn.to_bytes(width, 'big') for asn in asns)
        return bytes(out)

    def _make_attr_next_hop(self, code: 'Enum_PathAttribute', data: 'Data_Address | Mapping[str, Any]') -> 'bytes':
        """Make a NEXT_HOP attribute.

        Args:
            code: Attribute Type Code.
            data: Value fields, i.e. ``address``.

        Returns:
            Value.

        Raises:
            FieldValueError: If ``address`` is no IPv4 address.

        """
        name = f'{self.alias}: {self._bgp_name("Attribute", code)} address'
        return parse_ip_address(data.get('address', 0), name, version=4).packed

    def _make_attr_integer(self, code: 'Enum_PathAttribute', data: 'Data_Integer | Mapping[str, Any]') -> 'bytes':
        """Make an attribute of a 4-octet unsigned integer.

        Args:
            code: Attribute Type Code.
            data: Value fields, i.e. ``value``.

        Returns:
            Value.

        Raises:
            ProtocolError: If ``value`` does not fit.

        """
        name = self._bgp_name('Attribute', code)
        return self._make_uint(data.get('value', 0), bits=32, name=f'{name} value').to_bytes(4, 'big')

    def _make_attr_empty(self, code: 'Enum_PathAttribute', data: 'Mapping[str, Any]') -> 'bytes':
        """Make an attribute of no value.

        Args:
            code: Attribute Type Code.
            data: Value fields; none can be written.

        Returns:
            Empty value.

        Raises:
            ProtocolError: If ``data`` holds a field.

        """
        return self._make_attr_unknown(code, data)

    def _make_attr_aggregator(self, code: 'Enum_PathAttribute', data: 'Data_Aggregator | Mapping[str, Any]') -> 'bytes':
        """Make an AGGREGATOR or an AS4_AGGREGATOR attribute.

        Args:
            code: Attribute Type Code.
            data: Value fields, i.e. ``asn``, ``address`` and ``asn_length``, as
                :meth:`_make_bgp_width` resolves it for an AGGREGATOR, as its own
                under :envvar:`PCAPKIT_MIMIC` ``wireshark`` and ``scapy``, and 4
                for an AS4_AGGREGATOR.

        Returns:
            Value.

        Raises:
            ProtocolError: If ``asn`` does not fit its width, or the width is not
                one :meth:`_make_bgp_width` takes, or not 4 for an
                AS4_AGGREGATOR.
            FieldValueError: If ``address`` is no IPv4 address.

        """
        name = self._bgp_name('Attribute', code)
        if code == Enum_PathAttribute.AS4_AGGREGATOR:
            width = data.get('asn_length', 4)
            if width != 4 or isinstance(width, bool):
                raise ProtocolError(f'{self.alias}: {name} invalid AS number length: {width!r}, not 4')
        else:
            # NOTE: Wireshark and Scapy read an AGGREGATOR at a width of its own, not the
            # message's, as ``_read_attr_aggregator`` does under them.
            width = self._make_bgp_width(data.get('asn_length'), name,
                                         record=config.MIMIC not in ('wireshark', 'scapy'))
        asn = self._make_uint(data.get('asn', 0), bits=8 * width, name=f'{name} AS number')
        address = parse_ip_address(data.get('address', 0), f'{self.alias}: {name} address', version=4)
        return asn.to_bytes(width, 'big') + address.packed

    def _make_attr_communities(self, code: 'Enum_PathAttribute',
                               data: 'Data_Communities | Mapping[str, Any]') -> 'bytes':
        """Make a COMMUNITIES attribute.

        Args:
            code: Attribute Type Code.
            data: Value fields, i.e. ``communities``.

        Returns:
            Value.

        Raises:
            ProtocolError: If a community does not fit.

        """
        name = self._bgp_name('Attribute', code)
        return b''.join(self._make_uint(value, bits=32, name=f'{name} community').to_bytes(4, 'big')
                        for value in self._bgp_sequence(data.get('communities', ()), f'{name} communities'))

    def _make_attr_cluster_list(self, code: 'Enum_PathAttribute',
                                data: 'Data_ClusterList | Mapping[str, Any]') -> 'bytes':
        """Make a CLUSTER_LIST attribute.

        Args:
            code: Attribute Type Code.
            data: Value fields, i.e. ``cluster_ids``.

        Returns:
            Value.

        Raises:
            ProtocolError: If a CLUSTER_ID does not fit.

        """
        name = self._bgp_name('Attribute', code)
        return b''.join(self._make_uint(value, bits=32, name=f'{name} CLUSTER_ID').to_bytes(4, 'big')
                        for value in self._bgp_sequence(data.get('cluster_ids', ()), f'{name} CLUSTER_IDs'))

    def _make_attr_mp_reach_nlri(self, code: 'Enum_PathAttribute',
                                 data: 'Data_MPReachNLRI | Mapping[str, Any]') -> 'bytes':
        """Make an MP_REACH_NLRI attribute.

        Args:
            code: Attribute Type Code.
            data: Value fields, i.e. ``afi``, ``safi``, ``next_hop_length``,
                computed when not given, ``next_hop``, ``reserved`` and ``nlri``;
                ``next_hop`` and ``nlri`` are raw octets, or for a family whose
                NLRI are prefixes, the addresses, or the one address, and the
                prefixes.

        Returns:
            Value.

        Raises:
            ProtocolError: If a field does not fit, or ``next_hop_length`` is not
                the length of the next hop.
            UnexpectedKeyword: If a prefix holds a key the builder never reads
                (:issue:`3572`).

        """
        name = self._bgp_name('Attribute', code)
        afi = self._make_index(data.get('afi', 1), Enum_AFI, bits=16, name=f'{name} AFI')
        safi = self._make_index(data.get('safi', 1), Enum_SAFI, bits=8, name=f'{name} SAFI')
        prefixes = int(afi) in BGP_PREFIX_FAMILIES and int(safi) in BGP_PREFIX_SAFIS
        if prefixes:
            next_hop = self._make_bgp_next_hop(data.get('next_hop', b''), afi, name)
            nlri = self._make_bgp_prefixes(data.get('nlri', ()), afi, safi, f'{name} NLRI')
        else:
            next_hop = self._make_bgp_octets(data.get('next_hop', b''), f'{name} next hop')
            nlri = self._make_bgp_octets(data.get('nlri', b''), f'{name} NLRI')
        size = data.get('next_hop_length')
        size = self._make_uint(len(next_hop) if size is None else size, bits=8, name=f'{name} next hop length')
        if size != len(next_hop):
            raise ProtocolError(f'{self.alias}: {name} next hop length {size} is not the {len(next_hop)} octet(s) '
                                'of the next hop')
        reserved = self._make_uint(data.get('reserved', 0), bits=8, name=f'{name} reserved')
        return int(afi).to_bytes(2, 'big') + bytes((int(safi), size)) + next_hop + bytes((reserved,)) + nlri

    def _make_attr_mp_unreach_nlri(self, code: 'Enum_PathAttribute',
                                   data: 'Data_MPUnreachNLRI | Mapping[str, Any]') -> 'bytes':
        """Make an MP_UNREACH_NLRI attribute.

        Args:
            code: Attribute Type Code.
            data: Value fields, i.e. ``afi``, ``safi`` and ``withdrawn_routes``,
                raw octets, or the prefixes for a family whose NLRI are.

        Returns:
            Value.

        Raises:
            ProtocolError: If a field does not fit.
            UnexpectedKeyword: If a prefix holds a key the builder never reads
                (:issue:`3572`).

        """
        name = self._bgp_name('Attribute', code)
        afi = self._make_index(data.get('afi', 1), Enum_AFI, bits=16, name=f'{name} AFI')
        safi = self._make_index(data.get('safi', 1), Enum_SAFI, bits=8, name=f'{name} SAFI')
        if int(afi) in BGP_PREFIX_FAMILIES and int(safi) in BGP_PREFIX_SAFIS:
            routes = self._make_bgp_prefixes(data.get('withdrawn_routes', ()), afi, safi,
                                             f'{name} Withdrawn Routes')
        else:
            routes = self._make_bgp_octets(data.get('withdrawn_routes', b''), f'{name} Withdrawn Routes')
        return int(afi).to_bytes(2, 'big') + bytes((int(safi),)) + routes

    def _make_attr_extended_communities(self, code: 'Enum_PathAttribute',
                                        data: 'Data_ExtendedCommunities | Mapping[str, Any]') -> 'bytes':
        """Make an EXTENDED_COMMUNITIES attribute.

        Args:
            code: Attribute Type Code.
            data: Value fields, i.e. ``communities``, each its eight octets.

        Returns:
            Value.

        Raises:
            ProtocolError: If a community is not of eight octets.

        """
        name = self._bgp_name('Attribute', code)
        return b''.join(self._make_octets(value, size=8, name=f'{name} community')
                        for value in self._bgp_sequence(data.get('communities', ()), f'{name} communities'))

    def _make_attr_large_communities(self, code: 'Enum_PathAttribute',
                                     data: 'Data_LargeCommunities | Mapping[str, Any]') -> 'bytes':
        """Make a LARGE_COMMUNITY attribute.

        Args:
            code: Attribute Type Code.
            data: Value fields, i.e. ``communities``, each its
                ``global_administrator``, ``local_data_1`` and ``local_data_2``.

        Returns:
            Value.

        Raises:
            ProtocolError: If a field does not fit.
            UnexpectedKeyword: If a community holds a key the builder never reads
                (:issue:`3572`).

        """
        name = self._bgp_name('Attribute', code)
        out = bytearray()
        for community in self._bgp_sequence(data.get('communities', ()), f'{name} communities', entries=True):
            with self._read_fields(community, self._make_attr_large_communities, name=name,
                                   model=Data_LargeCommunity) as fields:
                for key in ('global_administrator', 'local_data_1', 'local_data_2'):
                    out += self._make_uint(fields.get(key, 0), bits=32, name=f'{name} {key}').to_bytes(4, 'big')
        return bytes(out)

    def _lookup_bgp(self, kind: 'Literal["message", "capability", "attribute"]',
                    code: 'Any') -> 'tuple[Callable[..., Any], Callable[..., Any]]':
        """Look up the parser and constructor of a message, a capability value or an attribute value.

        Args:
            kind: The registry: :attr:`__message__`, :attr:`__capability__` or
                :attr:`__attribute__`.
            code: Type, Capability Code or Attribute Type Code.

        Returns:
            What the registry holds for ``code``, as callables.

        Raises:
            ProtocolError: If the registry names a method the class does not
                have.

        """
        if kind == 'message':
            entry = self._lookup_registry(self.__message__, code)  # type: Any
        elif kind == 'capability':
            entry = self._lookup_registry(self.__capability__, code)
        else:
            entry = self._lookup_registry(self.__attribute__, code)
        if not isinstance(entry, str):
            return entry[0], entry[1]
        if kind == 'message':
            parser, constructor = getattr(self, f'_read_msg_{entry}', None), getattr(self, f'_make_msg_{entry}', None)
        elif kind == 'capability':
            parser, constructor = getattr(self, f'_read_cap_{entry}', None), getattr(self, f'_make_cap_{entry}', None)
        else:
            parser, constructor = getattr(self, f'_read_attr_{entry}', None), getattr(self, f'_make_attr_{entry}', None)
        if parser is None or constructor is None:
            raise ProtocolError(f'{self.alias}: no {kind} methods named {entry!r}')
        return parser, constructor

    def _read_bgp_parameters(self, data: 'bytes', after: 'bytes',
                             extended: 'bool') -> 'tuple[Data_OptionalParameter, ...]':
        """Read the Optional Parameters of an OPEN message.

        Args:
            data: Their octets.
            after: The octets after them, to the end of the message.
            extended: Whether the OPEN is of the extended format, whose Parameter
                Lengths are of two octets (:rfc:`9072#section-2`).

        Returns:
            Parsed parameters.

        Raises:
            ProtocolError: If a parameter runs past ``data``.

        Warns:
            ProtocolWarning: On a parse or a rebuild, for a parameter other than
                Capabilities (:rfc:`4271#section-6.2`, :rfc:`9072#section-3`), and
                as :meth:`_read_bgp_capabilities` warns.

        """
        head = 3 if extended else 2
        # NOTE: Wireshark reads a one-octet Parameter Length in the extended format too, misreading
        # each parameter there, as flagging it; Scapy reads them by the other format, flagging none.
        parameters = []  # type: list[Data_OptionalParameter]
        offset = 0
        while offset < len(data):
            if offset + head > len(data):
                raise ProtocolError(f'{self.alias}: [Type 1] Optional Parameter cut at octet {offset}')
            type_ = Enum_OptionalParameter.get(data[offset])
            size = int.from_bytes(data[offset + 1:offset + head], 'big')
            end = offset + head + size
            if end > len(data):
                raise ProtocolError(f'{self.alias}: [Type 1] {self._bgp_name("Parameter", type_)} length {size} '
                                    'past the Optional Parameters')
            octets = data[offset + head:end]  # type: Any
            if type_ == Enum_OptionalParameter.Capabilities:
                octets = self._read_bgp_capabilities(octets, data[end:] + after, extended)
            elif type_ == Enum_OptionalParameter.Authentication:
                report(f'{self.alias}: [Type 1] deprecated parameter: {int(type_)}',
                       verdict=engine_verdict(_MIMIC_RULES, 'extended', extended))
            else:
                # NOTE: Wireshark never steps past an unknown parameter's value, so it misreads one
                # that is not empty as further parameters, which is taken as flagging it.
                report(f'{self.alias}: [Type 1] unsupported parameter: {int(type_)}',
                       verdict=engine_verdict(_MIMIC_RULES, 'parameter', extended, size))
            parameters.append(Data_OptionalParameter(type=type_, length=size, value=octets))
            offset = end
        return tuple(parameters)

    def _make_bgp_parameters(self, parameters: 'Iterable[Data_OptionalParameter | Mapping[str, Any]]',
                             extended: 'Optional[bool]') -> 'tuple[bytes, bool]':
        """Make the Optional Parameters of an OPEN message.

        Args:
            parameters: Each parameter's ``type``, ``value`` and optionally
                ``length``, as :class:`~pcapkit.protocols.application.bgpv4.data.OptionalParameter`
                holds them; ``value`` is raw octets, or the capabilities of a
                Capabilities parameter.
            extended: Whether the OPEN is of the extended format; :obj:`None` to
                take it where the parameters do not fit the other.

        Returns:
            Their octets, and whether the format is extended.

        Raises:
            ProtocolError: If a parameter is malformed, or its ``length`` is not
                its own or does not fit; or if, in the other format, the first
                parameter's Type is 255, which reads as the extended one.
            UnexpectedKeyword: If a parameter, or a capability in one, holds a
                key its builder never reads (:issue:`3572`).

        """
        built = []  # type: list[tuple[int, Optional[int], bytes, str]]
        for parameter in self._bgp_sequence(parameters, '[Type 1] parameters', entries=True):
            if 'type' not in parameter:
                raise ProtocolError(f'{self.alias}: [Type 1] invalid parameter: {parameter!r}')
            type_ = self._make_index(parameter['type'], Enum_OptionalParameter, bits=8, name='[Type 1] parameter type')
            name = self._bgp_name('Parameter', type_)
            with self._read_fields(parameter, self._make_bgp_parameters, name=name) as fields:
                value, length = fields.get('value', b''), fields.get('length')
            if isinstance(value, (bytes, bytearray)):
                octets = bytes(value)
            elif type_ == Enum_OptionalParameter.Capabilities:
                octets = self._make_bgp_capabilities(value, name)
            else:
                raise ProtocolError(f'{self.alias}: {name} invalid value: {value!r}')
            built.append((int(type_), length, octets, name))

        if extended is None:
            extended = any(len(octets) > 255 for _, _, octets, _ in built) or \
                sum(2 + len(octets) for _, _, octets, _ in built) > 255
        size = 2 if extended else 1
        out = bytearray()
        for code, length, octets, name in built:
            if length is not None and length != len(octets):
                raise ProtocolError(f'{self.alias}: {name} invalid length: {length}, where the value is '
                                    f'{len(octets)} octets')
            if len(octets) >> (8 * size):
                raise ProtocolError(f'{self.alias}: {name} {len(octets)} octets, over {(1 << (8 * size)) - 1}')
            out += bytes((code,)) + len(octets).to_bytes(size, 'big') + octets
        if not extended and built and built[0][0] == BGP_EXTENDED_LENGTH:
            raise ProtocolError(f'{self.alias}: [Type 1] a first parameter of Type 255 reads as the extended '
                                'format')
        return bytes(out), extended

    def _read_bgp_capabilities(self, data: 'bytes', after: 'bytes',
                               extended: 'bool') -> 'tuple[Data_Capability, ...] | bytes':
        """Read the capabilities of a Capabilities parameter (:rfc:`5492#section-4`).

        Args:
            data: The parameter's value.
            after: The octets after it, to the end of the message.
            extended: Whether the OPEN is of the extended format.

        Returns:
            Parsed capabilities; ``data`` itself where a capability runs past it.

        Warns:
            ProtocolWarning: On a parse or a rebuild, for an empty value, one a
                capability runs past, and as :meth:`_read_bgp_capability` warns.

        """
        if not data:
            report(f'{self.alias}: [Type 1] empty Capabilities parameter',
                   verdict=engine_verdict(_MIMIC_RULES, 'extended', extended))
            return ()

        # NOTE: Scapy reads the first capability of a parameter of the other format by its class,
        # which can fail short of its fields, and every other silently.
        room = None if extended else len(data)
        entries = []  # type: list[tuple[Enum_Capability, int, bytes, bytes, Optional[int]]]
        offset = 0
        while offset < len(data):
            end = offset + 2 + data[offset + 1] if offset + 2 <= len(data) else len(data) + 1
            if end > len(data):
                # NOTE: Wireshark reads the capability on past the parameter, throwing only past the
                # message; Scapy reads only a parameter's first, so fails only on that (#3296).
                past = offset + 2 > len(data) + len(after) or end > len(data) + len(after)
                report(f'{self.alias}: [Type 1] capability past the Capabilities parameter at octet {offset}',
                       verdict=engine_verdict(_MIMIC_RULES, 'capability_past', extended, past, data[0], room))
                return data
            entries.append((Enum_Capability.get(data[offset]), data[offset + 1], data[offset + 2:end],
                            data[end:] + after, None if entries else room))
            offset = end
        return tuple(Data_Capability(
            code=code,
            length=size,
            value=self._read_bgp_capability(code, octets, rest, extended, first),
        ) for code, size, octets, rest, first in entries)

    def _make_bgp_capabilities(self, capabilities: 'Iterable[Data_Capability | Mapping[str, Any]]',
                               name: 'str') -> 'bytes':
        """Make the capabilities of a Capabilities parameter.

        Args:
            capabilities: Each capability's ``code``, ``value`` and optionally
                ``length``, as :class:`~pcapkit.protocols.application.bgpv4.data.Capability`
                holds them.
            name: The parameter, as messages name it.

        Returns:
            The parameter's value.

        Raises:
            ProtocolError: If a capability is malformed, longer than 255 octets,
                or its ``length`` is not its own.
            UnexpectedKeyword: If a capability, or the fields of its value, hold
                a key its builder never reads (:issue:`3572`).

        """
        out = bytearray()
        for capability in self._bgp_sequence(capabilities, f'{name} capabilities', entries=True):
            if 'code' not in capability:
                raise ProtocolError(f'{self.alias}: {name} invalid capability: {capability!r}')
            code = self._make_index(capability['code'], Enum_Capability, bits=8, name=f'{name} capability code')
            label = self._bgp_name('Capability', code)
            with self._read_fields(capability, self._make_bgp_capabilities, name=label) as fields:
                value, length = fields.get('value', b''), fields.get('length')
            body = self._make_bgp_value('capability', code, value, label)
            if len(body) > 255:
                raise ProtocolError(f'{self.alias}: {label} {len(body)} octets, over 255')
            if length is not None and length != len(body):
                raise ProtocolError(f'{self.alias}: {label} invalid length: {length}, where the value is '
                                    f'{len(body)} octets')
            out += bytes((int(code), len(body))) + body
        return bytes(out)

    def _read_bgp_capability(self, code: 'Enum_Capability', data: 'bytes', rest: 'bytes',
                             extended: 'bool', room: 'Optional[int]') -> 'Data_CapabilityValue | bytes':
        """Read a capability value by the method :attr:`__capability__` registers for its code.

        Args:
            code: Capability Code.
            data: Value.
            rest: The octets after it, to the end of the message.
            extended: Whether the OPEN is of the extended format.
            room: The octets of the Capabilities parameter, which Scapy reads
                its first capability by the class of, as
                :meth:`_read_bgp_capabilities` gives them; :obj:`None` for
                another, or in an OPEN of the extended format.

        Returns:
            Parsed value; ``data`` itself where it breaks its format.

        Raises:
            ProtocolError: If :attr:`__capability__` names a method the class does
                not have.

        Warns:
            ProtocolWarning: On a parse or a rebuild, for a value breaking its
                format, and as :meth:`_check_bgp_capability` warns.

        """
        parser, _ = self._lookup_bgp('capability', code)
        try:
            with CaughtByCaller(ProtocolError):
                value = parser(code, data)
        except ProtocolError as exc:
            report(str(exc), verdict=engine_verdict(_MIMIC_RULES, 'capability', self, data, rest, extended, code,
                                                    room))
            return data
        self._check_bgp_capability(code, value, extended, room)
        return value

    def _mimic_bgp_capability(self, code: 'Enum_Capability', data: 'bytes', rest: 'bytes') -> 'Verdict':
        """What Wireshark does with a capability value breaking its format.

        Args:
            code: Capability Code.
            data: Value.
            rest: The octets after it, to the end of the message.

        Returns:
            ``'refuse'`` where ``dissect_bgp_capability_item`` reads a Graceful
            Restart capability's last address family past the message, which
            throws; ``'flag'`` where it flags the length, as of a Graceful
            Restart capability short of an address family but for one of the
            Restart Flags and Time alone, of an ADD-PATH capability not a multiple
            of four, or of one :data:`~pcapkit.protocols.application.bgpv4.const.BGP_WIRESHARK_CAPABILITY_FIXED`
            fixes, or where it reads past the value within the message;
            ``'accept'`` otherwise.

        """
        value = int(code)
        if value == Enum_Capability.Graceful_Restart_Capability:
            if len(data) < 6 and len(data) != 2:
                return 'flag'
            return 'refuse' if 2 + -(-(len(data) - 2) // 4) * 4 > len(data) + len(rest) else 'flag'
        if value == Enum_Capability.ADD_PATH_Capability:
            return 'flag' if len(data) % 4 else 'accept'
        if value in BGP_WIRESHARK_CAPABILITY_FIXED and len(data) != BGP_WIRESHARK_CAPABILITY_FIXED[value]:
            return 'flag'
        return 'accept'

    def _mimic_bgp_notification(self, code: 'int', subcode: 'int', data: 'bytes') -> 'Verdict':
        """What Wireshark does with the Data of a NOTIFICATION message.

        Args:
            code: Error Code.
            subcode: Error Subcode.
            data: Data.

        Returns:
            As :meth:`_mimic_bgp_items` works out the capabilities
            ``dissect_bgp_notification`` reads the Data of an Unsupported
            Capability error as; ``'flag'`` where that of a Bad Peer AS error,
            read as one integer, is over four octets, which is flagged;
            ``'accept'`` otherwise.

        """
        if (code, subcode) == (2, 2):
            return 'flag' if len(data) > 4 else 'accept'
        if (code, subcode) == (2, 7):
            return self._mimic_bgp_items(data, 2)
        return 'accept'

    def _mimic_bgp_items(self, data: 'bytes', head: 'int') -> 'Verdict':
        """What Wireshark does with capabilities it reads to the end of a message other than an OPEN.

        Args:
            data: Their octets.
            head: Octets ahead of each value: two, or three where an action
                follows the Capability Length.

        Returns:
            ``'refuse'`` where ``dissect_bgp_capability_item`` reads one past the
            message, which throws; ``'flag'`` where it flags one, as
            :meth:`_mimic_bgp_capability` has it, a Graceful Restart capability
            of no address family included; ``'accept'`` otherwise.

        """
        verdict = 'accept'  # type: Verdict
        offset = 0
        while offset < len(data):
            end = offset + head + data[offset + 1] if offset + head <= len(data) else len(data) + 1
            if end > len(data):
                return 'refuse'
            code = Enum_Capability.get(data[offset])
            parser, _ = self._lookup_bgp('capability', code)
            try:
                with CaughtByCaller(ProtocolError):
                    value = parser(code, data[offset + head:end])
            except ProtocolError:
                result = self._mimic_bgp_capability(code, data[offset + head:end], data[end:])
                if result == 'refuse':
                    return result
                if result == 'flag':
                    verdict = result
            else:
                if isinstance(value, Data_GracefulRestart) and not value.families:
                    verdict = 'flag'
            offset = end
        return verdict

    def _check_bgp_capability(self, code: 'Enum_Capability', value: 'Data_CapabilityValue | bytes',
                              extended: 'bool', room: 'Optional[int]') -> 'None':
        """Check a capability value against the rules of its format.

        Args:
            code: Capability Code.
            value: Parsed value.
            extended: Whether the OPEN is of the extended format.
            room: As :meth:`_read_bgp_capability` takes it.

        Warns:
            ProtocolWarning: On a parse or a rebuild, for a Send/Receive outside 1
                to 3 (:rfc:`7911#section-4`), AS number 0 (:rfc:`7607#section-2`),
                and reserved bits set in a Graceful Restart capability
                (:rfc:`4724#section-3`).

        """
        name = self._bgp_name('Capability', code)
        verdict = engine_verdict(_MIMIC_RULES, 'capability_rule', extended, int(code), room)  # type: Optional[Verdict]
        if isinstance(value, Data_AddPath):
            for family in value.families:
                if not 1 <= family.send_receive <= 3:
                    report(f'{self.alias}: {name} invalid Send/Receive: {family.send_receive}', verdict=verdict)
        elif isinstance(value, Data_FourOctetAS):
            if not value.asn:
                report(f'{self.alias}: {name} invalid AS number: 0', verdict=verdict)
        elif isinstance(value, Data_GracefulRestart):
            if value.restart_flags & 0x3:
                report(f'{self.alias}: {name} invalid Restart Flags: {value.restart_flags:#x}', verdict=verdict)
            for entry in value.families:
                if entry.flags & 0x7F:
                    report(f'{self.alias}: {name} invalid flags for address family: {entry.flags:#04x}',
                           verdict=verdict)
            if not value.families:
                # NOTE: The RFC allows a capability of no address family; Wireshark flags it,
                # which the mimic owes as a warning (#3359).
                report(f'{self.alias}: {name} supported in Helper mode only, which Wireshark flags', refused=None,
                       verdict=engine_verdict(_MIMIC_RULES, 'helper_mode', extended))

    def _read_bgp_attributes(self, data: 'bytes', after: 'bytes') -> 'tuple[Data_PathAttribute, ...]':
        """Read the path attributes of an UPDATE message.

        Args:
            data: Their octets.
            after: The octets after them, its NLRI.

        Returns:
            Parsed attributes.

        Raises:
            ProtocolError: If an attribute runs past ``data``
                (:rfc:`4271#section-6.3`).

        Warns:
            ProtocolWarning: On a parse or a rebuild, as :meth:`_check_bgp_flags`
                and :meth:`_read_bgp_attribute` warn.

        """
        entries = []  # type: list[tuple[int, Enum_PathAttribute, int, bytes, bytes]]
        offset = 0
        while offset < len(data):
            head = 4 if len(data) > offset and data[offset] & BGP_FLAG_EXTENDED_LENGTH else 3
            if offset + head > len(data):
                raise ProtocolError(f'{self.alias}: [Type 2] path attribute cut at octet {offset}')
            code = Enum_PathAttribute.get(data[offset + 1])
            size = int.from_bytes(data[offset + 2:offset + head], 'big')
            end = offset + head + size
            if end > len(data):
                raise ProtocolError(f'{self.alias}: {self._bgp_name("Attribute", code)} length {size} past the path '
                                    'attributes')
            entries.append((data[offset], code, size, data[offset + head:end], data[end:] + after))
            offset = end

        self._asn_length = self._read_bgp_width(entries)
        attributes = []  # type: list[Data_PathAttribute]
        for flags, code, size, octets, rest in entries:
            self._check_bgp_flags(code, flags)
            attributes.append(Data_PathAttribute(
                optional=bool(flags & BGP_FLAG_OPTIONAL),
                transitive=bool(flags & BGP_FLAG_TRANSITIVE),
                partial=bool(flags & BGP_FLAG_PARTIAL),
                extended_length=bool(flags & BGP_FLAG_EXTENDED_LENGTH),
                unused=flags & BGP_FLAG_UNUSED,
                type=code,
                length=size,
                value=self._read_bgp_attribute(code, octets, rest),
            ))
        return tuple(attributes)

    def _make_bgp_attributes(self, attributes: 'Iterable[Data_PathAttribute | Mapping[str, Any]]') -> 'bytes':
        """Make the path attributes of an UPDATE message.

        Args:
            attributes: Each attribute's ``type``, ``value`` and optionally
                ``length``, ``optional``, ``transitive``, ``partial``,
                ``extended_length`` and ``unused``, as
                :class:`~pcapkit.protocols.application.bgpv4.data.PathAttribute`
                holds them. The flags default to the category of the Type Code,
                well-known, optional transitive or optional non-transitive, and to
                an optional transitive attribute for another; Extended Length to
                a value over 255 octets.

        Returns:
            Their octets.

        Raises:
            ProtocolError: If an attribute is malformed, longer than 255 octets
                with its Extended Length bit clear or than 65535, or its
                ``length`` is not its own.
            UnexpectedKeyword: If an attribute, or the fields of its value, hold
                a key its builder never reads (:issue:`3572`).

        """
        out = bytearray()
        for attribute in self._bgp_sequence(attributes, '[Type 2] path attributes', entries=True):
            if 'type' not in attribute:
                raise ProtocolError(f'{self.alias}: [Type 2] invalid path attribute: {attribute!r}')
            code = self._make_index(attribute['type'], Enum_PathAttribute, bits=8, name='[Type 2] attribute type')
            name = self._bgp_name('Attribute', code)
            with self._read_fields(attribute, self._make_bgp_attributes, name=name) as fields:
                value, length = fields.get('value', b''), fields.get('length')
                given = [fields.get(key) for key in ('optional', 'transitive', 'partial', 'extended_length')]
                unused = self._make_uint(fields.get('unused', 0), bits=4, name=f'{name} unused flags')
            body = self._make_bgp_value('attribute', code, value, name)

            category = int(code)
            defaults = (category not in BGP_WELL_KNOWN, category not in BGP_OPTIONAL_NON_TRANSITIVE, False,
                        len(body) > 255)
            optional, transitive, partial, extended = (
                default if flag is None else bool(self._make_uint(flag, bits=1, name=f'{name} {key} flag'))
                for flag, default, key in zip(given, defaults, ('optional', 'transitive', 'partial', 'extended'))
            )
            if len(body) > (0xFFFF if extended else 0xFF):
                raise ProtocolError(f'{self.alias}: {name} {len(body)} octets, over {0xFFFF if extended else 0xFF}')
            if length is not None and length != len(body):
                raise ProtocolError(f'{self.alias}: {name} invalid length: {length}, where the value is '
                                    f'{len(body)} octets')
            flags = ((BGP_FLAG_OPTIONAL if optional else 0) | (BGP_FLAG_TRANSITIVE if transitive else 0)
                     | (BGP_FLAG_PARTIAL if partial else 0) | (BGP_FLAG_EXTENDED_LENGTH if extended else 0) | unused)
            out += bytes((flags, int(code))) + len(body).to_bytes(2 if extended else 1, 'big') + body
        return bytes(out)

    def _read_bgp_width(self, entries: 'list[tuple[int, Enum_PathAttribute, int, bytes, bytes]]') -> 'Optional[int]':
        """Settle the octets of an AS number in an UPDATE message (:rfc:`6793#section-4`).

        Args:
            entries: Each path attribute's flags, Type Code, length, value and the
                octets after it.

        Returns:
            Those a construction built at; those the
            :class:`~pcapkit.protocols.application.bgp.protocol.BGPContext` gives;
            else :obj:`None` under :envvar:`PCAPKIT_MIMIC` ``wireshark``, as
            :meth:`_read_attr_as_path` takes those Wireshark guesses for each
            AS_PATH, and two under ``scapy``; else the one width that alone lays
            out the first AS_PATH, or where both do, that of the first AGGREGATOR
            of six or eight octets; :obj:`None` where none of these settles them.

        """
        if self._asn_length is not None:
            return self._asn_length
        width = self._bgp_context_width()
        if width is not None or config.MIMIC == 'wireshark':
            return width
        if config.MIMIC == 'scapy':
            return 2

        widths = [2, 4]
        path = next((octets for _, code, _, octets, _ in entries if code == Enum_PathAttribute.AS_PATH), None)
        if path is not None:
            widths = [width for width in widths if _lays_out(path, width)]
        if len(widths) == 2:
            aggregator = next((octets for _, code, _, octets, _ in entries
                               if code == Enum_PathAttribute.AGGREGATOR and len(octets) in (6, 8)), None)
            if aggregator is not None:
                widths = [len(aggregator) - 4]
        return widths[0] if len(widths) == 1 else None

    def _make_bgp_width(self, width: 'Any', name: 'str', *, record: 'bool' = True) -> 'int':
        """Resolve and record the octets of an AS number an AS_PATH or an AGGREGATOR is built at.

        Args:
            width: The ``asn_length`` given; :obj:`None` for that another
                attribute of the message was built at, else those the
                :class:`~pcapkit.protocols.application.bgp.protocol.BGPContext`
                gives, else 2.
            name: The attribute, as messages name it.
            record: Whether the width is that of the message, checked against
                and recorded for its other attributes, rather than its own.

        Returns:
            The width.

        Raises:
            ProtocolError: If it is neither 2 nor 4, or, where it is recorded,
                not that another attribute of the message was built at.

        """
        if width is None:
            width = self._asn_length
        if width is None:
            width = self._bgp_context_width() or 2
        if isinstance(width, bool) or not isinstance(width, int) or width not in (2, 4):
            raise ProtocolError(f'{self.alias}: {name} invalid AS number length: {width!r}')
        if not record:
            return int(width)
        if self._asn_length is not None and width != self._asn_length:
            raise ProtocolError(f'{self.alias}: {name} AS numbers of {width} octets, not the {self._asn_length} '
                                'of the message')
        self._asn_length = int(width)
        return self._asn_length

    def _bgp_context_width(self) -> 'Optional[int]':
        """The octets of an AS number the context gives (:rfc:`6793#section-4`).

        Returns:
            Four or two, as the
            :class:`~pcapkit.protocols.application.bgp.protocol.BGPContext` says AS
            numbers are of four octets or not; :obj:`None` where there is no context,
            or it does not know.

        """
        context = self._get_context(BGPContext)
        if context is None or context.four_octet_as is None:
            return None
        return 4 if context.four_octet_as else 2

    def _check_bgp_flags(self, code: 'Enum_PathAttribute', flags: 'int') -> 'None':
        """Check an attribute's flags against its Type Code (:rfc:`4271#section-4.3`).

        Args:
            code: Attribute Type Code.
            flags: Attribute Flags.

        Warns:
            ProtocolWarning: On a parse or a rebuild, if the unused bits are set,
                or the Partial bit is of an attribute not optional transitive, or
                the Optional and Transitive bits are not those of the category of
                a known Type Code, or the Optional bit is clear for another
                (:rfc:`4271#section-6.3`, :rfc:`7606#section-3`).

        """
        optional, transitive = bool(flags & BGP_FLAG_OPTIONAL), bool(flags & BGP_FLAG_TRANSITIVE)
        value = int(code)
        if value in BGP_WELL_KNOWN:
            expected = (False, True)  # type: Optional[tuple[bool, bool]]
        elif value in BGP_OPTIONAL_TRANSITIVE:
            expected = (True, True)
        elif value in BGP_OPTIONAL_NON_TRANSITIVE:
            expected = (True, False)
        else:
            expected = None
        if (flags & BGP_FLAG_UNUSED or (flags & BGP_FLAG_PARTIAL and not (optional and transitive))
                or (optional, transitive) != (expected or (True, transitive))):
            report(f'{self.alias}: {self._bgp_name("Attribute", code)} invalid attribute flags: {flags:#04x}',
                   verdict=engine_verdict(_MIMIC_RULES, 'rule'))

    def _read_bgp_attribute(self, code: 'Enum_PathAttribute', data: 'bytes',
                            rest: 'bytes') -> 'Data_AttributeValue | bytes':
        """Read an attribute value by the method :attr:`__attribute__` registers for its code.

        Args:
            code: Attribute Type Code.
            data: Value.
            rest: The octets after it, to the end of the message.

        Returns:
            Parsed value; ``data`` itself where it breaks its format.

        Raises:
            ProtocolError: If :attr:`__attribute__` names a method the class does
                not have.

        Warns:
            ProtocolWarning: On a parse or a rebuild, for a value breaking its
                format, and as :meth:`_check_bgp_attribute` warns.

        """
        parser, _ = self._lookup_bgp('attribute', code)
        try:
            with CaughtByCaller(ProtocolError):
                value = parser(code, data)
        except ProtocolError as exc:
            report(str(exc), verdict=engine_verdict(_MIMIC_RULES, 'attribute', self, code, data, rest))
            return data
        self._check_bgp_attribute(code, value, data, rest)
        return value

    def _mimic_bgp_attribute(self, code: 'Enum_PathAttribute', data: 'bytes', rest: 'bytes') -> 'Verdict':
        """What Wireshark does with an attribute value.

        Args:
            code: Attribute Type Code.
            data: Value.
            rest: The octets after it, to the end of the message.

        Returns:
            As :func:`_wireshark_as_path`, :func:`_wireshark_mp_reach` or
            :func:`_wireshark_mp_unreach` work it out for the attributes they
            read, an AS_PATH at the width the
            :class:`~pcapkit.protocols.application.bgp.protocol.BGPContext` gives, as
            the ``bgp_asn_len`` preference sets it; else ``'flag'`` where
            ``dissect_bgp_path_attr`` flags a length
            :data:`~pcapkit.protocols.application.bgpv4.const.BGP_WIRESHARK_ATTRIBUTE_FIXED`
            or :data:`~pcapkit.protocols.application.bgpv4.const.BGP_WIRESHARK_ATTRIBUTE_ITEM`
            does not take, and ``'accept'`` otherwise.

        """
        value = int(code)
        if value == Enum_PathAttribute.AS4_PATH:
            return _wireshark_as_path(data, rest, 4)
        if value == Enum_PathAttribute.AS_PATH:
            return _wireshark_as_path(data, rest, self._bgp_context_width())
        if value == Enum_PathAttribute.MP_REACH_NLRI:
            return _wireshark_mp_reach(data, rest)
        if value == Enum_PathAttribute.MP_UNREACH_NLRI:
            return _wireshark_mp_unreach(data, rest)
        if value in BGP_WIRESHARK_ATTRIBUTE_FIXED:
            return 'accept' if len(data) in BGP_WIRESHARK_ATTRIBUTE_FIXED[value] else 'flag'
        if value in BGP_WIRESHARK_ATTRIBUTE_ITEM:
            return 'flag' if len(data) % BGP_WIRESHARK_ATTRIBUTE_ITEM[value] else 'accept'
        return 'accept'

    def _check_bgp_attribute(self, code: 'Enum_PathAttribute', value: 'Data_AttributeValue | bytes',
                             data: 'bytes', rest: 'bytes') -> 'None':
        """Check an attribute value against the rules of its format.

        Args:
            code: Attribute Type Code.
            value: Parsed value.
            data: Its octets.
            rest: The octets after it, to the end of the message.

        Raises:
            ProtocolError: Under :envvar:`PCAPKIT_MIMIC` ``wireshark``, where
                Wireshark reads the value past the message, and ``scapy``, where
                Scapy fails on it.

        Warns:
            ProtocolWarning: On a parse or a rebuild, for an ORIGIN IANA leaves
                unassigned (:rfc:`4271#section-6.3`), AS number 0 in an AS path or
                an aggregator (:rfc:`7607#section-2`), a confederation segment in
                an AS4_PATH (:rfc:`6793#section-6`), and a non-zero Reserved or a
                second next hop that is no link-local address in an MP_REACH_NLRI
                (:rfc:`4760#section-3`, :rfc:`2545#section-3`).

        """
        name = self._bgp_name('Attribute', code)
        messages = []  # type: list[str]
        if isinstance(value, Data_Origin):
            if value.origin.name == 'Unassigned':
                messages.append(f'{self.alias}: {name} invalid origin: {int(value.origin)}')
        elif isinstance(value, Data_ASPath):
            if code == Enum_PathAttribute.AS4_PATH and any(int(segment.type) in (3, 4) for segment in value.segments):
                messages.append(f'{self.alias}: {name} confederation segment in an AS4_PATH')
            if any(not asn for segment in value.segments for asn in segment.asns):
                messages.append(f'{self.alias}: {name} invalid AS number: 0')
        elif isinstance(value, Data_Aggregator):
            if not value.asn:
                messages.append(f'{self.alias}: {name} invalid AS number: 0')
        elif isinstance(value, Data_MPReachNLRI):
            if value.reserved:
                messages.append(f'{self.alias}: {name} invalid reserved: {value.reserved}')
            if isinstance(value.next_hop, tuple) and len(value.next_hop) == 2 and \
                    not value.next_hop[1].is_link_local:
                messages.append(f'{self.alias}: {name} next hop {value.next_hop[1]} is no link-local address')

        # NOTE: Where the engine flags or refuses a value it reads, its rules are as unset or refused
        # there (#3316, #3296); a value only Wireshark flags warns, and is built (#3359).
        verdict = engine_verdict(_MIMIC_RULES, 'attribute', self, code, data, rest)  # type: Optional[Verdict]
        for message in messages:
            report(message, verdict=verdict)
        if not messages:
            report(f'{self.alias}: {name} {_as_read(verdict)}', refused=None, verdict=verdict)

    def _check_bgp_attributes(self, attributes: 'tuple[Data_PathAttribute, ...]', nlri: 'bool') -> 'None':
        """Check the path attributes of an UPDATE message as a whole.

        Args:
            attributes: Parsed attributes.
            nlri: Whether the message carries NLRI.

        Warns:
            ProtocolWarning: On a parse or a rebuild, once for each attribute
                appearing more than once and for each mandatory attribute missing
                where there is NLRI, or an MP_REACH_NLRI (:rfc:`4271#section-6.3`,
                :rfc:`4760#section-3`), and for an AS4_PATH or AS4_AGGREGATOR where
                AS numbers are of four octets (:rfc:`6793#section-6`).

        """
        verdict = engine_verdict(_MIMIC_RULES, 'rule')  # type: Optional[Verdict]
        seen, warned = set(), set()  # type: set[int], set[int]
        for attribute in attributes:
            code = int(attribute.type)
            if code in seen and code not in warned:
                warned.add(code)
                report(f'{self.alias}: {self._bgp_name("Attribute", code)} appears more than once',
                       verdict=verdict)
            seen.add(code)

        required = set()  # type: set[int]
        if nlri:
            required.update((Enum_PathAttribute.ORIGIN, Enum_PathAttribute.AS_PATH, Enum_PathAttribute.NEXT_HOP))
        if Enum_PathAttribute.MP_REACH_NLRI in seen:
            required.update((Enum_PathAttribute.ORIGIN, Enum_PathAttribute.AS_PATH))
        for code in sorted(required - seen):
            report(f'{self.alias}: [Type 2] missing well-known attribute: {int(code)}', verdict=verdict)
        if self._asn_length == 4:
            for code in (Enum_PathAttribute.AS4_PATH, Enum_PathAttribute.AS4_AGGREGATOR):
                if code in seen:
                    report(f'{self.alias}: {self._bgp_name("Attribute", code)} carried where AS numbers are '
                           'of four octets', verdict=verdict)

    def _make_bgp_value(self, kind: 'Literal["capability", "attribute"]', code: 'Any', value: 'Any',
                        name: 'str') -> 'bytes':
        """Make a capability or an attribute value by the method its registry holds for its code.

        Args:
            kind: The registry, :attr:`__capability__` or :attr:`__attribute__`.
            code: Capability Code or Attribute Type Code.
            value: Raw octets, or the value's data model or a mapping of its
                fields.
            name: The capability or attribute, as messages name it.

        Returns:
            Value.

        Raises:
            ProtocolError: If ``value`` is neither, or the registry names a method
                the class does not have.
            UnexpectedKeyword: If ``value`` holds a key its builder never reads
                (:issue:`3572`).

        """
        if isinstance(value, (bytes, bytearray)):
            return bytes(value)
        if not isinstance(value, Mapping):
            raise ProtocolError(f'{self.alias}: {name} invalid value: {value!r}')
        _, constructor = self._lookup_bgp(kind, code)
        with self._read_fields(value, constructor, name=name) as fields:
            octets = constructor(code, fields)
        return octets

    def _read_bgp_routes(self, data: 'bytes', rest: 'bytes', name: 'str', *, detect: 'bool',
                         read: 'bool' = True) -> 'tuple[Data_Prefix, ...] | bytes':
        """Read the Withdrawn Routes or the NLRI of an UPDATE message, IPv4 unicast prefixes.

        Args:
            data: Their octets.
            rest: The octets after them, to the end of the message.
            name: Which, as messages name it.
            detect: Whether Wireshark detects Path Identifiers in them.
            read: Whether Wireshark reads them at all.

        Returns:
            Parsed prefixes; ``data`` itself where a prefix is malformed.

        Raises:
            ProtocolError: Under :envvar:`PCAPKIT_MIMIC` ``wireshark``, where
                Wireshark reads them past the message.

        Warns:
            ProtocolWarning: On a parse or a rebuild, for a malformed prefix
                (:rfc:`7606#section-5.3`).

        """
        verdict = engine_verdict(_MIMIC_RULES, 'routes', data, rest, detect, read)  # type: Optional[Verdict]
        try:
            with CaughtByCaller(ProtocolError):
                routes = self._read_bgp_prefixes(data, 1, 1, name)
        except ProtocolError as exc:
            report(str(exc), verdict=verdict)
            return data
        report(f'{self.alias}: {name} {_as_read(verdict, them=True)}', refused=None, verdict=verdict)
        return routes

    def _read_bgp_prefixes(self, data: 'bytes', afi: 'int', safi: 'int', name: 'str') -> 'tuple[Data_Prefix, ...]':
        """Read prefixes (:rfc:`4271#section-4.3`, :rfc:`4760#section-5`, :rfc:`7911#section-3`).

        Args:
            data: Their octets.
            afi: AFI of their family, one of
                :data:`~pcapkit.protocols.application.bgpv4.const.BGP_PREFIX_FAMILIES`.
            safi: SAFI of their family.
            name: What holds them, as messages name it.

        Returns:
            Parsed prefixes, each with the Path Identifier :meth:`_bgp_add_path`
            says their family carries.

        Raises:
            ProtocolError: If a prefix's Length is longer than an address of its
                family, or it runs past ``data``.

        """
        size = BGP_PREFIX_FAMILIES[int(afi)]
        network = ipaddress.IPv4Network if size == 4 else ipaddress.IPv6Network  # type: Any
        path = self._bgp_add_path(afi, safi)
        prefixes = []  # type: list[Data_Prefix]
        offset = 0
        while offset < len(data):
            start = offset + 4 if path else offset
            if start >= len(data):
                raise ProtocolError(f'{self.alias}: {name} prefix cut at octet {offset}')
            length = data[start]
            if length > size * 8:
                raise ProtocolError(f'{self.alias}: {name} invalid prefix length: {length}')
            end = start + 1 + (length + 7) // 8
            if end > len(data):
                raise ProtocolError(f'{self.alias}: {name} prefix past the octets at octet {offset}')
            octets = data[start + 1:end]
            address = int.from_bytes(octets.ljust(size, b'\x00'), 'big')
            mask = ((1 << length) - 1) << (size * 8 - length)
            prefix = Data_Prefix(length=length, prefix=network((address & mask, length)))
            extra = []  # type: list[tuple[str, int]]
            if path:
                extra.append(('path_id', int.from_bytes(data[offset:start], 'big')))
            if length % 8 and octets[-1] & (0xFF >> (length % 8)):
                extra.append(('trailing', octets[-1] & (0xFF >> (length % 8))))
            if extra:
                prefix.__update__(extra)
            prefixes.append(prefix)
            offset = end
        return tuple(prefixes)

    def _make_bgp_prefixes(self, prefixes: 'Any', afi: 'int', safi: 'int', name: 'str') -> 'bytes':
        """Make prefixes, and record whether they carry Path Identifiers.

        Args:
            prefixes: Raw octets, or each prefix's ``prefix``, a network of its
                family, and optionally ``length``, ``path_id`` and ``trailing``,
                as :class:`~pcapkit.protocols.application.bgpv4.data.Prefix` holds
                them.
            afi: AFI of their family.
            safi: SAFI of their family.
            name: What holds them, as messages name it.

        Returns:
            Their octets.

        Raises:
            ProtocolError: If a prefix is no network of its family, or ``length``
                is not its own, or ``path_id`` or ``trailing`` does not fit; if
                some prefixes of a family carry a Path Identifier and others do
                not.
            UnexpectedKeyword: If a prefix holds a key the builder never reads
                (:issue:`3572`).

        """
        if isinstance(prefixes, (bytes, bytearray)):
            return bytes(prefixes)
        size = BGP_PREFIX_FAMILIES[int(afi)]
        network = ipaddress.IPv4Network if size == 4 else ipaddress.IPv6Network  # type: Any
        family = (int(afi), int(safi))
        used = None if self._add_path is None else self._add_path.get(family)
        out = bytearray()
        for entry in self._bgp_sequence(prefixes, name, entries=True):
            with self._read_fields(entry, self._make_bgp_prefixes, name=name, model=Data_Prefix) as fields:
                value = fields.get('prefix', '0.0.0.0/0' if size == 4 else '::/0')
                length, path_id, trailing = fields.get('length'), fields.get('path_id'), fields.get('trailing', 0)
            try:
                prefix = network(value)
            except (TypeError, ValueError) as exc:
                raise ProtocolError(f'{self.alias}: {name} invalid prefix: {value!r}') from exc
            if length is not None and length != prefix.prefixlen:
                raise ProtocolError(f'{self.alias}: {name} prefix length {length} is not that of {prefix}')
            if used is not None and used != (path_id is not None):
                raise ProtocolError(f'{self.alias}: {name} Path Identifiers on some prefixes of the family only')
            used = path_id is not None

            octets = bytearray(prefix.network_address.packed[:(prefix.prefixlen + 7) // 8])
            trailing = self._make_uint(trailing, bits=8, name=f'{name} trailing bits')
            if trailing and (not prefix.prefixlen % 8 or trailing >> (8 - prefix.prefixlen % 8)):
                raise ProtocolError(f'{self.alias}: {name} trailing bits {trailing:#x} past those of {prefix}')
            if trailing:
                octets[-1] |= trailing
            if path_id is not None:
                out += self._make_uint(path_id, bits=32, name=f'{name} Path Identifier').to_bytes(4, 'big')
            out += bytes((prefix.prefixlen,)) + octets
        if used is not None and self._add_path is not None:
            self._add_path[family] = used
        return bytes(out)

    def _read_bgp_next_hop(self, data: 'bytes', afi: 'int',
                           name: 'str') -> 'tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...]':
        """Read the next hop of an MP_REACH_NLRI of a family whose NLRI are prefixes.

        Args:
            data: Its octets.
            afi: AFI of the family.
            name: The attribute, as messages name it.

        Returns:
            An IPv4 address of an IPv4 family, or an IPv6 address, global, then
            link-local if two (:rfc:`2545#section-3`, :rfc:`8950#section-3`).

        Raises:
            ProtocolError: If it is of a length its family does not take.

        """
        if int(afi) == 1 and len(data) == 4:
            return (ipaddress.IPv4Address(data),)
        if len(data) == 16:
            return (ipaddress.IPv6Address(data),)
        if len(data) == 32:
            return (ipaddress.IPv6Address(data[:16]), ipaddress.IPv6Address(data[16:]))
        raise ProtocolError(f'{self.alias}: {name} invalid next hop length: {len(data)}')

    def _make_bgp_next_hop(self, next_hop: 'Any', afi: 'int', name: 'str') -> 'bytes':
        """Make the next hop of an MP_REACH_NLRI of a family whose NLRI are prefixes.

        Args:
            next_hop: Raw octets, or the addresses, or the one address.
            afi: AFI of the family.
            name: The attribute, as messages name it.

        Returns:
            Its octets.

        Raises:
            ProtocolError: If the addresses are not a layout the family takes.
            FieldValueError: If an address is no IP address.

        """
        if isinstance(next_hop, (bytes, bytearray)):
            return bytes(next_hop)
        items = next_hop
        if isinstance(next_hop, (str, int, ipaddress.IPv4Address, ipaddress.IPv6Address)):
            items = (next_hop,)
        addresses = tuple(parse_ip_address(address, f'{self.alias}: {name} next hop')
                          for address in self._bgp_sequence(items, f'{name} next hop'))
        versions = tuple(address.version for address in addresses)
        if versions not in (((4,), (6,), (6, 6)) if int(afi) == 1 else ((6,), (6, 6))):
            raise ProtocolError(f'{self.alias}: {name} invalid next hop: {next_hop!r}')
        return b''.join(address.packed for address in addresses)

    def _bgp_add_path(self, afi: 'int', safi: 'int') -> 'bool':
        """Whether the prefixes of a family carry Path Identifiers (:rfc:`7911#section-3`).

        Args:
            afi: AFI of the family.
            safi: SAFI of the family.

        Returns:
            Whether a construction built them with; else whether the
            :class:`~pcapkit.protocols.application.bgp.protocol.BGPContext` lists
            the family.

        """
        family = (int(afi), int(safi))
        if self._add_path is not None and family in self._add_path:
            return self._add_path[family]
        context = self._get_context(BGPContext)
        return context is not None and family in context.add_path

    def _bgp_sequence(self, items: 'Any', name: 'str', *, entries: 'bool' = False) -> 'tuple[Any, ...]':
        """Check the items of a field of ``make()`` that holds several.

        Args:
            items: The items given.
            name: The field, as messages name it.
            entries: Whether each item is a mapping of fields.

        Returns:
            The items.

        Raises:
            ProtocolError: If ``items`` is no sequence of them.

        """
        if isinstance(items, (str, bytes, bytearray, Mapping)) or not isinstance(items, Iterable):
            raise ProtocolError(f'{self.alias}: {name} invalid: {items!r}')
        values = tuple(items)
        for value in values:
            if entries and not isinstance(value, Mapping):
                raise ProtocolError(f'{self.alias}: {name} invalid entry: {value!r}')
        return values

    def _check_bgp_size(self, name: 'str', data: 'bytes', rule: 'LengthRule') -> 'None':
        """Check a value's octets against those its format takes.

        Args:
            name: The capability or attribute, as messages name it.
            data: Value.
            rule: The Lengths its format takes, the fields of a
                :class:`~pcapkit.corekit.schema.option_length.Length`.

        Raises:
            ProtocolError: If ``data`` breaks ``rule``, under every engine, as
                :func:`~pcapkit.corekit.schema.option_length.check_length`
                refuses a structural Length (:issue:`3945`).

        """
        # NOTE: The caller keeps such a value as octets, and reports it as the engine mimicked reads it.
        check_length(len(data), rule, {}, name, name=f'{self.alias}: {name}', structural=True,
                     message='{name} invalid length: {length} octet(s)')

    def _make_bgp_octets(self, value: 'Any', name: 'str') -> 'bytes':
        """Make a field of undistinguished octets.

        Args:
            value: The octets.
            name: The field, as messages name it.

        Returns:
            ``value``.

        Raises:
            ProtocolError: If ``value`` is not :class:`bytes`.

        """
        if not isinstance(value, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: {name} invalid: {value!r}')
        return bytes(value)

    @staticmethod
    def _bgp_name(kind: 'str', code: 'Any') -> 'str':
        """Name a message, a parameter, a capability or an attribute in a message.

        Args:
            kind: ``Type``, ``Parameter``, ``Capability`` or ``Attribute``.
            code: Its code.

        Returns:
            ``[${kind} ${code}]``.

        """
        return f'[{kind} {int(code)}]'

    def _mimic_bgp_message(self, type_: 'int', length: 'int', data: 'bytes') -> 'Verdict':
        """What Wireshark does with a message of a Type IANA leaves unassigned or reserves.

        BGP-2 and BGP-3 ask it of a Type they do not assign, Type 5 included.

        Args:
            type_: Type.
            length: Length.
            data: The octets past the header.

        Returns:
            What ``dissect_bgp_pdu`` does with the three it reads: for Type 6, a
            dynamic capability message, ``'flag'`` where ``bgp_length_is_valid``
            flags a Length over 4096, and else as :meth:`_mimic_bgp_items` works
            out its capabilities; for Type 5 and Type 128, a ROUTE-REFRESH and
            Cisco's, ``'refuse'`` short of its AFI, subtype and SAFI, which
            throws, and else as :func:`_wireshark_orfs` works out the octets past
            them; ``'accept'`` for another Type.

        """
        if type_ == 6:
            return 'flag' if length > BGP_MAX_LENGTH else self._mimic_bgp_items(data, 3)
        if type_ in (5, 128):
            return 'refuse' if len(data) < 4 else _wireshark_orfs(data[4:])
        return 'accept'

    def _mimic_bgp_update(self, data: 'bytes') -> 'Verdict':
        """What Wireshark does with the octets past the header of a BGP-2 or BGP-3 UPDATE.

        BGP-2 and BGP-3 ask it, as ``dissect_bgp_update`` reads their UPDATE as
        BGP-4's: the Total Path Attributes Length as a Withdrawn Routes Length, and
        the path attributes as the Withdrawn Routes.

        Args:
            data: The octets past the header.

        Returns:
            As :func:`_wireshark_prefix_walk` works out those withdrawn routes;
            else ``'refuse'`` where the Total Path Attribute Length read where
            they end, or the path attributes it gives, runs past the message,
            which throws; else as :meth:`_mimic_bgp_path` works out the path
            attributes and the NLRI it reads after it.

        """
        size = int.from_bytes(data[:2], 'big')
        verdict, end = _wireshark_prefix_walk(data[2:2 + size], data[2 + size:], 32)
        if verdict != 'accept':
            return verdict
        # NOTE: The Total Path Attribute Length is read where the withdrawn routes end, past
        # their length where the last runs past it, which ``dissect_bgp_update`` does not flag.
        rest = data[2 + end:]
        if len(rest) < 2 or 2 + int.from_bytes(rest[:2], 'big') > len(rest):
            return 'refuse'
        return self._mimic_bgp_path(rest[2:], int.from_bytes(rest[:2], 'big'))

    def _mimic_bgp_path(self, data: 'bytes', size: 'int') -> 'Verdict':
        """What Wireshark does with the path attributes and the NLRI of an UPDATE.

        :meth:`_mimic_bgp_update` asks it of the octets ``dissect_bgp_update``
        reads them from in a BGP-2 or BGP-3 UPDATE.

        Args:
            data: The octets from the path attributes to the end of the message.
            size: Their Total Path Attribute Length, which ``data`` holds.

        Returns:
            ``'refuse'`` where ``dissect_bgp_path_attr`` reads an attribute's head,
            or the length it flags as running past the path attributes, past the
            message, which throws, or :meth:`_mimic_bgp_attribute` or
            :func:`_wireshark_prefixes`, of the NLRI, refuses; else ``'flag'``
            where it flags that length, or they flag; ``'accept'`` otherwise. None
            is read where ``size`` is zero.

        """
        if not size:
            return 'accept'
        verdicts = []  # type: list[Verdict]
        offset = 0
        while offset < size:
            head = 4 if data[offset] & BGP_FLAG_EXTENDED_LENGTH else 3
            if offset + head > len(data):
                return 'refuse'
            end = offset + head + int.from_bytes(data[offset + 2:offset + head], 'big')
            if end > size:
                # NOTE: "Path attribute length is invalid", whose octets past the message throw.
                if end > len(data):
                    return 'refuse'
                verdicts.append('flag')
                break
            verdicts.append(self._mimic_bgp_attribute(Enum_PathAttribute.get(data[offset + 1]),
                                                      data[offset + head:end], data[end:]))
            offset = end
        nlri = data[size:]
        verdicts.append(_wireshark_prefixes(nlri, b'', 32, detect=len(nlri) > 4))
        if 'refuse' in verdicts:
            return 'refuse'
        return 'flag' if 'flag' in verdicts else 'accept'

    def _scapy_bgp_message(self, type_: 'int', data: 'bytes') -> 'Verdict':
        """What Scapy 2.8.0 does with a message of a Type BGP-2 and BGP-3 do not assign.

        BGP-2 and BGP-3 ask it, as they ask :meth:`_mimic_bgp_message` what
        Wireshark does.

        Args:
            type_: Type.
            data: The octets past the header.

        Returns:
            For Type 5, which ``BGPRouteRefresh`` reads, ``'refuse'`` for one to
            three octets, short of its AFI, subtype and SAFI, and else as
            :func:`_scapy_orfs` works out the octets past them; ``'accept'`` for
            another Type, which ``BGPHeader.guess_payload_class`` binds no class
            to (:file:`scapy/contrib/bgp.py`).

        """
        if type_ != 5:
            return 'accept'
        return 'refuse' if 0 < len(data) < 4 or _scapy_orfs(data[4:]) else 'accept'

    def _scapy_bgp_attribute(self, code: 'Enum_PathAttribute', data: 'bytes',
                             rest: 'bytes') -> 'Verdict':  # pylint: disable=unused-argument
        """What Scapy 2.8.0 does with an attribute value.

        Args:
            code: Attribute Type Code.
            data: Value.
            rest: The octets after it, which Scapy does not read.

        Returns:
            As :func:`_scapy_attribute` works it out, an AS_PATH at the width the
            :class:`~pcapkit.protocols.application.bgp.protocol.BGPContext` gives,
            else at two octets.

        """
        return _scapy_attribute(int(code), data, self._bgp_context_width() or 2)


def _wireshark_capability_past(extended: 'bool', past: 'bool', *_: 'Any') -> 'bool':
    """Whether Wireshark flags a capability past its Capabilities parameter,
    given whether the OPEN is of the extended format and whether the capability
    runs past the message: :data:`False` past the message, where it throws, and
    :data:`True` within it, or in an OPEN of the extended format."""
    return extended or not past


def _wireshark_capability(reader: 'BGPv4', data: 'bytes', rest: 'bytes', extended: 'bool',
                          code: 'Enum_Capability', *_: 'Any') -> 'Verdict':
    """What Wireshark does with a capability value breaking its format: as
    :meth:`BGPv4._mimic_bgp_capability` works it out, but as
    :func:`_wireshark_extended` has it in an OPEN of the extended format."""
    return 'flag' if extended else reader._mimic_bgp_capability(code, data, rest)  # pylint: disable=protected-access


def _scapy_first_capability(*args: 'Any') -> 'Verdict':
    """What Scapy 2.8.0 does with a capability, given its code and its
    parameter's ``room`` last: as :func:`_scapy_capability` works it out."""
    return _scapy_capability(int(args[-2]), args[-1])


def _wireshark_routes(data: 'bytes', rest: 'bytes', detect: 'bool', read: 'bool') -> 'Verdict':
    """What Wireshark does with IPv4 unicast prefixes: as
    :func:`_wireshark_prefixes` works them out, where it reads them at all."""
    return _wireshark_prefixes(data, rest, 32, detect=detect) if read else 'accept'


#: What each engine does with a message breaking a rule, keyed by the site, a
#: callable one with the octets the site reads: Wireshark's ``dissect_bgp``
#: (:file:`dissectors/packet-bgp.c`) and Scapy 2.8.0's ``BGP`` layers
#: (:file:`scapy/contrib/bgp.py`), and DPKT's ``TCP`` dispatches no port to its
#: ``BGP`` (:ref:`mimic-mode-bgpv4`).
_MIMIC_RULES = Rules(
    # A Marker not all ones (RFC 4271, section 4.1).
    Rule('marker', 'scapy', 'refuse'),
    Rule('marker', 'wireshark', 'flag', when=_wireshark_marker),
    Rule('marker', 'wireshark', 'refuse'),
    # A Type IANA leaves unassigned or reserves.
    Rule('type', 'scapy', 'accept'),
    Rule('type', 'wireshark', BGPv4._mimic_bgp_message),
    # A KEEPALIVE's or an OPEN's Length, and an Error Code, Wireshark flags.
    Rule('flagged', 'wireshark', 'flag'),
    Rule('flagged', 'scapy', 'accept'),
    # Any other rule, which neither engine checks.
    Rule('rule', ('wireshark', 'scapy'), 'accept'),
    # The Data of a NOTIFICATION message (RFC 4271, section 4.5).
    Rule('notification', 'wireshark', BGPv4._mimic_bgp_notification),
    # The octets past the SAFI of a ROUTE-REFRESH message (RFC 7313, section 3.2).
    Rule('orfs', 'wireshark', _wireshark_orfs),
    Rule('orfs', 'scapy', 'refuse', when=_scapy_orfs),
    Rule('orfs', 'scapy', 'accept'),
    # A parameter breaking a rule, and a capability's, in an OPEN of either format.
    Rule('extended', 'scapy', 'accept'),
    Rule('extended', 'wireshark', 'flag', when=_wireshark_extended),
    Rule('extended', 'wireshark', 'accept'),
    Rule('parameter', 'scapy', 'accept'),
    Rule('parameter', 'wireshark', 'flag', when=_wireshark_parameter),
    Rule('parameter', 'wireshark', 'accept'),
    Rule('capability_past', 'wireshark', 'flag', when=_wireshark_capability_past),
    Rule('capability_past', 'wireshark', 'refuse'),
    Rule('capability_past', 'scapy', _scapy_first_capability),
    Rule('capability', 'wireshark', _wireshark_capability),
    Rule('capability', 'scapy', _scapy_first_capability),
    Rule('capability_rule', 'wireshark', 'flag', when=_wireshark_extended),
    Rule('capability_rule', 'wireshark', 'accept'),
    Rule('capability_rule', 'scapy', _scapy_first_capability),
    # A value the RFCs allow and Wireshark flags, warned of and built (#3359).
    Rule('error_code', 'wireshark', 'flag', when=_wireshark_error_code),
    Rule('helper_mode', 'wireshark', 'flag', when=_wireshark_helper_mode),
    # An attribute value (RFC 7606, section 5).
    Rule('attribute', 'wireshark', BGPv4._mimic_bgp_attribute),
    Rule('attribute', 'scapy', BGPv4._scapy_bgp_attribute),
    # The Withdrawn Routes or the NLRI of an UPDATE message.
    Rule('routes', 'scapy', 'accept'),
    Rule('routes', 'wireshark', _wireshark_routes),
)
