# -*- coding: utf-8 -*-
"""Mimic Mode Tables for BGPv4
=================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for BGPv4, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
import ipaddress
from typing import TYPE_CHECKING

from pcapkit.const.bgp.capability import Capability as Enum_Capability
from pcapkit.const.bgp.path_attribute import PathAttribute as Enum_PathAttribute
from pcapkit.protocols.application.bgp.const import BGP_FLAG_EXTENDED_LENGTH
from pcapkit.protocols.application.bgp.mimic import (_mimic_bgp_message, _wireshark_marker,
                                                     _wireshark_orfs)
from pcapkit.protocols.application.bgpv4.const import (BGP_PREFIX_FAMILIES, BGP_PREFIX_SAFIS,
                                                       BGP_SCAPY_ATTRIBUTE_FIXED,
                                                       BGP_SCAPY_ATTRIBUTES,
                                                       BGP_SCAPY_CAPABILITY_FIXED,
                                                       BGP_SCAPY_EXTENDED_COMMUNITY_FIXED,
                                                       BGP_SCAPY_NEXT_HOPS,
                                                       BGP_WIRESHARK_ATTRIBUTE_FIXED,
                                                       BGP_WIRESHARK_ATTRIBUTE_ITEM,
                                                       BGP_WIRESHARK_CAPABILITY_FIXED,
                                                       BGP_WIRESHARK_ERROR_CODES)
from pcapkit.protocols.application.bgpv4.data import GracefulRestart as Data_GracefulRestart
from pcapkit.utilities import config
from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict
from pcapkit.utilities.exceptions import CaughtByCaller, ProtocolError

if TYPE_CHECKING:
    from typing import Any, Optional

    from pcapkit.protocols.application.bgpv4.protocol import BGPv4

__all__ = ['MIMIC_RULES']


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
            return Verdict.REFUSE, offset
        if octets[start] > bits:
            return Verdict.FLAG, offset
        offset = start + 1 + (octets[start] + 7) // 8
        if offset > len(octets):
            return Verdict.REFUSE, offset
    return Verdict.ACCEPT, offset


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
    return Verdict.FLAG if verdict == Verdict.ACCEPT and offset > len(data) else verdict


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
            return Verdict.ACCEPT
        if len(octets) < 2 or 2 + 2 * octets[1] >= len(octets):
            return Verdict.REFUSE
        width = _wireshark_as_width(data)
        if width is None:
            # NOTE: Its first segment runs past the value, so the walk ends past it at either
            # width, reading no octet the heuristic has not.
            return Verdict.FLAG
    offset = 0
    while offset < len(data):
        if offset + 1 >= len(octets):
            return Verdict.REFUSE
        offset += 2 + octets[offset + 1] * width
    if guessed:
        return Verdict.ACCEPT if offset == len(data) else Verdict.FLAG
    return Verdict.REFUSE if offset > len(octets) else Verdict.ACCEPT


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
        :class:`~pcapkit.protocols.application.bgpv4.protocol.BGPv4` keeps as raw octets
        included.

    """
    octets = data + rest
    if len(octets) < 4 or 5 + octets[3] > len(octets):
        return Verdict.REFUSE
    afi, safi, size = int.from_bytes(octets[:2], 'big'), octets[2], octets[3]
    offset = 5 + size
    for _ in range(octets[4 + size]):
        if offset >= len(octets) or offset + 1 + octets[offset] > len(octets):
            return Verdict.REFUSE
        offset += 1 + octets[offset]
    if offset > len(data) + 1:
        return Verdict.REFUSE
    if offset > len(data) or octets[4 + size]:
        return Verdict.FLAG
    if afi in BGP_PREFIX_FAMILIES and safi in BGP_PREFIX_SAFIS:
        flagged = size not in ((4, 16, 32) if afi == 1 else (16, 32)) or (
            size == 32 and not ipaddress.IPv6Address(octets[20:36]).is_link_local)
        verdict = _wireshark_prefixes(data[offset:], rest, BGP_PREFIX_FAMILIES[afi] * 8, each=True)
        return Verdict.REFUSE if verdict == Verdict.REFUSE else (Verdict.FLAG if flagged else verdict)
    return Verdict.ACCEPT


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
        return Verdict.FLAG if len(data) == 2 and rest else Verdict.REFUSE
    afi, safi = int.from_bytes(data[:2], 'big'), data[2]
    if afi in BGP_PREFIX_FAMILIES and safi in BGP_PREFIX_SAFIS:
        return _wireshark_prefixes(data[3:], rest, BGP_PREFIX_FAMILIES[afi] * 8, each=True)
    return Verdict.ACCEPT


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
        return Verdict.ACCEPT
    return Verdict.REFUSE if room < 2 + BGP_SCAPY_CAPABILITY_FIXED.get(code, 0) else Verdict.ACCEPT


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
        return Verdict.ACCEPT
    if code == Enum_PathAttribute.AS_PATH:
        # NOTE: ``ASPathSegmentPacketListField`` reads each segment as far as the value
        # holds it, failing on octets over that are no whole AS number.
        offset = 0
        while offset < len(data):
            end = offset + 2 + width * data[offset + 1] if offset + 2 <= len(data) else len(data) + 1
            if end > len(data) and (len(data) - offset - 2) % width:
                return Verdict.REFUSE
            offset = end
        return Verdict.ACCEPT
    if code == Enum_PathAttribute.AS4_PATH:
        # NOTE: ``BGPPAAS4Path`` reads one segment, its AS numbers to the end of the value.
        return Verdict.REFUSE if len(data) < 2 or (len(data) - 2) % 4 else Verdict.ACCEPT
    if code == Enum_PathAttribute.CLUSTER_LIST:
        return Verdict.REFUSE if len(data) % 4 else Verdict.ACCEPT
    if code == Enum_PathAttribute.EXTENDED_COMMUNITIES:
        for offset in range(0, len(data), 8):
            community = data[offset:offset + 8]
            if len(community) < 2:
                return Verdict.REFUSE
            high, low = community[0], community[1]
            lows = BGP_SCAPY_EXTENDED_COMMUNITY_FIXED.get(high, frozenset())
            named = lows is None or low in lows
            if (high in (0x81, 0x82) and not named) or (named and 2 < len(community) < 8):
                return Verdict.REFUSE
        return Verdict.ACCEPT
    if code == Enum_PathAttribute.MP_REACH_NLRI:
        if len(data) < 4:
            return Verdict.REFUSE
        hop = data[3] if (int.from_bytes(data[:2], 'big'), data[3]) in BGP_SCAPY_NEXT_HOPS else 0
        return Verdict.REFUSE if len(data) < 5 + hop else Verdict.ACCEPT
    if code == Enum_PathAttribute.MP_UNREACH_NLRI:
        return Verdict.REFUSE if len(data) < 3 else Verdict.ACCEPT
    return Verdict.REFUSE if len(data) < BGP_SCAPY_ATTRIBUTE_FIXED.get(code, 0) else Verdict.ACCEPT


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
    :data:`~pcapkit.protocols.application.bgpv4.const.BGP_WIRESHARK_ERROR_CODES` does not list it, as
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


def _wireshark_capability_past(extended: 'bool', past: 'bool', *_: 'Any') -> 'bool':
    """Whether Wireshark flags a capability past its Capabilities parameter,
    given whether the OPEN is of the extended format and whether the capability
    runs past the message: :data:`False` past the message, where it throws, and
    :data:`True` within it, or in an OPEN of the extended format."""
    return extended or not past


def _wireshark_capability(reader: 'BGPv4', data: 'bytes', rest: 'bytes', extended: 'bool',
                          code: 'Enum_Capability', *_: 'Any') -> 'Verdict':
    """What Wireshark does with a capability value breaking its format: as
    :func:`_mimic_bgp_capability`
    works it out, but as :func:`_wireshark_extended` has it in an OPEN of the
    extended format."""
    return Verdict.FLAG if extended else _mimic_bgp_capability(code, data, rest)


def _scapy_first_capability(*args: 'Any') -> 'Verdict':
    """What Scapy 2.8.0 does with a capability, given its code and its
    parameter's ``room`` last: as :func:`_scapy_capability` works it out."""
    return _scapy_capability(int(args[-2]), args[-1])


def _wireshark_routes(data: 'bytes', rest: 'bytes', detect: 'bool', read: 'bool') -> 'Verdict':
    """What Wireshark does with IPv4 unicast prefixes: as
    :func:`_wireshark_prefixes` works them out, where it reads them at all."""
    return _wireshark_prefixes(data, rest, 32, detect=detect) if read else Verdict.ACCEPT


def _mimic_bgp_notification(reader: 'BGPv4', code: 'int', subcode: 'int',
                            data: 'bytes') -> 'Verdict':
    """What Wireshark does with the Data of a NOTIFICATION message.

    Args:
        reader: The BGP-4 reader, handed on to :func:`_mimic_bgp_items`.
        code: Error Code.
        subcode: Error Subcode.
        data: Data.

    Returns:
        As :func:`_mimic_bgp_items` works
        out the capabilities ``dissect_bgp_notification`` reads the Data of an
        Unsupported Capability error as; ``'flag'`` where that of a Bad Peer AS error,
        read as one integer, is over four octets, which is flagged;
        ``'accept'`` otherwise.

    """
    if (code, subcode) == (2, 2):
        return Verdict.FLAG if len(data) > 4 else Verdict.ACCEPT
    if (code, subcode) == (2, 7):
        return _mimic_bgp_items(reader, data, 2)
    return Verdict.ACCEPT


def _mimic_bgp_attribute(reader: 'BGPv4', code: 'Enum_PathAttribute', data: 'bytes',
                         rest: 'bytes') -> 'Verdict':
    """What Wireshark does with an attribute value.

    Args:
        reader: The BGP-4 reader, whose context gives an AS_PATH's width.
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
        return _wireshark_as_path(data, rest, reader._bgp_context_width())
    if value == Enum_PathAttribute.MP_REACH_NLRI:
        return _wireshark_mp_reach(data, rest)
    if value == Enum_PathAttribute.MP_UNREACH_NLRI:
        return _wireshark_mp_unreach(data, rest)
    if value in BGP_WIRESHARK_ATTRIBUTE_FIXED:
        return Verdict.ACCEPT if len(data) in BGP_WIRESHARK_ATTRIBUTE_FIXED[value] else Verdict.FLAG
    if value in BGP_WIRESHARK_ATTRIBUTE_ITEM:
        return Verdict.FLAG if len(data) % BGP_WIRESHARK_ATTRIBUTE_ITEM[value] else Verdict.ACCEPT
    return Verdict.ACCEPT


def _scapy_bgp_attribute(reader: 'BGPv4', code: 'Enum_PathAttribute', data: 'bytes',
                         rest: 'bytes') -> 'Verdict':  # pylint: disable=unused-argument
    """What Scapy 2.8.0 does with an attribute value.

    Args:
        reader: The BGP-4 reader, whose context gives an AS_PATH's width.
        code: Attribute Type Code.
        data: Value.
        rest: The octets after it, which Scapy does not read.

    Returns:
        As :func:`_scapy_attribute` works it out, an AS_PATH at the width the
        :class:`~pcapkit.protocols.application.bgp.protocol.BGPContext` gives,
        else at two octets.

    """
    return _scapy_attribute(int(code), data, reader._bgp_context_width() or 2)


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
    if verdict == Verdict.FLAG:
        return f'flagged, as Wireshark reads {which}'
    if config.MIMIC == MimicEngine.SCAPY:
        return f'refused, as Scapy reads {which}'
    return f'read past the message, as Wireshark reads {which}'


def _mimic_bgp_capability(code: 'Enum_Capability', data: 'bytes', rest: 'bytes') -> 'Verdict':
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
            return Verdict.FLAG
        return Verdict.REFUSE if 2 + -(-(len(data) - 2) // 4) * 4 > len(data) + len(rest) else Verdict.FLAG
    if value == Enum_Capability.ADD_PATH_Capability:
        return Verdict.FLAG if len(data) % 4 else Verdict.ACCEPT
    if value in BGP_WIRESHARK_CAPABILITY_FIXED and len(data) != BGP_WIRESHARK_CAPABILITY_FIXED[value]:
        return Verdict.FLAG
    return Verdict.ACCEPT


def _mimic_bgp_items(reader: 'BGPv4', data: 'bytes', head: 'int') -> 'Verdict':
    """What Wireshark does with capabilities it reads to the end of a message other than an OPEN.

    Args:
        reader: The BGP-4 reader, whose registered parser reads each capability.
        data: Their octets.
        head: Octets ahead of each value: two, or three where an action
            follows the Capability Length.

    Returns:
        ``'refuse'`` where ``dissect_bgp_capability_item`` reads one past the
        message, which throws; ``'flag'`` where it flags one, as
        :func:`_mimic_bgp_capability` has it, a Graceful Restart capability
        of no address family included; ``'accept'`` otherwise.

    """
    verdict = Verdict.ACCEPT  # type: Verdict
    offset = 0
    while offset < len(data):
        end = offset + head + data[offset + 1] if offset + head <= len(data) else len(data) + 1
        if end > len(data):
            return Verdict.REFUSE
        code = Enum_Capability.get(data[offset])
        parser, _ = reader._lookup_bgp('capability', code)
        try:
            with CaughtByCaller(ProtocolError):
                value = parser(code, data[offset + head:end])
        except ProtocolError:
            result = _mimic_bgp_capability(code, data[offset + head:end], data[end:])
            if result == Verdict.REFUSE:
                return result
            if result == Verdict.FLAG:
                verdict = result
        else:
            if isinstance(value, Data_GracefulRestart) and not value.families:
                verdict = Verdict.FLAG
        offset = end
    return verdict


def _mimic_bgp_update(reader: 'BGPv4', data: 'bytes') -> 'Verdict':
    """What Wireshark does with the octets past the header of a BGP-2 or BGP-3 UPDATE.

    BGP-2 and BGP-3 ask it, as ``dissect_bgp_update`` reads their UPDATE as
    BGP-4's: the Total Path Attribute Length as a Withdrawn Routes Length, and
    the path attributes as the Withdrawn Routes.

    Args:
        reader: The BGP-4 reader, handed on to :func:`_mimic_bgp_path`.
        data: The octets past the header.

    Returns:
        As :func:`_wireshark_prefix_walk` works out those withdrawn routes;
        else ``'refuse'`` where the Total Path Attribute Length read where
        they end, or the path attributes it gives, runs past the message,
        which throws; else as :func:`_mimic_bgp_path` works out the path
        attributes and the NLRI it reads after it.

    """
    size = int.from_bytes(data[:2], 'big')
    verdict, end = _wireshark_prefix_walk(data[2:2 + size], data[2 + size:], 32)
    if verdict != Verdict.ACCEPT:
        return verdict
    # NOTE: The Total Path Attribute Length is read where the withdrawn routes end, past
    # their length where the last runs past it, which ``dissect_bgp_update`` does not flag.
    rest = data[2 + end:]
    if len(rest) < 2 or 2 + int.from_bytes(rest[:2], 'big') > len(rest):
        return Verdict.REFUSE
    return _mimic_bgp_path(reader, rest[2:], int.from_bytes(rest[:2], 'big'))


def _mimic_bgp_path(reader: 'BGPv4', data: 'bytes', size: 'int') -> 'Verdict':
    """What Wireshark does with the path attributes and the NLRI of an UPDATE.

    :func:`_mimic_bgp_update` asks it of the octets ``dissect_bgp_update``
    reads them from in a BGP-2 or BGP-3 UPDATE.

    Args:
        reader: The BGP-4 reader, handed on to :func:`_mimic_bgp_attribute`.
        data: The octets from the path attributes to the end of the message.
        size: Their Total Path Attribute Length, which ``data`` holds.

    Returns:
        ``'refuse'`` where ``dissect_bgp_path_attr`` reads an attribute's head,
        or the length it flags as running past the path attributes, past the
        message, which throws, or
        :func:`~pcapkit.protocols.application.bgpv4.mimic._mimic_bgp_attribute`
        or :func:`_wireshark_prefixes`, of the NLRI, refuses; else ``'flag'``
        where it flags that length, or they flag; ``'accept'`` otherwise. None
        is read where ``size`` is zero.

    """
    if not size:
        return Verdict.ACCEPT
    verdicts = []  # type: list[Verdict]
    offset = 0
    while offset < size:
        head = 4 if data[offset] & BGP_FLAG_EXTENDED_LENGTH else 3
        if offset + head > len(data):
            return Verdict.REFUSE
        end = offset + head + int.from_bytes(data[offset + 2:offset + head], 'big')
        if end > size:
            # NOTE: "Path attribute length is invalid", whose octets past the message throw.
            if end > len(data):
                return Verdict.REFUSE
            verdicts.append(Verdict.FLAG)
            break
        verdicts.append(_mimic_bgp_attribute(reader, Enum_PathAttribute.get(data[offset + 1]),
                                                  data[offset + head:end], data[end:]))
        offset = end
    nlri = data[size:]
    verdicts.append(_wireshark_prefixes(nlri, b'', 32, detect=len(nlri) > 4))
    if Verdict.REFUSE in verdicts:
        return Verdict.REFUSE
    return Verdict.FLAG if Verdict.FLAG in verdicts else Verdict.ACCEPT


def _scapy_bgp_message(type_: 'int', data: 'bytes') -> 'Verdict':
    """What Scapy 2.8.0 does with a message of a Type BGP-2 and BGP-3 do not assign.

    BGP-2 and BGP-3 ask it, as they ask
    :func:`~pcapkit.protocols.application.bgp.mimic._mimic_bgp_message` what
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
        return Verdict.ACCEPT
    return Verdict.REFUSE if 0 < len(data) < 4 or _scapy_orfs(data[4:]) else Verdict.ACCEPT


#: What each engine does with a message breaking a rule, keyed by the site, a
#: callable one with the octets the site reads: Wireshark's ``dissect_bgp``
#: (:file:`dissectors/packet-bgp.c`) and Scapy 2.8.0's ``BGP`` layers
#: (:file:`scapy/contrib/bgp.py`), and DPKT's ``TCP`` dispatches no port to its
#: ``BGP`` (:ref:`mimic-mode-bgpv4`).
MIMIC_RULES = RuleSet(
    # A Marker not all ones (RFC 4271, section 4.1).
    Rule('marker', MimicEngine.SCAPY, Verdict.REFUSE),
    Rule('marker', MimicEngine.WIRESHARK, Verdict.FLAG, when=_wireshark_marker),
    Rule('marker', MimicEngine.WIRESHARK, Verdict.REFUSE),
    # A Type IANA leaves unassigned or reserves.
    Rule('type', MimicEngine.SCAPY, Verdict.ACCEPT),
    Rule('type', MimicEngine.WIRESHARK, _mimic_bgp_message),
    # A KEEPALIVE's or an OPEN's Length, and an Error Code, Wireshark flags.
    Rule('flagged', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('flagged', MimicEngine.SCAPY, Verdict.ACCEPT),
    # Any other rule, which neither engine checks.
    Rule('rule', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    # The Data of a NOTIFICATION message (RFC 4271, section 4.5).
    Rule('notification', MimicEngine.WIRESHARK, _mimic_bgp_notification),
    # The octets past the SAFI of a ROUTE-REFRESH message (RFC 7313, section 3.2).
    Rule('orfs', MimicEngine.WIRESHARK, _wireshark_orfs),
    Rule('orfs', MimicEngine.SCAPY, Verdict.REFUSE, when=_scapy_orfs),
    Rule('orfs', MimicEngine.SCAPY, Verdict.ACCEPT),
    # A parameter breaking a rule, and a capability's, in an OPEN of either format.
    Rule('extended', MimicEngine.SCAPY, Verdict.ACCEPT),
    Rule('extended', MimicEngine.WIRESHARK, Verdict.FLAG, when=_wireshark_extended),
    Rule('extended', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('parameter', MimicEngine.SCAPY, Verdict.ACCEPT),
    Rule('parameter', MimicEngine.WIRESHARK, Verdict.FLAG, when=_wireshark_parameter),
    Rule('parameter', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('capability_past', MimicEngine.WIRESHARK, Verdict.FLAG, when=_wireshark_capability_past),
    Rule('capability_past', MimicEngine.WIRESHARK, Verdict.REFUSE),
    Rule('capability_past', MimicEngine.SCAPY, _scapy_first_capability),
    Rule('capability', MimicEngine.WIRESHARK, _wireshark_capability),
    Rule('capability', MimicEngine.SCAPY, _scapy_first_capability),
    Rule('capability_rule', MimicEngine.WIRESHARK, Verdict.FLAG, when=_wireshark_extended),
    Rule('capability_rule', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('capability_rule', MimicEngine.SCAPY, _scapy_first_capability),
    # A value the RFCs allow and Wireshark flags, warned of and built (#3354).
    Rule('error_code', MimicEngine.WIRESHARK, Verdict.FLAG, when=_wireshark_error_code),
    Rule('helper_mode', MimicEngine.WIRESHARK, Verdict.FLAG, when=_wireshark_helper_mode),
    # An attribute value (RFC 7606, section 5).
    Rule('attribute', MimicEngine.WIRESHARK, _mimic_bgp_attribute),
    Rule('attribute', MimicEngine.SCAPY, _scapy_bgp_attribute),
    # The Withdrawn Routes or the NLRI of an UPDATE message.
    Rule('routes', MimicEngine.SCAPY, Verdict.ACCEPT),
    Rule('routes', MimicEngine.WIRESHARK, _wireshark_routes),
    # NOTE: ``dissect_bgp_path_attr`` has ``heuristic_as2_or_4_from_as_path`` guess for
    # each AS_PATH, not once for an UPDATE. Where no preference sets it, Wireshark guesses the
    # width of each AS_PATH, so each is built at its own, as ``_read_attr_as_path`` reads it.
    Rule('as_path_width', MimicEngine.WIRESHARK, Verdict.GUESS),
    # NOTE: ``BGPPAAggregator`` reads a ``ShortField``, whatever ``use_2_bytes_asn`` is.
    Rule('aggregator_width', MimicEngine.SCAPY, Verdict.SHORT),
    # NOTE: ``dissect_bgp_path_attr`` reads an AGGREGATOR by its own length, whatever
    # the ``bgp_asn_len`` preference or the AS_PATH. Wireshark and Scapy read an AGGREGATOR at
    # a width of its own, not the message's, as ``_read_attr_aggregator`` does under them.
    Rule('aggregator_width', MimicEngine.WIRESHARK, Verdict.OWN),
    # An UPDATE's AS numbers are of two octets, as ``bgp_module_conf.use_2_bytes_asn``, set by
    # default, has Scapy read them.
    Rule('asn_width', MimicEngine.SCAPY, Verdict.SHORT),
)
