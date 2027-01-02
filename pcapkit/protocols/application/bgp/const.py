# -*- coding: utf-8 -*-
"""constants for BGP protocol family

The header and Attribute Flags every member from BGP-2 on shares, BGP-1's own
header (:rfc:`1105`), the fixed fields of each member's messages, the format
constants of BGP-2 (:rfc:`1163`) and BGP-3
(:rfc:`1267`), which lay their messages out alike, and the classes of address
by which both check a NEXT_HOP and a Network (:rfc:`1163#section-6.3`), and
BGP-3 a BGP Identifier (:rfc:`1267#section-6.2`).

.. versionadded:: 1.13.0

"""
from __future__ import annotations

__all__ = [
    'BGP_HEADER_LENGTH', 'BGP_MARKER', 'BGP_MAX_LENGTH',
    'BGPV1_HEADER_LENGTH', 'BGPV1_MARKER', 'BGPV1_MAX_LENGTH', 'BGPV1_MINIMUM', 'BGPV1_DIRECTIONS',
    'BGPV1_HOP_LENGTH', 'BGPV1_ROUTE_LENGTH', 'BGPV1_NOTIFICATION_DATA',
    'BGP_FLAG_OPTIONAL', 'BGP_FLAG_TRANSITIVE', 'BGP_FLAG_PARTIAL', 'BGP_FLAG_EXTENDED_LENGTH', 'BGP_FLAG_UNUSED',
    'BGPV2_MINIMUM', 'BGPV3_MINIMUM', 'BGPV4_MINIMUM', 'BGP_CLASSFUL_UPDATE_MINIMUM',
    'BGP_CLASSFUL_WELL_KNOWN', 'BGP_CLASSFUL_MANDATORY', 'BGP_CLASSFUL_FIXED',
    'BGP_CLASSES', 'BGP_CLASSFUL_RESERVED',
]

#: Octets of the message header, the Marker, Length and Type (:rfc:`1163#section-4.1`,
#: :rfc:`1267#section-4.1`, :rfc:`4271#section-4.1`).
BGP_HEADER_LENGTH = 19
#: The Marker, all ones (:rfc:`4271#section-4.1`), as an OPEN's is (:rfc:`1163#section-4.1`).
BGP_MARKER = b'\xff' * 16
#: Maximum Length of a message; that of a BGP-4 message other than an OPEN or a KEEPALIVE
#: is 65535 once the BGP Extended Message capability is in effect (:rfc:`1163#section-4.1`,
#: :rfc:`4271#section-4.1`, :rfc:`8654#section-4`).
BGP_MAX_LENGTH = 4096

#: Octets of the BGP-1 message header, the Marker, Length, Version, Type and Hold Time
#: (:rfc:`1105#section-3.1`).
BGPV1_HEADER_LENGTH = 8
#: The BGP-1 Marker, 16 bits of all ones (:rfc:`1105#section-3.1`).
BGPV1_MARKER = b'\xff' * 2
#: Maximum Length of a BGP-1 message (:rfc:`1105#section-3`).
BGPV1_MAX_LENGTH = 1024
#: Octets of the fixed fields past the header of each BGP-1 message type that has them,
#: an OPEN's up to its Authentication Data, an UPDATE's Gateway, AS count and Net Count,
#: and a NOTIFICATION's Opcode (:rfc:`1105#section-3.2`, :rfc:`1105#section-3.4`,
#: :rfc:`1105#section-3.5`).
BGPV1_MINIMUM = {1: 4, 2: 7, 3: 2}  # type: dict[int, int]
#: The Directions of a BGP-1 AS path, UP, DOWN, H_LINK, EGP_LINK and INCOMPLETE, the
#: last two only at its end (:rfc:`1105#section-3.4`, :rfc:`1105#section-5`).
BGPV1_DIRECTIONS = (1, 2, 3, 4, 5)
#: Octets of each Direction and its AS Number in the AS path of a BGP-1 UPDATE
#: (:rfc:`1105#section-3.4`).
BGPV1_HOP_LENGTH = 3
#: Octets of each Network and its Metric in a BGP-1 UPDATE (:rfc:`1105#section-3.4`).
BGPV1_ROUTE_LENGTH = 6
#: Octets of the Data of each BGP-1 NOTIFICATION Opcode but an update error's
#: (:rfc:`1105#section-3.5`).
BGPV1_NOTIFICATION_DATA = {1: 1, 2: 0, 3: 0, 5: 0, 6: 2, 7: 1, 8: 1, 9: 0, 10: 0}  # type: dict[int, int]

#: Optional bit of the Attribute Flags (:rfc:`1163#section-4.3`, :rfc:`4271#section-4.3`).
BGP_FLAG_OPTIONAL = 0x80
#: Transitive bit of the Attribute Flags.
BGP_FLAG_TRANSITIVE = 0x40
#: Partial bit of the Attribute Flags.
BGP_FLAG_PARTIAL = 0x20
#: Extended Length bit of the Attribute Flags.
BGP_FLAG_EXTENDED_LENGTH = 0x10
#: The unused lower-order four bits of the Attribute Flags.
BGP_FLAG_UNUSED = 0x0F

#: Octets of the fixed fields past the header of each BGP-2 message type that has them,
#: an OPEN's up to its Authentication Data, an UPDATE's Total Path Attributes Length and
#: a NOTIFICATION's up to its Data (:rfc:`1163#section-4.2`, :rfc:`1163#section-4.3`,
#: :rfc:`1163#section-4.5`).
BGPV2_MINIMUM = {1: 6, 2: 2, 3: 2}  # type: dict[int, int]
#: Octets of the fixed fields past the header of each BGP-3 message type that has them,
#: an OPEN's up to its Authentication Data, an UPDATE's Total Path Attributes Length and
#: a NOTIFICATION's up to its Data (:rfc:`1267#section-4.2`, :rfc:`1267#section-4.3`,
#: :rfc:`1267#section-4.5`).
BGPV3_MINIMUM = {1: 10, 2: 2, 3: 2}  # type: dict[int, int]
#: Octets of each BGP-4 message type's fixed fields past the header, by which Wireshark and
#: Scapy read a message of any member (:rfc:`4271#section-4.2`, :rfc:`4271#section-4.3`,
#: :rfc:`4271#section-4.5`, :rfc:`4271#section-4.4`, :rfc:`2918#section-3`).
BGPV4_MINIMUM = {1: 10, 2: 4, 3: 2, 4: 0, 5: 4}  # type: dict[int, int]
#: Least Length of a BGP-2 or BGP-3 UPDATE (:rfc:`1163#section-4.3`, :rfc:`1267#section-4.3`).
BGP_CLASSFUL_UPDATE_MINIMUM = 37
#: The well-known attributes of BGP-2 and BGP-3, ORIGIN, AS_PATH, NEXT_HOP and UNREACHABLE;
#: INTER-AS METRIC is optional non-transitive (:rfc:`1163#section-5`, :rfc:`1267#section-5`).
BGP_CLASSFUL_WELL_KNOWN = frozenset({1, 2, 3, 4})
#: The mandatory attributes of BGP-2 and BGP-3, ORIGIN, AS_PATH and NEXT_HOP.
BGP_CLASSFUL_MANDATORY = (1, 2, 3)
#: Octets of each attribute value of a fixed length; an AS_PATH's are twice its AS
#: numbers (:rfc:`1163#section-5`, :rfc:`1267#section-5`).
BGP_CLASSFUL_FIXED = {1: 1, 3: 4, 4: 0, 5: 2}  # type: dict[int, int]
#: The first-octet mask and value of a class A, B and C address, with the bits of
#: its network number (:rfc:`791#section-3.2`).
BGP_CLASSES = ((0x80, 0x00, 8), (0xC0, 0x80, 16), (0xE0, 0xC0, 24))
#: The first octets no network number or host address opens with, those of the
#: networks 0, this network, and 127, loopback (:rfc:`1122#section-3.2.1.3`).
BGP_CLASSFUL_RESERVED = (0, 127)
