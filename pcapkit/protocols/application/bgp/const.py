# -*- coding: utf-8 -*-
"""constants for BGP protocol family

The message header every member shares, the fixed fields of each BGP-2 and
BGP-3 message, and the classes of address by which BGP-3 checks a BGP
Identifier (:rfc:`1267#section-6.2`).

.. versionadded:: 1.13.0

"""

__all__ = [
    'BGP_HEADER_LENGTH', 'BGP_MARKER', 'BGP_MAX_LENGTH',
    'BGPV2_MINIMUM', 'BGPV3_MINIMUM', 'BGP_CLASSES', 'BGP_CLASSFUL_RESERVED',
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
#: The first-octet mask and value of a class A, B and C address, with the bits of
#: its network number (:rfc:`791#section-3.2`).
BGP_CLASSES = ((0x80, 0x00, 8), (0xC0, 0x80, 16), (0xE0, 0xC0, 24))
#: The first octets no network number or host address opens with, those of the
#: networks 0, this network, and 127, loopback (:rfc:`1122#section-3.2.1.3`).
BGP_CLASSFUL_RESERVED = (0, 127)
