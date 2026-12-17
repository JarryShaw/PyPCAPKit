# -*- coding: utf-8 -*-
"""constants for BGP protocol family

The message header every member shares, and the fixed fields of each BGP-2 and BGP-3
message.

.. versionadded:: 1.13.0

"""

__all__ = ['BGP_HEADER_LENGTH', 'BGP_MARKER', 'BGP_MAX_LENGTH', 'BGPV2_MINIMUM', 'BGPV3_MINIMUM']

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
#: Octets of the fixed fields past the header of each BGP-3 message type that has them, as
#: BGP-3 reads them: an OPEN's Version, past which it is kept as raw octets, an UPDATE's
#: Total Path Attributes Length and a NOTIFICATION's up to its Data (:rfc:`1267#section-4.2`,
#: :rfc:`1267#section-4.3`, :rfc:`1267#section-4.5`).
BGPV3_MINIMUM = {1: 1, 2: 2, 3: 2}  # type: dict[int, int]
