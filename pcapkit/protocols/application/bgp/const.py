# -*- coding: utf-8 -*-
"""constants for BGP protocol family

The message header every member shares.

.. versionadded:: 1.13.0

"""

__all__ = ['BGP_HEADER_LENGTH', 'BGP_MARKER', 'BGP_MAX_LENGTH']

#: Octets of the message header, the Marker, Length and Type (:rfc:`1163#section-4.1`,
#: :rfc:`4271#section-4.1`).
BGP_HEADER_LENGTH = 19
#: The Marker, all ones (:rfc:`4271#section-4.1`), as an OPEN's is (:rfc:`1163#section-4.1`).
BGP_MARKER = b'\xff' * 16
#: Maximum Length of a message; that of a BGP-4 message other than an OPEN or a KEEPALIVE
#: is 65535 once the BGP Extended Message capability is in effect (:rfc:`1163#section-4.1`,
#: :rfc:`4271#section-4.1`, :rfc:`8654#section-4`).
BGP_MAX_LENGTH = 4096
