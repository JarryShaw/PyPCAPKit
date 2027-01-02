# -*- coding: utf-8 -*-
"""constants for ASAP protocol

.. versionadded:: 1.12.0

"""
from __future__ import annotations

__all__ = ['ASAP_TYPES', 'ASAP_FLAGS', 'ASAP_SERVER_ID', 'ASAP_ANNOUNCE_TRANSPORTS']

#: The Message Types :rfc:`5352#section-2.2` defines, ASAP_REGISTRATION to
#: ASAP_ERROR; the value of another has no format to read.
ASAP_TYPES = range(0x01, 0x0F)

#: The Message Flags each Message Type defines, by type, being the R flag of an
#: ASAP_REGISTRATION_RESPONSE, the S bit of an ASAP_HANDLE_RESOLUTION, the A bit of
#: an ASAP_HANDLE_RESOLUTION_RESPONSE and the H flag of an ASAP_ENDPOINT_KEEP_ALIVE
#: (:rfc:`5352#section-2.2.3`, :rfc:`5352#section-2.2.5` to
#: :rfc:`5352#section-2.2.7`); a type not keyed defines none.
ASAP_FLAGS = {
    0x03: 0x01,
    0x05: 0x01,
    0x06: 0x01,
    0x07: 0x01,
}

#: The Message Types whose Server Identifier precedes the parameters, an
#: ASAP_ENDPOINT_KEEP_ALIVE and an ASAP_SERVER_ANNOUNCE (:rfc:`5352#section-2.2.7`,
#: :rfc:`5352#section-2.2.10`).
ASAP_SERVER_ID = (0x07, 0x0A)

#: The parameters an ASAP_SERVER_ANNOUNCE holds, the SCTP and the TCP Transport
#: parameters, by Parameter Type (:rfc:`5352#section-2.2.10`).
ASAP_ANNOUNCE_TRANSPORTS = (0x0004, 0x0005)
