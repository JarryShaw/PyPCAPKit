# -*- coding: utf-8 -*-
"""constants for RIPv2 protocol

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.protocols.application.rip.const import RIP_ENTRY_LENGTH, RIP_EXTENSION_LENGTH

__all__ = [
    'RIPV2_TRAILER', 'RIPV2_PASSWORD', 'RIPV2_CRYPTOGRAPHIC', 'RIPV2_AUTHENTICATION_LENGTH',
    'RIPV2_TRAILER_HEADER_LENGTH', 'RIPV2_AUTH_DATA_LENGTH', 'RIPV2_PROBE_LENGTH',
]

#: The Authentication Type of the trailer (:rfc:`4822#section-2.1`).
RIPV2_TRAILER = 1
#: The Authentication Type of a password (:rfc:`2453#section-4.1`).
RIPV2_PASSWORD = 2
#: The Authentication Type of cryptographic authentication (:rfc:`4822#section-2.1`).
RIPV2_CRYPTOGRAPHIC = 3
#: The octets of a password, and of an authentication entry's Authentication
#: field (:rfc:`2453#section-4.1`).
RIPV2_AUTHENTICATION_LENGTH = RIP_ENTRY_LENGTH - 4
#: The octets of the trailer's header, its family and type (:rfc:`4822#section-2.1`).
RIPV2_TRAILER_HEADER_LENGTH = 4
#: The Auth Data Len, the Keyed-MD5 digest's (:rfc:`2082#section-3`), that
#: :meth:`RIPv2.make <pcapkit.protocols.application.ripv2.protocol.RIPv2.make>` gives.
RIPV2_AUTH_DATA_LENGTH = 16
#: The octets :attr:`RIPv2.probe <pcapkit.protocols.application.ripv2.schema.RIPv2.probe>`
#: looks ahead, to an authentication entry's Address Family Identifier after the
#: header a triggered or update message adds or without it.
RIPV2_PROBE_LENGTH = RIP_EXTENSION_LENGTH + 2
