# -*- coding: utf-8 -*-
"""constants for RADIUS protocol

.. versionadded:: 1.12.0

"""
from __future__ import annotations

__all__ = [
    'RADIUS_HEADER_LENGTH', 'RADIUS_MAX_LENGTH', 'RADIUS_AUTHENTICATOR_LENGTH',
    'RADIUS_FIXED', 'RADIUS_MINIMUM', 'RADIUS_RESERVED_EXTENDED_TYPES', 'RADIUS_FRAGMENT_LENGTH',
]

#: The octets of the Code, Identifier, Length and Authenticator fields, the
#: shortest packet (:rfc:`2865#section-3`).
RADIUS_HEADER_LENGTH = 20

#: The longest packet (:rfc:`2865#section-3`).
RADIUS_MAX_LENGTH = 4096

#: The octets of the Authenticator field (:rfc:`2865#section-3`).
RADIUS_AUTHENTICATOR_LENGTH = 16

#: The octets of a value of each fixed-size data type, by its method name in
#: :attr:`RADIUS.__attribute__ <pcapkit.protocols.application.radius.protocol.RADIUS.__attribute__>`
#: (:rfc:`8044#section-3`).
RADIUS_FIXED = {
    'integer': 4,
    'enum': 4,
    'time': 4,
    'ifid': 8,
    'ipv4addr': 4,
    'ipv6addr': 16,
    'ipv4prefix': 6,
    'integer64': 8,
}

#: The fewest octets of a value of each other data type (:rfc:`8044#section-3`).
RADIUS_MINIMUM = {
    'text': 1,
    'string': 1,
    'concat': 1,
    'ipv6prefix': 2,
    'tlv': 3,
    'vsa': 5,
    'extended': 2,
    'long_extended': 3,
    'evs': 6,
}

#: The Extended-Types reserved in each extended space, which must not be used
#: (:rfc:`6929#section-2.1`).
RADIUS_RESERVED_EXTENDED_TYPES = range(241, 256)

#: The Length of a Long Extended Type attribute with its M flag set, which
#: fills it (:rfc:`6929#section-2.2`).
RADIUS_FRAGMENT_LENGTH = 255
