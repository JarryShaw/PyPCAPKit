# -*- coding: utf-8 -*-
"""constants for the NTP family

.. versionadded:: 1.11.0

"""
from __future__ import annotations

__all__ = [
    'NTP_VERSIONS', 'NTP_CONTROL_MODE', 'NTP_PRIVATE_MODE',
    'NTP_HEADER_LENGTH', 'NTP_CONTROL_HEADER_LENGTH',
    'NTP_MAC_MAX', 'NTP_EXTENSION_MIN', 'NTP_CONTROL_DATA_MAX', 'NTP_CONTROL_ALIGN',
    'NTP_CONTROL_RESERVED_OPCODES',
]

#: The Version Numbers dissected, of NTPv2 (:rfc:`1119`), NTPv3 (:rfc:`1305`) and
#: NTPv4 (:rfc:`5905`), whose header is identical (:rfc:`5905#section-7.3`).
NTP_VERSIONS = (2, 3, 4)

#: Mode of an NTP control message (:rfc:`9327#section-2`).
NTP_CONTROL_MODE = 6
#: Mode reserved for private use (:rfc:`5905#section-7.3`), not dissected.
NTP_PRIVATE_MODE = 7

#: Octets of an NTP message's header (:rfc:`5905#section-7.3`).
NTP_HEADER_LENGTH = 48
#: Octets of an NTP control message's header (:rfc:`9327#section-2`).
NTP_CONTROL_HEADER_LENGTH = 12

#: The most octets an NTPv4 MAC holds with no extension field, unless client and
#: server agree on a longer one (:rfc:`7822#section-3`, section 7.5.1.3 of the
#: update).
NTP_MAC_MAX = 24
#: The fewest octets an extension field holds (:rfc:`7822#section-3`).
NTP_EXTENSION_MIN = 16
#: The most data octets a control message holds (:rfc:`9327#section-2`).
NTP_CONTROL_DATA_MAX = 468
#: The boundary a control message's padding reaches (:rfc:`9327#section-2`).
NTP_CONTROL_ALIGN = 4
#: The Opcodes :rfc:`9327#section-2` reserves, 0 and 13 to 30.
NTP_CONTROL_RESERVED_OPCODES = frozenset({0, *range(13, 31)})
