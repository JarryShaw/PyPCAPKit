# -*- coding: utf-8 -*-
"""constants for RIPng protocol

.. versionadded:: 1.13.0

"""
from __future__ import annotations

__all__ = ['RIPNG_VERSION', 'RIPNG_COMMANDS', 'RIPNG_RESPONSE', 'RIPNG_NEXT_HOP', 'RIPNG_PREFIX_LENGTH']

#: The Version of a RIPng message (:rfc:`2080#section-2.1`).
RIPNG_VERSION = 1
#: The commands that have a format, Request and Response, whose message carries
#: route table entries (:rfc:`2080#section-2.1`).
RIPNG_COMMANDS = frozenset({1, 2})
#: The Response command, whose metrics give routes; a Request's are the
#: responder's to fill in (:rfc:`2080#section-2.4.1`).
RIPNG_RESPONSE = 2
#: The metric of a next hop route table entry (:rfc:`2080#section-2.1.1`).
RIPNG_NEXT_HOP = 0xFF
#: The longest prefix, in bits, an IPv6 prefix has (:rfc:`2080#section-2.1`).
RIPNG_PREFIX_LENGTH = 128

