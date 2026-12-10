# -*- coding: utf-8 -*-
"""Shared TLS and DTLS wire builders for the modules beside this one. C.f. #3547.

Nothing here imports :mod:`pcapkit`, so importing this module at the top of a
test module leaves :func:`~tests._support.reimport_once_per_class` the only
import of the package that test sees.

"""

from __future__ import annotations

__all__ = ['HRR_RANDOM', 'ext', 'handshake', 'vec']

#: The ``random`` of a ``HelloRetryRequest`` (RFC 9846 section 4.2.3).
HRR_RANDOM = bytes.fromhex('cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c')


def vec(data: 'bytes', width: 'int' = 2) -> 'bytes':
    """``data`` behind its length, in ``width`` octets."""
    return len(data).to_bytes(width, 'big') + data


def ext(code: 'int', data: 'bytes') -> 'bytes':
    """An extension of type ``code`` carrying ``data``, behind its two-octet length."""
    return code.to_bytes(2, 'big') + vec(data)


def handshake(msg_type: 'int', body: 'bytes') -> 'bytes':
    """A handshake message of ``msg_type`` carrying ``body``, behind its three-octet length."""
    return bytes([msg_type]) + len(body).to_bytes(3, 'big') + body
