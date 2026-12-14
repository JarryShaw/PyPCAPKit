# -*- coding: utf-8 -*-
"""Shared TLS and DTLS wire builders for the modules beside this one, and the log
handler their Scapy checks collect with. C.f. #3547, #3649 and #3679.

Nothing here imports :mod:`pcapkit`, so importing this module at the top of a
test module binds none of the package: its tests see the import current when
they run.

"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Optional

__all__ = ['Collect', 'HRR_RANDOM', 'dtls_message', 'ext', 'handshake', 'record', 'server_hello', 'vec']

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


def server_hello(suite: 'int', *, legacy: 'int' = 0x0303, selected: 'Optional[int]' = None,
                 random: 'bytes' = b'\x11' * 32) -> 'bytes':
    """A ``ServerHello`` body of ``legacy`` version selecting ``suite``, and ``selected`` where given."""
    extensions = b'' if selected is None else ext(43, selected.to_bytes(2, 'big'))
    return legacy.to_bytes(2, 'big') + random + vec(b'', 1) + suite.to_bytes(2, 'big') + b'\x00' + vec(extensions)


def dtls_message(msg_type: 'int', body: 'bytes', seq: 'int' = 0) -> 'bytes':
    """An unfragmented DTLS handshake message of ``msg_type`` carrying ``body``."""
    length = len(body).to_bytes(3, 'big')
    return bytes([msg_type]) + length + seq.to_bytes(2, 'big') + bytes(3) + length + body


def record(msg_type: 'int', body: 'bytes', suite: 'Optional[int]' = None, *, version: 'int' = 0x0303,
           dtls: 'bool' = False, selected: 'Optional[int]' = None, random: 'bytes' = b'\x11' * 32) -> 'bytes':
    """A ``handshake`` record of ``version`` carrying one message, after a ``ServerHello`` selecting
    ``suite`` where given; a DTLS one is of epoch 0 and sequence number 1."""
    fragment = b''
    if suite is not None:
        hello = server_hello(suite, legacy=version, selected=selected, random=random)
        fragment = dtls_message(2, hello) if dtls else handshake(2, hello)
    fragment += dtls_message(msg_type, body, 1) if dtls else handshake(msg_type, body)
    if dtls:
        return b'\x16' + version.to_bytes(2, 'big') + bytes(2) + (1).to_bytes(6, 'big') + vec(fragment)
    return b'\x16' + version.to_bytes(2, 'big') + vec(fragment)


class Collect(logging.Handler):
    """Collect the records of any level."""

    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.records = []  # type: list[logging.LogRecord]

    def emit(self, record: 'logging.LogRecord') -> None:
        self.records.append(record)
