# -*- coding: utf-8 -*-
"""The SCTP DATA chunk the payload protocol modules dispatch a message through. C.f. #3716.

:mod:`pcapkit` is imported inside :func:`sctp`, so a layer is built from the import its
calling test runs on.

"""
from __future__ import annotations

__all__ = ['sctp']


def sctp(raw: bytes, ppid: int, context: 'object' = None) -> 'object':
    """The layer SCTP dispatches a DATA chunk of ``raw`` at ``ppid`` to, given ``context``."""
    from pcapkit.protocols.transport.sctp.protocol import SCTP

    chunk = bytes([0, 3]) + (16 + len(raw)).to_bytes(2, 'big') + bytes(8) + ppid.to_bytes(4, 'big') + raw
    packet = bytes.fromhex('0d0d0d0d' '00000001' '00000000') + chunk + bytes(-len(chunk) % 4)
    return SCTP(packet, len(packet), context=context).payload
