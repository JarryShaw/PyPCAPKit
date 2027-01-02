# -*- coding: utf-8 -*-
"""header schema for the Cisco Discovery Protocol

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.corekit.fields.numbers import UInt8Field
from pcapkit.corekit.fields.strings import BytesField
from pcapkit.protocols.schema import Schema, schema_final

__all__ = ['CDP']


@schema_final
class CDP(Schema):
    """Header schema for CDP packet."""

    #: Version.
    version: int = UInt8Field()
    #: Time-to-Live, in seconds.
    ttl: int = UInt8Field()
    #: Checksum.
    checksum: bytes = BytesField(length=2)
    #: Type/length/value fields, the rest of the packet.
    tlvs: bytes = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, version: int, ttl: int, checksum: bytes, tlvs: bytes) -> None: ...
