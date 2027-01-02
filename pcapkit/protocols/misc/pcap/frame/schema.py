# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for frame header of PCAP file format

.. versionremoved:: 1.7.0

   ``pcapkit.protocols.misc.pcap.frame.schema.RECORD_HEADER_LEN``, now
   :data:`pcapkit.corekit.const.capture.RECORD_HEADER_LEN` (:issue:`2883`).

"""
from __future__ import annotations

import sys
from typing import TYPE_CHECKING

from pcapkit.corekit.const.capture import RECORD_HEADER_LEN
from pcapkit.corekit.fields.misc import PayloadField
from pcapkit.corekit.fields.numbers import UInt32Field
from pcapkit.corekit.schema.byteorder import byteorder_callback
from pcapkit.protocols.schema import Schema, schema_final

__all__ = ['Frame']

if TYPE_CHECKING:
    from pcapkit.protocols.protocol import ProtocolBase


@schema_final
class Frame(Schema):
    """Frame header of PCAP file format."""

    __payload__ = 'packet'

    #: Timestamp seconds.
    ts_sec: int = UInt32Field(callback=byteorder_callback)
    #: Timestamp microseconds, or nanoseconds in a nanosecond-resolution file.
    ts_usec: int = UInt32Field(callback=byteorder_callback)
    #: Number of octets of packet saved in file.
    incl_len: int = UInt32Field(callback=byteorder_callback)
    #: Actual length of packet.
    orig_len: int = UInt32Field(callback=byteorder_callback)
    #: Payload, read no further than the record header and it together can go
    #: in one read, :data:`sys.maxsize`; the frame reader moves past the rest
    #: (:issue:`1975`).
    packet: bytes = PayloadField(length=lambda pkt: min(pkt['incl_len'], sys.maxsize - RECORD_HEADER_LEN))

    if TYPE_CHECKING:
        def __init__(self, ts_sec: int, ts_usec: int, incl_len: int,
                     orig_len: int, packet: bytes | ProtocolBase | Schema) -> None: ...
