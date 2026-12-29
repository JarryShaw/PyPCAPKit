# -*- coding: utf-8 -*-
"""Shared capture builders and rebuild check for the link-layer modules beside this one. C.f. #3716.

:func:`pcap` and :func:`pcapng` write the files a module reads its frames back from
through the engines, and :class:`RebuildMixin` holds a layer to its octets on a rebuild.

Nothing here imports :mod:`pcapkit`, so each test reads the import its class runs on.

"""
import struct
import warnings
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from unittest import TestCase as _Base
else:
    _Base = object

__all__ = ['RebuildMixin', 'pcap', 'pcapng']


def pcap(linktype: int, records: 'tuple[bytes, ...]') -> bytes:
    """A little-endian PCAP v2.4 file of ``records`` on ``linktype``."""
    data = struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 262144, linktype)
    for index, record in enumerate(records):
        data += struct.pack('<IIII', 1500000000 + index, 0, len(record), len(record)) + record
    return data


def pcapng(linktype: int, records: 'tuple[bytes, ...]') -> bytes:
    """A little-endian PCAP-NG file: one section, one interface on ``linktype``."""
    shb = struct.pack('<IIIHHqI', 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28)
    idb = struct.pack('<IIHHII', 1, 20, linktype, 0, 262144, 20)
    blocks = b''
    for index, record in enumerate(records):
        padded = record + bytes(-len(record) % 4)
        length = 32 + len(padded)
        blocks += (struct.pack('<IIIIIII', 6, length, 0, 0, 1500000000 + index, len(record), len(record))
                   + padded + struct.pack('<I', length))
    return shb + idb + blocks


class RebuildMixin(_Base):
    """The rebuild check, mixed in ahead of :class:`unittest.TestCase`."""

    def _assert_rebuilds(self, layer) -> None:  # type: ignore[no-untyped-def]
        """``layer`` rebuilds byte-exactly from its info, and from ``info.to_dict()``."""
        from pcapkit.utilities.warnings import TrailerWarning

        for data in (layer.info, layer.info.to_dict()):
            with self.subTest(layer=type(layer).__name__, data=type(data).__name__), warnings.catch_warnings():
                # NOTE: A layer rebuilt on its own has no carrier to hand it ``padded_to``, so its
                # zero pad warns where the parse was quiet; the parse's own warnings are the test's (#4323).
                warnings.simplefilter('ignore', TrailerWarning)
                rebuilt = type(layer).from_data(data)
                self.assertEqual(rebuilt.data.hex(), layer.data.hex())
                self.assertEqual(rebuilt.info, layer.info)
