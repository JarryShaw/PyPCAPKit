# -*- coding: utf-8 -*-
"""SCTP dissects a DATA or I-DATA chunk with no user data (GitHub issue #3215).

RFC 9260, section 3.3.1, forbids a sender a DATA chunk of Length 16, which carries
no user data, and section 6.2 has the receiver answer one with a "No User Data"
error cause (section 3.3.10.9), so one can be on the wire. RFC 8260, section 2.1,
has the I-DATA chunk's Length follow DATA's, 20 with no user data. The reader
refused both, so the whole SCTP layer fell back to ``Raw``.

The tests read octets written out from the RFCs' figures, assert the fields they
imply, round-trip them byte for byte, and check that reassembly takes an empty
fragment as a fragment, since RFC 9260, section 6.9, and RFC 8260, section 2.2.3,
identify one by its B and E bits.

Every case builds its own octets, so this belongs to the unit tier.

"""
from __future__ import annotations

import io
import struct
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import close_extractor, reimport_once_per_class

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a per-protocol field-by-field table.
__tier__ = 'LATEST'

#: SCTP common header: ports 2905 and 38412, verification tag 0x1234abcd, zero checksum.
COMMON = struct.pack('!HHII', 2905, 38412, 0x1234ABCD, 0)


def _flags(*, B: bool = False, E: bool = False) -> int:
    """The ``B`` and ``E`` bits of a DATA or I-DATA chunk's flags."""
    return (B << 1) | E


def data(tsn: int, payload: bytes, **bits: bool) -> bytes:
    """A DATA chunk (RFC 9260, section 3.3.1) on stream 1, SSN 7, PPID 60, padded."""
    chunk = struct.pack('!BBHIHHI', 0, _flags(**bits), 16 + len(payload), tsn, 1, 7, 60) + payload
    return chunk + bytes(-len(chunk) % 4)


def idata(tsn: int, payload: bytes, *, fsn: int = 0, **bits: bool) -> bytes:
    """An I-DATA chunk (RFC 8260, section 2.1) on stream 2, MID 9, PPID 60 or ``fsn``, padded."""
    field = 60 if bits.get('B') else fsn
    chunk = struct.pack('!BBHIHHII', 64, _flags(**bits), 20 + len(payload), tsn, 2, 0, 9, field) + payload
    return chunk + bytes(-len(chunk) % 4)


#: TSN 10 begins a message with ``hello``, and TSN 11 ends it with no user data.
DATA_BUNDLE = COMMON + data(10, b'hello', B=True) + data(11, b'', E=True)
#: The same message over I-DATA: FSN 0 with ``hello``, and FSN 1 with no user data.
IDATA_BUNDLE = COMMON + idata(10, b'hello', B=True) + idata(11, b'', fsn=1, E=True)
#: A lone DATA chunk with no user data and both B and E set, an unfragmented one.
DATA_WHOLE = COMMON + data(1, b'', B=True, E=True)
#: A lone I-DATA chunk with no user data and both B and E set.
IDATA_WHOLE = COMMON + idata(1, b'', B=True, E=True)


def _frame(sctp: bytes) -> bytes:
    """An Ethernet frame of IPv4, 192.0.2.1 to 198.51.100.1, carrying ``sctp``."""
    ipv4 = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(sctp), 1, 0x4000, 64, 132, 0,
                       bytes((192, 0, 2, 1)), bytes((198, 51, 100, 1))) + sctp
    return b'\xbb' * 6 + b'\xaa' * 6 + b'\x08\x00' + ipv4


def _pcap(*frames: bytes) -> bytes:
    """A little-endian microsecond Ethernet PCAP holding ``frames``, one second apart."""
    out = struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 0xFFFF, 1)
    for num, octets in enumerate(frames):
        out += struct.pack('<IIII', 1500000000 + num, 0, len(octets), len(octets)) + octets
    return out


class EmptyUserDataDissectionTests(unittest.TestCase):
    """A chunk with no user data parses, its ``data`` empty, beside its bundle."""

    @staticmethod
    def chunks(raw: bytes) -> 'list[Any]':
        """Every chunk of ``raw`` parsed as a whole SCTP packet, in order."""
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        return [chunk for (_, chunk) in SCTP(raw, len(raw)).info.chunks.items(multi=True)]

    def test_an_empty_data_chunk_keeps_its_fields(self) -> None:
        from pcapkit.const.sctp.chunk import Chunk

        first, empty = self.chunks(DATA_BUNDLE)
        self.assertEqual((first.length, first.tsn, first.data), (21, 10, b'hello'))
        self.assertEqual((empty.type, empty.length, empty.tsn, empty.stream_id, empty.stream_seq, empty.ppid),
                         (Chunk.Payload_Data, 16, 11, 1, 7, 60))
        self.assertEqual((empty.flags.B, empty.flags.E, empty.data), (False, True, b''))

    def test_an_empty_i_data_chunk_keeps_its_fields(self) -> None:
        from pcapkit.const.sctp.chunk import Chunk

        first, empty = self.chunks(IDATA_BUNDLE)
        self.assertEqual((first.length, first.fsn, first.ppid, first.data), (25, 0, 60, b'hello'))
        self.assertEqual((empty.type, empty.length, empty.tsn, empty.stream_id, empty.mid, empty.fsn),
                         (Chunk.Payload_Data_supporting_Interleaving, 20, 11, 2, 9, 1))
        self.assertEqual((empty.flags.B, empty.flags.E, empty.ppid, empty.data), (False, True, None, b''))

    def test_a_first_chunk_with_no_user_data_leaves_no_payload(self) -> None:
        from pcapkit.protocols.misc.no_payload.protocol import NoPayload
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        for name, raw in (('DATA', DATA_WHOLE), ('I-DATA', IDATA_WHOLE)):
            with self.subTest(chunk=name):
                proto = SCTP(raw, len(raw))
                self.assertEqual(proto.ppid, 60)
                self.assertIsInstance(proto.payload, NoPayload)

    def test_a_length_short_of_the_fixed_fields_is_reported(self) -> None:
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        # NOTE: each Length and its padding span the fixed fields, which the chunk list reads
        # short and reports (#3258); a shorter one runs the chunk list past its end first.
        for (kind, length, fields) in ((0, 13, 16), (0, 15, 16), (64, 17, 20), (64, 19, 20)):
            raw = COMMON + struct.pack('!BBH', kind, 3, length) + bytes(fields - 4)
            with self.subTest(kind=kind, length=length):
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    proto = SCTP(raw, len(raw))
                    self.assertEqual(SCTP.from_data(proto.info).data.hex(), raw.hex())
                warned = [str(item.message) for item in caught if 'Length disagrees' in str(item.message)]
                self.assertEqual(len(warned), 2, warned)  # the parse's and the rebuild's
                self.assertTrue(warned[0].startswith('Field chunks has an option whose Length'), warned)


class EmptyUserDataRoundTripTests(unittest.TestCase):
    """A chunk with no user data rebuilds as received, from octets and from its data model."""

    CASES = {
        'DATA bundle': DATA_BUNDLE,
        'I-DATA bundle': IDATA_BUNDLE,
        'unfragmented DATA': DATA_WHOLE,
        'unfragmented I-DATA': IDATA_WHOLE,
    }

    def test_parse_then_rebuild_is_byte_exact(self) -> None:
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        for name, raw in self.CASES.items():
            with self.subTest(case=name):
                proto = SCTP(raw, len(raw))
                self.assertEqual(proto.data, raw)
                self.assertEqual(SCTP.from_data(proto.info).data.hex(), raw.hex())

    def test_make_from_the_parsed_chunks_then_parse_is_byte_exact(self) -> None:
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        for name, raw in self.CASES.items():
            with self.subTest(case=name):
                chunks = SCTP(raw, len(raw)).info.chunks
                made = SCTP.from_fields(srcport=2905, dstport=38412, vtag=0x1234ABCD, chksum=bytes(4),
                                        chunks=chunks).data
                self.assertEqual(made.hex(), raw.hex())
                again = SCTP(made, len(made))
                self.assertEqual(again.info.chunks, chunks)
                self.assertEqual(SCTP.from_data(again.info).data.hex(), made.hex())


class EmptyFragmentReassemblyTests(unittest.TestCase):
    """An empty fragment is a reassembly record of its own; an unfragmented one is none."""

    def setUp(self) -> None:
        # SCTP reassembly swaps the descriptor in Extractor.__reassembly__['sctp']
        # for the class it names, and later classes read that entry.
        reimport_once_per_class(self, restore=True)

    def extract(self, *frames: bytes) -> 'Any':
        """Run the default engine over ``frames``, SCTP reassembly on, every frame stored."""
        from pcapkit import extract

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            extractor = extract(fin=io.BytesIO(_pcap(*frames)), store=True, reassembly=['sctp'])
        self.addCleanup(close_extractor, extractor)
        return extractor

    def test_an_empty_fragment_closes_its_message(self) -> None:
        from pcapkit.const.sctp.chunk import Chunk
        from pcapkit.protocols.transport.sctp.protocol import SCTP
        from pcapkit.toolkit import pcap as toolkit_pcap

        for (name, raw, chunk) in (('DATA', DATA_BUNDLE, Chunk.Payload_Data),
                                   ('I-DATA', IDATA_BUNDLE, Chunk.Payload_Data_supporting_Interleaving)):
            with self.subTest(chunk=name):
                extractor = self.extract(_frame(raw))
                frame, = extractor.frame
                self.assertIn(SCTP, frame)
                first, empty = toolkit_pcap.sctp_reassembly(frame)
                self.assertEqual((first.tsn, first.beginning, first.ending, first.payload),
                                 (10, True, False, b'hello'))
                self.assertEqual((empty.chunk, empty.tsn, empty.beginning, empty.ending, empty.payload),
                                 (chunk, 11, False, True, b''))
                message, = extractor.reassembly.sctp
                self.assertTrue(message.completed)
                self.assertEqual((message.chunk, message.tsn, message.ppid, message.payload),
                                 (chunk, (10, 11), 60, b'hello'))

    def test_an_unfragmented_empty_chunk_is_no_fragment(self) -> None:
        from pcapkit.protocols.transport.sctp.protocol import SCTP
        from pcapkit.toolkit import pcap as toolkit_pcap

        for name, raw in (('DATA', DATA_WHOLE), ('I-DATA', IDATA_WHOLE)):
            with self.subTest(chunk=name):
                extractor = self.extract(_frame(raw))
                frame, = extractor.frame
                self.assertIn(SCTP, frame)
                self.assertIsNone(toolkit_pcap.sctp_reassembly(frame))
                self.assertEqual(extractor.reassembly.sctp, ())


if __name__ == '__main__':
    unittest.main()
