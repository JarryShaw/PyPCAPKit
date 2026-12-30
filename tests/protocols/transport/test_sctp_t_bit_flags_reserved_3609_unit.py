# -*- coding: utf-8 -*-
"""GitHub issue #3609: SCTP ABORT and SHUTDOWN COMPLETE take their flags' reserved bits as ``flags_reserved``.

The Chunk Flags of an ABORT (:rfc:`9260#section-3.3.7`) and of a SHUTDOWN COMPLETE
(:rfc:`9260#section-3.3.13`) are seven reserved bits and the T bit, which the data
model names ``flags.reserved`` and ``flags.T``. ``SCTP._make_chunk_abort`` and
``SCTP._make_chunk_shutdown_complete`` take the bits as ``flags_reserved``, or as a
``flags`` mapping's ``reserved``, as the DATA and I-DATA builders do, and refuse
``reserved``, which names no field of either chunk. Every octet string is built here.

"""
from __future__ import annotations

import unittest
from typing import TYPE_CHECKING

from tests._support import mimic

if TYPE_CHECKING:
    from typing import Any

#: SCTP common header with a zero checksum.
HEADER = '138813891122334400000000'

#: Each chunk by its type's name: Chunk Flags whose reserved bits are ``0x15``, with
#: the T bit set on the ABORT and clear on the SHUTDOWN COMPLETE, and no error cause.
CHUNKS = {
    'Abort': ('062b0004', True),
    'Shutdown_Complete': ('0e2a0004', False),
}


class TBitFlagsReservedTests(unittest.TestCase):
    """The reserved bits of an ABORT's and a SHUTDOWN COMPLETE's flags are ``flags_reserved`` (#3609)."""

    def setUp(self) -> None:
        # An engine that reads the reserved bits set builds them (#4323).
        self.enterContext(mimic('wireshark'))

    @staticmethod
    def build(chunks: 'list') -> 'str':
        """The chunk area, in hex, of a packet built from ``chunks``."""
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        return SCTP.from_fields(srcport=5000, dstport=5001, vtag=0x11223344, chksum=b'\x00' * 4,
                                chunks=chunks).data[12:].hex()

    @staticmethod
    def chunks() -> 'list[tuple[Any, str, bool]]':
        """Each chunk type, with its octets of :data:`CHUNKS` and its T bit."""
        from pcapkit.const.sctp.chunk import Chunk

        return [(Chunk[name], octets, T) for name, (octets, T) in CHUNKS.items()]

    def test_each_form_rebuilds_the_octets_parsed(self) -> None:
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        for code, octets, T in self.chunks():
            raw = bytes.fromhex(HEADER + octets)
            chunk = next(iter(SCTP(raw, len(raw)).info.chunks.values()))
            self.assertEqual((chunk.flags.reserved, chunk.flags.T), (0x15, T))
            forms = {
                'data model': [(code, chunk)],
                'model fields': [(code, dict(chunk.items()))],
                'to_dict()': [(code, chunk.to_dict())],
            }
            for name, form in forms.items():
                with self.subTest(chunk=code.name, form=name):
                    self.assertEqual(self.build(form), octets)

    def test_the_bits_are_written_under_either_name(self) -> None:
        """The reserved bits are set to 0 on transmit by default.

        Both :rfc:`9260#section-3.3.7` and :rfc:`9260#section-3.3.13` have a sender write them so.

        """
        for code, octets, T in self.chunks():
            given = {
                'default': ({'T': T}, f'{octets[:2]}{int(T):02x}{octets[4:]}'),
                'builder keyword': ({'flags_reserved': 0x15, 'T': T}, octets),
                'model name': ({'flags': {'reserved': 0x15, 'T': T}}, octets),
            }
            for name, (kwargs, expected) in given.items():
                with self.subTest(chunk=code.name, form=name):
                    self.assertEqual(self.build([(code, kwargs)]), expected)

    def test_reserved_names_no_field_and_is_refused(self) -> None:
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        for code, _, _ in self.chunks():
            with self.subTest(chunk=code.name):
                with self.assertRaises(UnexpectedKeyword) as caught:
                    self.build([(code, {'reserved': 0x15})])
                self.assertEqual(str(caught.exception), f"SCTP: [Chunk {code}] unexpected keyword(s): "
                                                        "'reserved' (did you mean 'flags_reserved'?)")

    def test_the_bits_under_both_names_are_refused(self) -> None:
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        for code, _, _ in self.chunks():
            with self.subTest(chunk=code.name):
                with self.assertRaisesRegex(UnexpectedKeyword, "'flags_reserved' and 'flags.reserved'"):
                    self.build([(code, {'flags_reserved': 0x15, 'flags': {'reserved': 0x15}})])

    def test_the_bits_refuse_what_seven_cannot_hold(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for code, _, _ in self.chunks():
            for value in (-1, 0x80):
                with self.subTest(chunk=code.name, value=value):
                    with self.assertRaises(ProtocolError) as caught:
                        self.build([(code, {'flags_reserved': value})])
                    self.assertEqual(str(caught.exception), f'SCTP: invalid [Chunk {code}] flags_reserved: {value}')


if __name__ == '__main__':
    unittest.main()
