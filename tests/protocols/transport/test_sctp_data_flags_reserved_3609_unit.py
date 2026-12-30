# -*- coding: utf-8 -*-
"""GitHub issue #3609: an SCTP DATA chunk takes its flags' reserved bits as I-DATA's builder does.

A DATA chunk has one reserved field, the four ``Res`` bits of its Chunk Flags
(:rfc:`9260#section-3.3.1`), which its data model names ``flags.reserved``, and no
16-bit ``Reserved`` field, which an I-DATA chunk carries after its stream identifier
(:rfc:`8260#section-2.1`). ``SCTP._make_chunk_data`` takes the bits as
``flags_reserved``, or as a ``flags`` mapping's ``reserved``, as I-DATA's builder does,
and refuses ``reserved``, which names none of its fields. Every octet string is built
here.

"""
from __future__ import annotations

import unittest
from typing import TYPE_CHECKING

from tests._support import mimic

if TYPE_CHECKING:
    from typing import Any

#: SCTP common header with a zero checksum.
HEADER = '138813891122334400000000'

#: A DATA chunk whose Chunk Flags ``0x57`` hold the reserved bits ``0b0101`` with U, B
#: and E: TSN 1, stream 2, stream sequence number 3, PPID 60, user data ``61``.
DATA = '00570011' + '00000001' + '00020003' + '0000003c' + '61000000'


class DATAFlagsReservedTests(unittest.TestCase):
    """The reserved bits of a DATA chunk's flags are ``flags_reserved`` (#3609)."""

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
    def chunk() -> 'Any':
        """The parsed DATA chunk of :data:`DATA`."""
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        raw = bytes.fromhex(HEADER + DATA)
        return next(iter(SCTP(raw, len(raw)).info.chunks.values()))

    @staticmethod
    def fields(**extra: 'Any') -> 'dict[str, Any]':
        """The keywords of :data:`DATA` but its reserved bits, with ``extra``."""
        return dict(U=True, tsn=1, stream_id=2, stream_seq=3, ppid=60, data=b'a', **extra)

    def test_each_form_rebuilds_the_octets_parsed(self) -> None:
        from pcapkit.const.sctp.chunk import Chunk

        chunk = self.chunk()
        self.assertEqual((chunk.flags.reserved, chunk.flags.U, chunk.flags.B, chunk.flags.E), (5, True, True, True))
        forms = {
            'data model': [(Chunk.Payload_Data, chunk)],
            'model fields': [(Chunk.Payload_Data, dict(chunk.items()))],
            'to_dict()': [(Chunk.Payload_Data, chunk.to_dict())],
        }
        for name, form in forms.items():
            with self.subTest(form=name):
                self.assertEqual(self.build(form), DATA)

    def test_the_bits_are_written_under_either_name(self) -> None:
        """The ``Res`` bits are all set to 0 on transmit by default (:rfc:`9260#section-3.3.1`)."""
        from pcapkit.const.sctp.chunk import Chunk

        given = {
            'default': (self.fields(), '0007' + DATA[4:]),
            'builder keyword': (self.fields(flags_reserved=5), DATA),
            'model name': (self.fields(flags={'reserved': 5}), DATA),
        }
        for name, (kwargs, octets) in given.items():
            with self.subTest(form=name):
                self.assertEqual(self.build([(Chunk.Payload_Data, kwargs)]), octets)

    def test_reserved_names_no_field_and_is_refused(self) -> None:
        from pcapkit.const.sctp.chunk import Chunk
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        with self.assertRaises(UnexpectedKeyword) as caught:
            self.build([(Chunk.Payload_Data, self.fields(reserved=5))])
        self.assertEqual(str(caught.exception), f"SCTP: [Chunk {Chunk.Payload_Data}] unexpected keyword(s): "
                                                "'reserved' (did you mean 'flags_reserved'?)")

    def test_the_bits_under_both_names_are_refused(self) -> None:
        from pcapkit.const.sctp.chunk import Chunk
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        with self.assertRaisesRegex(UnexpectedKeyword, "'flags_reserved' and 'flags.reserved'"):
            self.build([(Chunk.Payload_Data, self.fields(flags_reserved=5, flags={'reserved': 5}))])

    def test_the_bits_refuse_what_four_cannot_hold(self) -> None:
        from pcapkit.const.sctp.chunk import Chunk
        from pcapkit.utilities.exceptions import ProtocolError

        code = Chunk.Payload_Data
        with self.assertRaises(ProtocolError) as caught:
            self.build([(code, self.fields(flags_reserved=0x10))])
        self.assertEqual(str(caught.exception), f'SCTP: invalid [Chunk {code}] flags_reserved: 16')


if __name__ == '__main__':
    unittest.main()
