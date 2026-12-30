# -*- coding: utf-8 -*-
"""GitHub issue #3609: an SCTP I-DATA chunk rebuilds its reserved bits from its data model and ``to_dict()``.

An I-DATA chunk has two reserved fields (:rfc:`8260#section-2.1`): the four ``Res``
bits of its Chunk Flags, and the 16-bit ``Reserved`` field after the stream
identifier, which its data model names ``flags.reserved`` and ``reserved``.
``SCTP._make_chunk_i_data`` takes both under the model's names, the flag bits as
``flags_reserved``, or as a ``flags`` mapping's ``reserved``, and the field as
``reserved``, so a rebuild from the model's fields, or from its ``to_dict()``, keeps
both. Every octet string is built here.

"""
from __future__ import annotations

import unittest
from typing import TYPE_CHECKING

from tests._support import mimic

if TYPE_CHECKING:
    from typing import Any

#: SCTP common header with a zero checksum.
HEADER = '138813891122334400000000'

#: An I-DATA chunk of a whole message, whose Chunk Flags ``0x13`` hold a reserved bit
#: with B and E, and whose Reserved field is ``0xabcd``: TSN 1, stream 2, message 3,
#: PPID 60, user data ``616263``.
I_DATA = '40130017' + '00000001' + '0002abcd' + '00000003' + '0000003c' + '61626300'


class IDATAReservedTests(unittest.TestCase):
    """Both reserved fields of an I-DATA chunk survive a rebuild under the model's names (#3609)."""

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
        """The parsed I-DATA chunk of :data:`I_DATA`."""
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        raw = bytes.fromhex(HEADER + I_DATA)
        return next(iter(SCTP(raw, len(raw)).info.chunks.values()))

    @staticmethod
    def fields(**extra: 'Any') -> 'dict[str, Any]':
        """The keywords of :data:`I_DATA` but its reserved ones, with ``extra``."""
        return dict(tsn=1, stream_id=2, mid=3, ppid=60, data=b'abc', **extra)

    def test_the_parse_keeps_both_reserved_fields(self) -> None:
        chunk = self.chunk()
        self.assertEqual((chunk.flags.reserved, chunk.flags.B, chunk.flags.E, chunk.reserved), (1, True, True, 0xabcd))

    def test_each_form_rebuilds_the_octets_parsed(self) -> None:
        from pcapkit.const.sctp.chunk import Chunk

        code = Chunk.Payload_Data_supporting_Interleaving
        chunk = self.chunk()
        forms = {
            'data model': [(code, chunk)],
            'model fields': [(code, dict(chunk.items()))],
            'to_dict()': [(code, chunk.to_dict())],
        }
        for name, form in forms.items():
            with self.subTest(form=name):
                self.assertEqual(self.build(form), I_DATA)

    def test_the_model_names_build_the_chunk(self) -> None:
        from pcapkit.const.sctp.chunk import Chunk

        code = Chunk.Payload_Data_supporting_Interleaving
        given = {
            'builder keywords': self.fields(flags_reserved=1, reserved=0xabcd),
            'model names': self.fields(flags={'reserved': 1, 'B': True, 'E': True}, reserved=0xabcd),
        }
        for name, kwargs in given.items():
            with self.subTest(form=name):
                self.assertEqual(self.build([(code, kwargs)]), I_DATA)

    def test_the_sender_writes_both_as_zero(self) -> None:
        """Both fields MUST be set to 0 by the sender (:rfc:`8260#section-2.1`)."""
        from pcapkit.const.sctp.chunk import Chunk

        built = self.build([(Chunk.Payload_Data_supporting_Interleaving, self.fields())])
        self.assertEqual(built, '40030017' + '00000001' + '00020000' + I_DATA[24:])

    def test_the_flag_bits_under_both_names_are_refused(self) -> None:
        from pcapkit.const.sctp.chunk import Chunk
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        with self.assertRaisesRegex(UnexpectedKeyword, "'flags_reserved' and 'flags.reserved'"):
            self.build([(Chunk.Payload_Data_supporting_Interleaving,
                         self.fields(flags_reserved=1, flags={'reserved': 1}))])

    def test_each_field_refuses_what_it_cannot_hold(self) -> None:
        from pcapkit.const.sctp.chunk import Chunk
        from pcapkit.utilities.exceptions import ProtocolError

        code = Chunk.Payload_Data_supporting_Interleaving
        for name, value in (('flags_reserved', 0x10), ('reserved', 0x10000)):
            with self.subTest(field=name):
                with self.assertRaises(ProtocolError) as caught:
                    self.build([(code, self.fields(**{name: value}))])
                self.assertEqual(str(caught.exception), f'SCTP: invalid [Chunk {code}] {name}: {value!r}')


if __name__ == '__main__':
    unittest.main()
