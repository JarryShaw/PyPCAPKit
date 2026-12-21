# -*- coding: utf-8 -*-
"""GitHub issue #3890: what an ICMP message parsed on its own reads through ``carry_cut``.

The body of a message on its own ends with the data (#2848), and an extension object
or a CARD option ends where its own length does, so each is read through
``carry_cut``: the fields past that end are the cut its record holds, and the
message warns of its nonconformance rather than refusing a negative length.

"""

import io
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import mimic

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): hand-picked cases, not a sweep.
__tier__ = 'ALL'

#: A Destination Unreachable message with its unused octets zero, then the quoted packet.
UNREACHABLE = bytes.fromhex('0301' 'abcd' '00' '00' '0000') + b'invoking-packet'

#: The original datagram an error message quotes ahead of its extension structure.
FIELD = bytes.fromhex('4500001c00010000401100000a0000010a000002' '3039003500080000') + bytes(100)


def obj(class_num: int, c_type: int, payload: bytes) -> bytes:
    """An extension object: its length, Class-Num and C-Type, then ``payload`` (RFC 4884 section 8)."""
    return (4 + len(payload)).to_bytes(2, 'big') + bytes([class_num, c_type]) + payload


def structure(*objects: bytes) -> bytes:
    """An extension structure of version 2 and a zero checksum, then ``objects`` (RFC 4884 section 7)."""
    return bytes([0x20, 0]) + bytes(2) + b''.join(objects)


def outcome(packet: bytes) -> 'tuple[Any, list[str]]':
    """The short read of ``packet`` parsed on its own, or its refusal, and what it warns of."""
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
    from pcapkit.utilities.exceptions import ProtocolError

    with mimic(None), warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        try:
            layer = ICMPv4(io.BytesIO(packet), len(packet))  # type: ignore[call-arg]
        except ProtocolError as error:
            return f'refused: {error}', []
    return layer.info.get('__short_read__'), sorted(str(item.message) for item in caught)  # type: ignore[attr-defined]


class CaptureCutSiteTests(unittest.TestCase):
    """Each ``carry_cut`` site reads past its end as the cut, not as a negative length."""

    def test_a_body_cut_by_the_capture(self) -> None:
        for cut in (5, 6, 7):
            with self.subTest(cut=cut):
                self.assertEqual(outcome(UNREACHABLE[:cut]), (('data', cut - 4), []))

    def test_an_extension_object_its_pieces_run_past(self) -> None:
        # Time Exceeded, its length attribute 32 words, then an Interface Information
        # Object whose C-Type lays out an ifIndex its length of 4 leaves out.
        packet = bytes([11, 0, 0, 0, 0, 32, 0, 0]) + FIELD + structure(obj(2, 0x08, b''))
        self.assertEqual(outcome(packet), (None, [
            'ICMPv4: [TypeNo 11] [ClassNum 2] invalid format: the pieces its C-Type 0x08 lays out run past '
            'its length of 4']))

    def test_a_card_option_its_fields_run_past(self) -> None:
        # A CARD message of ICMP type 41 whose option of type 137 is a unit short of its fields.
        packet = bytes([41, 0, 0, 0, 0, 0, 0, 0]) + bytes([137, 1]) + bytes(6)
        self.assertEqual(outcome(packet), (None, [
            'ICMPv4: [TypeNo 41] [CARD 137] invalid option length: 8 octet(s), short of the fields of its type']))


if __name__ == '__main__':
    unittest.main()
