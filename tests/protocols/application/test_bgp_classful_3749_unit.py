# -*- coding: utf-8 -*-
"""BGP-2 over TCP port 179 (#3749).

A ``BGPv2`` layer reads as one message, its header and the octets past it, which it
keeps raw, and rebuilds byte for byte, from its data model and from the fields it is
made of. Every octet string is built here.

"""
from __future__ import annotations

import struct
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import collect_protocol_warnings, mimic

if TYPE_CHECKING:
    from typing import Any, Optional, Union

    Outcome = Union[tuple[str, ...], 'Refused']

#: Test tier (#1958): hand-picked round-trip cases, not a sweep.
__tier__ = 'ALL'

MARKER = b'\xff' * 16
ZEROS = bytes(16)


def msg(type_: int, body: bytes = b'', *, marker: bytes = MARKER, length: 'Optional[int]' = None) -> bytes:
    """A message of ``type_`` carrying ``body`` (RFC 1163 section 4.1)."""
    return marker + struct.pack('!HB', 19 + len(body) if length is None else length, type_) + body


def open2(*, version: int = 2, code: int = 0, auth: bytes = b'', marker: bytes = MARKER) -> bytes:
    """A BGP-2 OPEN from AS 65001 of a Hold Time of 180 (RFC 1163 section 4.2)."""
    return msg(1, struct.pack('!BHHB', version, 65001, 180, code) + auth, marker=marker)


KEEPALIVE = msg(4)


class Refused(str):
    """The outcome of a parse refused, by its message."""


#: Each message, and its outcome: the warnings of its parse, or its parse
#: :class:`Refused` (RFC 1163 sections 4.1, 4.4 and 6.1).
CASES = (
    ('keepalive', KEEPALIVE, ()),
    ('keepalive of a marker not all ones', msg(4, marker=ZEROS), ()),
    ('keepalive of 20', msg(4, b'\x00'), ('[Type 4] invalid length: 20',)),
    ('type 0', msg(0), ('invalid message type: 0',)),
    ('type 5', msg(5, bytes.fromhex('00010001')), ('invalid message type: 5',)),
    ('update of 4099', msg(2, bytes(4080)), ('[Type 2] invalid length: 4099',)),
    ('header cut', KEEPALIVE[:18], Refused('invalid format: 18 octet(s) for the header')),
    ('length below 19', msg(4, length=18) + b'\x00', Refused('invalid length: 18')),
    ('length past the octets', msg(4, length=40), Refused('length 40 past the 19 octet(s) on the wire')),
    # The Types past their header, kept as raw octets.
    ('open', open2(), ()),
    ('update', msg(2, bytes.fromhex('0000')), ()),
    ('notification', msg(3, bytes((6, 0))), ()),
)


class ClassfulTestCase(unittest.TestCase):
    """Shared assertions."""

    def assertOutcome(self, raw: bytes, expected: 'Outcome') -> None:  # pylint: disable=invalid-name
        """Check ``raw`` reads, rebuilds and builds from its fields as ``expected`` has it."""
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2
        from pcapkit.utilities.exceptions import ProtocolError

        if isinstance(expected, Refused):
            with self.assertRaises(ProtocolError) as caught:
                BGPv2(raw)
            self.assertEqual(str(caught.exception), f'BGP-2: {expected}')
            return
        messages = tuple(f'BGP-2: {message}' for message in expected)
        with collect_protocol_warnings() as parsed:
            layer = BGPv2(raw)
        self.assertEqual((layer.data, tuple(parsed)), (raw, messages))
        for data in (layer.info, layer.info.to_dict()):
            with collect_protocol_warnings() as rebuilt:
                octets = BGPv2.from_data(data).data
            self.assertEqual((octets, tuple(rebuilt)), (raw, messages))
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            fields = BGPv2._make_data(layer.info)  # pylint: disable=protected-access
        if not messages:
            self.assertEqual(BGPv2.from_fields(**fields).data, raw)
            return
        with warnings.catch_warnings(), self.assertRaises(ProtocolError) as caught:
            warnings.simplefilter('ignore')
            BGPv2.from_fields(**fields)
        self.assertIn(str(caught.exception), messages)

    def assertMakes(self, raw: bytes, **fields: 'Any') -> None:  # pylint: disable=invalid-name
        """Check ``fields`` make ``raw``, and warn nothing."""
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2

        with self.subTest(raw=raw[:48].hex()), collect_protocol_warnings() as built:
            self.assertEqual(BGPv2.from_fields(**fields).data.hex(), raw.hex())
        self.assertEqual(built, [])

    def assertRefuses(self, message: str, /, **fields: 'Any') -> None:  # pylint: disable=invalid-name
        """Check ``fields`` make nothing, as ``message`` says."""
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2
        from pcapkit.utilities.exceptions import ProtocolError

        with self.subTest(message=message), warnings.catch_warnings():
            warnings.simplefilter('ignore')
            with self.assertRaises(ProtocolError) as caught:
                BGPv2.from_fields(**fields)
            self.assertEqual(str(caught.exception), f'BGP-2: {message}')


class ClassfulOutcomeTests(ClassfulTestCase):
    """Each case reads, rebuilds and builds alike under every value of ``PCAPKIT_MIMIC``.

    Wireshark and Scapy read every version by BGP-4's layout, and DPKT dispatches no
    TCP port to its BGP, so no engine reads these as their RFC lays them out (#3298).

    """

    def test_each_case_under_each_engine(self) -> None:
        for label, raw, expected in CASES:
            for value in (None, 'wireshark', 'dpkt', 'scapy'):
                with self.subTest(case=label, mimic=value), mimic(value):
                    self.assertOutcome(raw, expected)


class ClassfulMessageTests(ClassfulTestCase):
    """Each message reads as its header, and the octets past it."""

    def test_the_header(self) -> None:
        from pcapkit.const.bgpv2.message_type import MessageType
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2

        info = BGPv2(open2(code=1, auth=b'ab')).info
        self.assertEqual((info.marker, info.length, info.type, info.message),
                         (MARKER, 27, MessageType.OPEN, open2(code=1, auth=b'ab')[19:]))
        info = BGPv2(KEEPALIVE).info
        self.assertEqual((info.marker, info.length, info.type, info.message),
                         (MARKER, 19, MessageType.KEEPALIVE, b''))

    def test_the_rest_of_the_segment_stays_raw(self) -> None:
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2

        layer = BGPv2(open2() + KEEPALIVE)
        self.assertEqual((str(layer.protochain), layer.payload.data), ('BGP-2:Raw', KEEPALIVE))
        self.assertEqual(BGPv2.from_data(layer.info).data, open2() + KEEPALIVE)

    def test_a_capture_cut_reads_short(self) -> None:
        """Given the Length the frame holds, a cut message keeps the octets captured; on its
        own, the data ends the wire, and it is refused (#3835, #3842)."""
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2
        from pcapkit.utilities.exceptions import ProtocolError

        for raw in (open2(), msg(2, bytes.fromhex('0000')), msg(3, bytes((6, 0)))):
            body = raw[19:]
            for keep in range(len(body)):
                with self.subTest(type=raw[18], keep=keep):
                    with collect_protocol_warnings() as parsed:
                        layer = BGPv2(raw[:19 + keep], len(raw))
                        rebuilt = [BGPv2.from_data(data).data for data in (layer.info, layer.info.to_dict())]
                    self.assertEqual(parsed, [])
                    self.assertEqual((layer.data, layer.info.length, layer.info['__short_read__']),
                                     (raw[:19 + keep], len(raw), ('message', keep)))
                    self.assertEqual(layer.info.message, body[:keep] + bytes(len(body) - keep))
                    self.assertEqual(rebuilt, [raw[:19 + keep]] * 2)
                    with self.assertRaises(ProtocolError) as caught:
                        BGPv2(raw[:19 + keep])
                    self.assertEqual(str(caught.exception),
                                     f'BGP-2: length {len(raw)} past the {19 + keep} octet(s) on the wire')


class ClassfulMakeTests(ClassfulTestCase):
    """Fields make each message, as :meth:`make` documents them."""

    def test_the_defaults(self) -> None:
        """A KEEPALIVE, and any other Type of no octets past its header."""
        self.assertMakes(KEEPALIVE)
        for type_ in (1, 2, 3):
            self.assertMakes(msg(type_), type=type_)

    def test_messages(self) -> None:
        self.assertMakes(open2(), type=1, message=open2()[19:])
        self.assertMakes(open2(marker=ZEROS), marker=ZEROS, type=1, message=bytearray(open2()[19:]))
        self.assertMakes(KEEPALIVE + KEEPALIVE, total_length=19, payload=KEEPALIVE)

    def test_what_does_not_fit_is_refused(self) -> None:
        for message, fields in (
            (f'invalid marker: must be 16 octets, not {MARKER[:15]!r}', {'marker': MARKER[:15]}),
            ("invalid type: 'OPEN'", {'type': 'OPEN'}),
            ('invalid type: 256', {'type': 256}),
            ('length 20 is not the 19 octet(s) of the message', {'total_length': 20}),
            ('invalid length: 65536', {'total_length': 65536}),
            ("[Type 2] invalid message: 'x'", {'type': 2, 'message': 'x'}),
            ("[Type 1] invalid message: {'hold_time': 1}", {'type': 1, 'message': {'hold_time': 1}}),
            ('invalid message type: 5', {'type': 5}),
            ('[Type 4] invalid length: 20', {'type': 4, 'message': b'\x00'}),
        ):
            self.assertRefuses(message, **fields)


class ClassfulProtocolTests(ClassfulTestCase):
    """The member's own names, and the family it joins."""

    def test_its_names(self) -> None:
        """As Appendix 3 of RFC 1267 names it; ``id()`` the name RFC 1163 gives it."""
        from pcapkit.const.bgpv2.message_type import MessageType
        from pcapkit.protocols.application.bgp.protocol import BGP
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2

        layer = BGPv2(open2())
        self.assertTrue(issubclass(BGPv2, BGP))
        self.assertEqual((layer.name, layer.alias, BGPv2.id(), layer.info_name),
                         ('Border Gateway Protocol', 'BGP-2', ('BGP',), 'bgp'))
        self.assertEqual((layer.length, layer.type, layer.__length_hint__()), (25, MessageType.OPEN, 19))


if __name__ == '__main__':
    unittest.main()
