# -*- coding: utf-8 -*-
"""BGP-2 over TCP port 179 (#3749).

A ``BGPv2`` layer reads as one message, its header and the octets past it, which it
keeps raw, and rebuilds byte for byte, from its data model and from the fields it is
made of. Under ``PCAPKIT_MIMIC`` its header follows the engines, which read it as
BGP-4's. Through TCP, port 179 is bound to it here, as octets give ``BGPv4`` there.
Every octet string is built here.

"""
from __future__ import annotations

import contextlib
import struct
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import collect_protocol_warnings, mimic
from tests.foundation import _roundtrip as wire

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional, Union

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


def short(whole: bytes, fixed: int) -> 'list[bytes]':
    """``whole`` up to each Length short of the ``fixed`` octets of its Type's fixed fields."""
    return [msg(whole[18], whole[19:19 + size]) for size in range(fixed)]


def frame(raw: bytes) -> bytes:
    """``raw`` to TCP port 179 in an IPv4 datagram declaring all of it."""
    return wire.ipv4(wire.tcp(raw, seq=1, ack=1, dport=179), proto=6)


@contextlib.contextmanager
def port_179_to_bgpv2() -> 'Iterator[None]':
    """Bind TCP port 179 to ``BGPv2``, as the base gives octets ``BGPv4`` unless ``version`` names another."""
    from unittest import mock

    from pcapkit.corekit.module import ModuleDescriptor
    from pcapkit.protocols.transport.tcp.protocol import TCP

    member = ModuleDescriptor('pcapkit.protocols.application.bgpv2.protocol', 'BGPv2')
    with mock.patch.dict(TCP.__proto__, {179: member}):
        yield


KEEPALIVE = msg(4)
#: A BGP-2 UPDATE, which no BGP-4 parser reads (RFC 1163 section 4.3).
UPDATE = msg(2, bytes.fromhex('0007' '40010100' '400200') + bytes((192, 0, 2, 0)))
NOTIFICATION = msg(3, bytes((6, 0)))
MIMICS = (None, 'wireshark', 'dpkt', 'scapy')
ZERO_MARKER = 'invalid marker: ' + '00' * 16


class Refused(str):
    """The outcome of a parse refused, by its message."""


def outcomes(unset: 'Outcome', *, wireshark: 'Optional[Outcome]' = None,
             scapy: 'Optional[Outcome]' = None) -> 'dict[Optional[str], Outcome]':
    """The outcome under each value of ``PCAPKIT_MIMIC``: DPKT's as unset, another's as unset if not given."""
    return {None: unset, 'wireshark': unset if wireshark is None else wireshark, 'dpkt': unset,
            'scapy': unset if scapy is None else scapy}


#: Each message, and its outcome under each value of ``PCAPKIT_MIMIC``: the warnings of
#: its parse, or its parse :class:`Refused` (RFC 1163 sections 4.1, 4.4, 6.1 and 6.2).
CASES = (
    ('keepalive', KEEPALIVE, outcomes(())),
    # Wireshark and Scapy find no message there; RFC 1163 requires an OPEN's alone to be all ones.
    ('keepalive of a marker not all ones', msg(4, marker=ZEROS),
     outcomes((), wireshark=Refused(ZERO_MARKER), scapy=Refused(ZERO_MARKER))),
    ('open of a marker not all ones', open2(marker=ZEROS),
     outcomes((f'[Type 1] {ZERO_MARKER}',), wireshark=Refused(f'[Type 1] {ZERO_MARKER}'),
              scapy=Refused(f'[Type 1] {ZERO_MARKER}'))),
    # Wireshark flags the Length of a KEEPALIVE, an OPEN and a Type 6 message alone; Scapy none.
    ('keepalive of 20', msg(4, b'\x00'), outcomes(('[Type 4] invalid length: 20',), scapy=())),
    ('open of 4099', open2(code=1, auth=bytes(4074)), outcomes(('[Type 1] invalid length: 4099',), scapy=())),
    ('type 6 of 4099', msg(6, bytes(4080)),
     outcomes(('invalid message type: 6', '[Type 6] invalid length: 4099'),
              wireshark=('[Type 6] invalid length: 4099',), scapy=())),
    ('update of 4099', msg(2, bytes(4080)), outcomes(('[Type 2] invalid length: 4099',), wireshark=(), scapy=())),
    # Neither flags a Type.
    ('type 0', msg(0), outcomes(('invalid message type: 0',), wireshark=(), scapy=())),
    ('type 5', msg(5, bytes.fromhex('00010001')), outcomes(('invalid message type: 5',), wireshark=(), scapy=())),
    # No layout is known past these.
    ('header cut', KEEPALIVE[:18], outcomes(Refused('invalid format: 18 octet(s) for the header'))),
    ('length below 19', msg(4, length=18) + b'\x00', outcomes(Refused('invalid length: 18'))),
    ('length past the octets', msg(4, length=40), outcomes(Refused('length 40 past the 19 octet(s) on the wire'))),
    ('open short of its fixed fields', short(open2(), 6)[-1], outcomes(Refused('[Type 1] invalid length: 24'))),
    ('update short of its fixed fields', short(UPDATE, 2)[-1], outcomes(Refused('[Type 2] invalid length: 20'))),
    ('notification short of its fixed fields', short(NOTIFICATION, 2)[-1],
     outcomes(Refused('[Type 3] invalid length: 20'))),
    ('open of version 3', open2(version=3), outcomes(Refused('[Type 1] unsupported version: 3'))),
    ('open of version 4', open2(version=4), outcomes(Refused('[Type 1] unsupported version: 4'))),
    # The Types past their header, kept as raw octets.
    ('open', open2(), outcomes(())),
    ('update', UPDATE, outcomes(())),
    ('notification', NOTIFICATION, outcomes(())),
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
    """Each case reads, rebuilds and builds as its outcome under each value of ``PCAPKIT_MIMIC`` has it.

    Wireshark and Scapy read the header of BGP-2 as that of BGP-4, which RFC 1163
    lays out alike, so its Marker, Type and Length follow them; DPKT dispatches no
    TCP port to its BGP (#3298).

    """

    def test_each_case_under_each_engine(self) -> None:
        for label, raw, expected in CASES:
            for value in MIMICS:
                with self.subTest(case=label, mimic=value), mimic(value):
                    self.assertOutcome(raw, expected[value])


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

    def test_a_cut_open_of_another_version(self) -> None:
        """Is refused as a whole one is, once the capture holds its Version (#3234, #3842)."""
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2
        from pcapkit.utilities.exceptions import ProtocolError

        for version in (1, 3, 4):
            raw = open2(version=version)
            for keep, value in ((keep, value) for keep in range(len(raw) - 18) for value in MIMICS):
                with self.subTest(version=version, keep=keep, mimic=value), mimic(value):
                    if not keep:
                        self.assertEqual(BGPv2(raw[:19], len(raw)).info['__short_read__'], ('message', 0))
                        continue
                    with self.assertRaises(ProtocolError) as caught:
                        BGPv2(raw[:19 + keep], len(raw))
                    self.assertEqual(str(caught.exception), f'BGP-2: [Type 1] unsupported version: {version}')


class ClassfulFrameTests(ClassfulTestCase):
    """A message opening a TCP segment the capture cuts inside its frame (#3842)."""

    def parse(self, raw: bytes, keep: int) -> 'tuple[Any, list[str]]':
        """``raw`` to TCP port 179, its frame cut ``keep`` octets past its header, and its parse's
        warnings, which each rebuild repeats."""
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        packet = frame(raw)
        cut = packet[:len(packet) - len(raw) + 19 + keep]
        with port_179_to_bgpv2():
            with collect_protocol_warnings() as parsed:
                ipv4 = IPv4(cut, len(cut))
            with collect_protocol_warnings() as again:
                rebuilt = [IPv4.from_data(data).data for data in (ipv4.info, ipv4.info.to_dict())]
        self.assertEqual((rebuilt, again), ([cut] * 2, parsed * 2))
        return ipv4, parsed

    def assertRaw(self, raw: bytes, keep: int, error: str) -> None:  # pylint: disable=invalid-name
        """Check the TCP payload of ``raw`` cut ``keep`` octets past its header is kept ``Raw``, with ``error``."""
        ipv4, parsed = self.parse(raw, keep)
        self.assertEqual((str(ipv4.protochain), str(ipv4.payload.payload.info.error), parsed),
                         ('IPv4:TCP:Raw', f'BGP-2: {error}', []))

    def test_a_capture_cut_reads_short(self) -> None:
        for raw, keep, value in ((raw, keep, value) for raw in (open2(), UPDATE, NOTIFICATION)
                                 for keep in range(len(raw) - 19) for value in MIMICS):
            with self.subTest(type=raw[18], keep=keep, mimic=value), mimic(value):
                ipv4, parsed = self.parse(raw, keep)
                bgp = ipv4.payload.payload
                self.assertEqual((str(ipv4.protochain), parsed), ('IPv4:TCP:BGP-2', []))
                self.assertEqual((bgp.info['__short_read__'], bgp.info.message),
                                 (('message', keep), raw[19:19 + keep] + bytes(len(raw) - 19 - keep)))

    def test_a_length_short_of_the_fixed_fields(self) -> None:
        """Is refused, cut or whole, as BGP-4 refuses it: only the octets past a cut are the short read's."""
        for raw in (*short(open2(), 6), *short(UPDATE, 2), *short(NOTIFICATION, 2)):
            for keep, value in ((keep, value) for keep in range(len(raw) - 18) for value in MIMICS):
                with self.subTest(type=raw[18], length=len(raw), keep=keep, mimic=value), mimic(value):
                    self.assertRaw(raw, keep, f'[Type {raw[18]}] invalid length: {len(raw)}')

    def test_a_cut_open_of_a_marker_not_all_ones(self) -> None:
        """Warns, cut or whole, as the header the capture holds carries its Marker and Type;
        Wireshark and Scapy find no message there."""
        raw = open2(marker=ZEROS)
        for keep, value in ((keep, value) for keep in range(len(raw) - 18) for value in MIMICS):
            with self.subTest(keep=keep, mimic=value), mimic(value):
                if value in ('wireshark', 'scapy'):
                    self.assertRaw(raw, keep, f'[Type 1] {ZERO_MARKER}')
                    continue
                ipv4, parsed = self.parse(raw, keep)
                self.assertEqual((str(ipv4.protochain), parsed),
                                 ('IPv4:TCP:BGP-2', [f'BGP-2: [Type 1] {ZERO_MARKER}']))

    def test_a_cut_open_of_another_version(self) -> None:
        """Is refused as a whole one is, once the capture holds its Version (#3234)."""
        for version in (1, 3, 4):
            raw = open2(version=version)
            for keep, value in ((keep, value) for keep in range(1, len(raw) - 18) for value in MIMICS):
                with self.subTest(version=version, keep=keep, mimic=value), mimic(value):
                    self.assertRaw(raw, keep, f'[Type 1] unsupported version: {version}')


class ClassfulMakeTests(ClassfulTestCase):
    """Fields make each message, as :meth:`make` documents them."""

    def test_the_defaults(self) -> None:
        """A KEEPALIVE, of no octets past the header, which the Types of fixed fields refuse."""
        self.assertMakes(KEEPALIVE)
        for type_ in (1, 2, 3):
            self.assertRefuses(f'[Type {type_}] invalid length: 19', type=type_)

    def test_messages(self) -> None:
        self.assertMakes(open2(), type=1, message=open2()[19:])
        self.assertMakes(ZEROS + UPDATE[16:], marker=ZEROS, type=2, message=bytearray(UPDATE[19:]))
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
            (f'[Type 1] {ZERO_MARKER}', {'marker': ZEROS, 'type': 1, 'message': open2()[19:]}),
            ('[Type 1] unsupported version: 4', {'type': 1, 'message': open2(version=4)[19:]}),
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
