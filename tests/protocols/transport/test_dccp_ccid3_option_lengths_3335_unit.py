# -*- coding: utf-8 -*-
"""DCCP CCID 3 options 192 and 194 of a Length other than 6 read on and warn (GitHub issue #3335).

RFC 4342 section 8 (Table 1) fixes the Length of Loss Event Rate (192, section 8.5)
and Receive Rate (194, section 8.3) at 6, and leaves Loss Intervals (193, section
8.6) variable; RFC 5622 repeats them for CCID 4. All three are CCID-specific codes,
which DCCP reads as unassigned options, so #3318's Length rule never reached them.
Through :mod:`pcapkit.utilities.conformance` (#3234) a parse now warns once and
reads the option by its Length, a rebuild gives the octets back and reports what its
parse did, and a construction is refused. Loss Intervals stays unchecked.

Under ``PCAPKIT_MIMIC`` every engine is as unset: ``dissect_options`` in
``epan/dissectors/packet-dccp.c`` at Wireshark v4.6.10 flags both with
``ei_dccp_option_len_bad`` and reads on, and neither DPKT nor Scapy reads DCCP.
Every case builds its own octets, so this is the unit tier.

"""
from __future__ import annotations

import contextlib
import re
import struct
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class
from tests.foundation import _roundtrip as wire

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): a per-protocol table of one rule per case.
__tier__ = 'LATEST'

#: Lengths RFC 4342 does not allow, by option type: the issue's, and one either side of 6.
BAD = {192: (2, 5, 7, 8), 194: (2, 5, 7, 8)}
#: The Length RFC 4342 fixes, by option type.
GOOD = {192: (6,), 194: (6,)}
#: Loss Intervals, at Lengths RFC 4342 leaves open.
VARIABLE = {193: (2, 5, 9, 11)}
#: DCCP-Data and DCCP-Ack, the packet types each case is carried on.
TYPES = (2, 3)
#: The engines ``PCAPKIT_MIMIC`` names.
ENGINES = ('wireshark', 'dpkt', 'scapy')


def option(code: int, length: int) -> bytes:
    """An option of type ``code`` and ``length``, its data octets counting up from 1."""
    return bytes([code, length]) + bytes(range(1, length - 1))


def packet(area: bytes, kind: int = 3) -> bytes:
    """A DCCP packet of type ``kind``, with 48-bit sequence numbers, carrying the options ``area``."""
    area += bytes(-len(area) % 4)
    ack = bytes(2) + (1).to_bytes(6, 'big') if kind != 2 else b''
    header = struct.pack('!HHBB', 40000, 5001, (16 + len(ack) + len(area)) // 4, 0) + b'\x00\x00'
    return header + bytes([(kind << 1) | 1, 0]) + (1).to_bytes(6, 'big') + ack + area


def fields(kind: int) -> 'dict[str, Any]':
    """The fields :func:`packet` gives a packet of type ``kind``, for a construction."""
    made = {'srcport': 40000, 'dstport': 5001, 'type': kind, 'seq': 1, 'checksum': b'\x00\x00'}
    if kind != 2:
        made['ack'] = 1
    return made


def message(code: int, length: int) -> str:
    """What a parse of an option of type ``code`` and ``length`` warns."""
    return f'DCCP: [Opt {code}] invalid length: {length}, not 6'


def cases(table: 'dict[int, tuple[int, ...]]') -> 'Iterator[tuple[int, int, int, bytes]]':
    """Each packet type, option type and Length of ``table``, and a packet carrying that option."""
    for kind in TYPES:
        for code, lengths in table.items():
            for length in lengths:
                yield kind, code, length, packet(option(code, length), kind)


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


def protocol_warnings(caught: 'list[warnings.WarningMessage]') -> 'list[str]':
    """The messages of the :class:`ProtocolWarning` among ``caught``."""
    from pcapkit.utilities.warnings import ProtocolWarning

    return [str(item.message) for item in caught if issubclass(item.category, ProtocolWarning)]


def read(data: bytes) -> 'tuple[Any, list[str], list[tuple[bytes, list[str]]]]':
    """Parse ``data`` as DCCP and rebuild it from its info and that info's dict, with what each warned of."""
    from pcapkit.protocols.transport.dccp.protocol import DCCP

    with warnings.catch_warnings(record=True) as parsed:
        warnings.simplefilter('always')
        proto = DCCP(data)
    rebuilds = []
    for source in (proto.info, proto.info.to_dict()):
        with warnings.catch_warnings(record=True) as rebuilt:
            warnings.simplefilter('always')
            octets = DCCP.from_data(source).data
        rebuilds.append((octets, protocol_warnings(rebuilt)))
    return proto, protocol_warnings(parsed), rebuilds


class CCID3OptionLengthTests(unittest.TestCase):
    """A Loss Event Rate or Receive Rate Length other than 6 is warned of, and refused on a construction."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_the_lookup_reaches_the_ccid_specific_codes(self) -> None:
        # Option names no CCID-specific code, so each is read as an unassigned member keyed by value.
        from pcapkit.const.dccp.option import Option
        from pcapkit.protocols.transport.dccp.const import OPTION_LENGTHS
        from pcapkit.protocols.transport.dccp.data import UnassignedOption
        from pcapkit.protocols.transport.dccp.protocol import DCCP

        for code in (192, 194):
            with self.subTest(code=code), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                schema = DCCP(packet(option(code, 5))).__header__.options[0]
                self.assertEqual((schema.type, schema.type.name), (code, 'CCID_specific_codes'))
                self.assertNotIn(code, Option._value2member_map_)
                self.assertEqual(OPTION_LENGTHS.get(schema.type), (6,))
                self.assertIs(type(DCCP(packet(option(code, 5))).info.options[code]), UnassignedOption)
        self.assertNotIn(193, OPTION_LENGTHS)

    def test_parse_reads_on_and_warns_once(self) -> None:
        from pcapkit.protocols.transport.dccp.protocol import DCCP

        for kind, code, length, data in cases(BAD):
            with self.subTest(type=kind, code=code, length=length):
                proto, parsed, rebuilds = read(data)
                self.assertEqual(parsed, [message(code, length)])
                option_ = proto.info.options[code]
                self.assertEqual((int(option_.type), option_.length), (code, length))
                self.assertEqual(option_.data, bytes(range(1, length - 1)))
                for octets, rebuilt in rebuilds:
                    self.assertEqual(octets.hex(), data.hex())
                    self.assertEqual(rebuilt, parsed)
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    self.assertEqual(DCCP.from_data(proto.info).info, proto.info)

    def test_the_options_after_it_are_read(self) -> None:
        proto, parsed, rebuilds = read(packet(option(192, 5) + option(194, 8) + option(41, 6)))
        options = proto.info.options
        self.assertEqual((options[192].data, options[194].data), (b'\x01\x02\x03', bytes(range(1, 7))))
        self.assertEqual(options[41].timestamp, 0x01020304)
        self.assertEqual(parsed, [message(192, 5), message(194, 8)])
        self.assertEqual(rebuilds[0][0], packet(option(192, 5) + option(194, 8) + option(41, 6)))

    def test_under_ipv4_the_layer_reads_on(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.transport.dccp.protocol import DCCP

        for kind, code, length, data in cases(BAD):
            with self.subTest(type=kind, code=code, length=length), \
                    warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                ip = IPv4(wire.ipv4(data, proto=33))
                self.assertIsInstance(ip.payload, DCCP)
                self.assertEqual(ip.payload.info.options[code].length, length)
                self.assertEqual(protocol_warnings(caught), [message(code, length)])

    def test_a_construction_is_refused(self) -> None:
        from pcapkit.protocols.transport.dccp.protocol import DCCP
        from pcapkit.utilities.exceptions import ProtocolError

        for kind, code, length, data in cases(BAD):
            with warnings.catch_warnings():
                warnings.simplefilter('ignore')
                parsed = DCCP(data).info.options
            made = (('parsed', parsed), ('octets', [option(code, length)]),
                    ('kwargs', [(code, {'data': bytes(range(1, length - 1))})]))
            for label, options in made:
                with self.subTest(type=kind, code=code, length=length, given=label), \
                        self.assertRaisesRegex(ProtocolError, re.escape(message(code, length))):
                    DCCP.from_fields(options=options, **fields(kind))

    def test_the_issue_reproduction(self) -> None:
        from pcapkit.protocols.transport.dccp.protocol import DCCP
        from pcapkit.utilities.exceptions import ProtocolError

        data = packet(bytes.fromhex('c005000009'), 2)
        self.assertEqual(read(data)[1], [message(192, 5)])
        for given, error in (([bytes([192, 5, 0, 0, 9])], message(192, 5)),
                             ([bytes([194, 8, 0, 0, 0, 9, 1, 2])], message(194, 8))):
            with self.subTest(given=given), self.assertRaisesRegex(ProtocolError, re.escape(error)):
                DCCP(options=given)

    def test_loss_intervals_stays_unchecked(self) -> None:
        from pcapkit.protocols.transport.dccp.protocol import DCCP

        for value in (None, *ENGINES):
            for kind, code, length, data in cases(VARIABLE):
                with self.subTest(mimic=value, type=kind, length=length), mimic(value):
                    proto, parsed, rebuilds = read(data)
                    self.assertEqual((parsed, rebuilds[0]), ([], (data, [])))
                    with warnings.catch_warnings(record=True) as caught:
                        warnings.simplefilter('always')
                        made = DCCP.from_fields(options=proto.info.options, **fields(kind))
                    self.assertEqual((made.data, protocol_warnings(caught)), (data, []))


class CCID3OptionLengthMimicTests(unittest.TestCase):
    """Under ``PCAPKIT_MIMIC``, each engine's row of the Mimic Mode table."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_every_engine_is_as_unset(self) -> None:
        from pcapkit.protocols.transport.dccp.protocol import DCCP
        from pcapkit.utilities.exceptions import ProtocolError

        for value in ENGINES:
            for kind, code, length, data in cases(BAD):
                with self.subTest(mimic=value, type=kind, code=code, length=length), mimic(value):
                    proto, parsed, rebuilds = read(data)
                    self.assertEqual(parsed, [message(code, length)])
                    self.assertEqual(rebuilds[0], (data, parsed))
                    with self.assertRaisesRegex(ProtocolError, re.escape(message(code, length))):
                        DCCP.from_fields(options=proto.info.options, **fields(kind))

    def test_a_length_of_six_is_the_control(self) -> None:
        from pcapkit.protocols.transport.dccp.protocol import DCCP

        for value in (None, *ENGINES):
            for kind, code, length, data in cases(GOOD):
                with self.subTest(mimic=value, type=kind, code=code), mimic(value):
                    proto, parsed, rebuilds = read(data)
                    self.assertEqual((parsed, rebuilds[0]), ([], (data, [])))
                    self.assertEqual(proto.info.options[code].data, b'\x01\x02\x03\x04')
                    made = DCCP.from_fields(options=proto.info.options, **fields(kind))
                    self.assertEqual(made.data, data)


if __name__ == '__main__':
    unittest.main()
