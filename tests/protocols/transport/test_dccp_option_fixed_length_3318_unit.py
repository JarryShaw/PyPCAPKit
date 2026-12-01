# -*- coding: utf-8 -*-
"""A DCCP option whose Length RFC 4340 does not allow its type reads on and warns (GitHub issue #3318).

RFC 4340 fixes the Length of NDP Count at 3 to 8 (section 7.7), Timestamp at 6
(section 13.1), Timestamp Echo at 6, 8 or 10 (section 13.3), Elapsed Time at 4 or 6
(section 13.2) and Data Checksum at 6 (section 9.3), as its option table in section
5.8 lists them. Every DCCP option field is sized by its Length, so any other Length
was read and built silently. It is a value rule the reader can read past, so through
:mod:`pcapkit.utilities.conformance` (#3234) a parse warns once and reads the option
by its Length, a rebuild gives the octets back and reports what its parse did, and a
construction is refused. An option the capture cuts stays refused.

Under ``PCAPKIT_MIMIC`` the site follows the engine as the Mimic Mode table has it,
checked against ``epan/dissectors/packet-dccp.c`` and ``epan/proto.c`` at Wireshark
v4.6.10, ``dpkt/ip.py`` and ``scapy/packet.py``. Every case builds its own octets, so
this is the unit tier.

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

#: What each warning names as the Lengths RFC 4340 allows, by option type.
ALLOWED = {37: '3 to 8', 41: '6', 42: '6, 8 or 10', 43: '4 or 6', 44: '6'}
#: Lengths RFC 4340 allows, by option type.
GOOD = {37: (3, 4, 5, 6, 7, 8), 41: (6,), 42: (6, 8, 10), 43: (4, 6), 44: (6,)}
#: Lengths it does not, by option type: the issue's, and one either side of each allowed.
BAD = {37: (2, 9, 10, 255), 41: (2, 3, 4, 5, 7, 8, 10), 42: (2, 4, 5, 7, 9, 11),
       43: (2, 3, 5, 7), 44: (2, 4, 5, 7, 9)}
#: The fields :func:`packet` gives, for a construction.
FIELDS = {'srcport': 40000, 'dstport': 5001, 'type': 3, 'seq': 1, 'ack': 1, 'checksum': b'\x00\x00'}
#: The engines ``PCAPKIT_MIMIC`` names.
ENGINES = ('wireshark', 'dpkt', 'scapy')


def option(code: int, length: int) -> bytes:
    """An option of type ``code`` and ``length``, its data octets counting up from 1."""
    return bytes([code, length]) + bytes(range(1, length - 1))


def packet(area: bytes) -> bytes:
    """A DCCP-Ack with 48-bit sequence numbers carrying the options ``area``, padded to a word."""
    area += bytes(-len(area) % 4)
    header = struct.pack('!HHBB', 40000, 5001, (24 + len(area)) // 4, 0) + b'\x00\x00'
    return header + bytes([(3 << 1) | 1, 0]) + (1).to_bytes(6, 'big') + bytes(2) + (1).to_bytes(6, 'big') + area


def message(code: int, length: int) -> str:
    """What a parse of an option of type ``code`` and ``length`` warns."""
    return f'DCCP: [Opt {code}] invalid length: {length}, not {ALLOWED[code]}'


def cases(table: 'dict[int, tuple[int, ...]]') -> 'Iterator[tuple[int, int, bytes]]':
    """Each option type and Length of ``table``, and a packet carrying that option."""
    for code, lengths in table.items():
        for length in lengths:
            yield code, length, packet(option(code, length))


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


class OptionLengthTests(unittest.TestCase):
    """A Length RFC 4340 does not allow is read on and warned of, and refused on a construction."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_parse_reads_on_and_warns_once(self) -> None:
        from pcapkit.protocols.transport.dccp.protocol import DCCP

        for code, length, data in cases(BAD):
            with self.subTest(code=code, length=length):
                proto, parsed, rebuilds = read(data)
                self.assertEqual(parsed, [message(code, length)])
                option_ = proto.info.options[code]
                self.assertEqual((int(option_.type), option_.length), (code, length))
                for octets, rebuilt in rebuilds:
                    self.assertEqual(octets.hex(), data.hex())
                    self.assertEqual(rebuilt, parsed)
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    self.assertEqual(DCCP.from_data(proto.info).info, proto.info)

    def test_the_option_is_read_by_its_length(self) -> None:
        # Each field takes the octets the Length gives it, and the options after it are read.
        area = (option(41, 4) + option(42, 7) + option(44, 4) + option(37, 9)
                + bytes([43, 4, 0, 7]))
        proto, parsed, rebuilds = read(packet(area))
        options = proto.info.options
        self.assertEqual(options[41].timestamp, 0x0102)
        self.assertEqual((options[42].timestamp, options[42].elapsed), (0x01020304, 0x05))
        self.assertEqual(options[44].checksum, b'\x01\x02')
        self.assertEqual(options[37].count, 0x01020304050607)
        self.assertEqual(options[43].elapsed, 7)
        self.assertEqual(parsed, [message(41, 4), message(42, 7), message(44, 4), message(37, 9)])
        self.assertEqual([octets for octets, _ in rebuilds], [packet(area)] * 2)

    def test_under_ipv4_the_layer_reads_on(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.transport.dccp.protocol import DCCP

        for code, length, data in cases(BAD):
            with self.subTest(code=code, length=length), warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                ip = IPv4(wire.ipv4(data, proto=33))
                self.assertIsInstance(ip.payload, DCCP)
                self.assertEqual(ip.payload.info.options[code].length, length)
                self.assertEqual(protocol_warnings(caught), [message(code, length)])

    def test_a_construction_is_refused(self) -> None:
        from pcapkit.const.dccp.option import Option
        from pcapkit.protocols.transport.dccp.protocol import DCCP
        from pcapkit.protocols.transport.dccp.schema import Timestamp
        from pcapkit.utilities.exceptions import ProtocolError

        for code, length, data in cases(BAD):
            with warnings.catch_warnings():
                warnings.simplefilter('ignore')
                parsed = DCCP(data).info.options
            for label, options in (('parsed', parsed), ('octets', [option(code, length)])):
                with self.subTest(code=code, length=length, given=label), \
                        self.assertRaisesRegex(ProtocolError, re.escape(message(code, length))):
                    DCCP.from_fields(options=options, **FIELDS)
        made = (('checksum', [(Option.Data_Checksum, {'checksum': b'\x01\x02'})], message(44, 4)),
                ('schema', [Timestamp(type=Option.Timestamp, length=8, timestamp=1)], message(41, 8)))
        for label, options, error in made:
            with self.subTest(given=label), self.assertRaisesRegex(ProtocolError, re.escape(error)):
                DCCP.from_fields(options=options, **FIELDS)

    def test_a_cut_option_stays_refused_without_a_warning(self) -> None:
        # On its own a header the data ends inside reads short, but an option cut short is still refused.
        from pcapkit.protocols.transport.dccp.protocol import DCCP
        from pcapkit.utilities.exceptions import ProtocolError

        data = packet(option(41, 10))
        for cut in (25, 26, 30):
            with self.subTest(cut=cut), warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                with self.assertRaises(ProtocolError):
                    DCCP(data[:cut])
                self.assertNotIn(message(41, 10), protocol_warnings(caught))

    def test_the_rule_binds_the_type_whatever_parses_it(self) -> None:
        # An ``__option__`` entry replacing a type's parser and maker leaves its Length rule in place.
        from pcapkit.const.dccp.option import Option
        from pcapkit.protocols.transport.dccp.data import UnassignedOption
        from pcapkit.protocols.transport.dccp.protocol import DCCP
        from pcapkit.protocols.transport.dccp.schema import Timestamp

        def parser(schema: 'Any', *, options: 'Any') -> 'Any':  # pylint: disable=unused-argument
            return UnassignedOption(type=schema.type, length=schema.length,
                                    data=schema.timestamp.to_bytes(schema.length - 2, 'big'))

        def maker(code: 'Any', opt: 'Any' = None, **kwargs: 'Any') -> 'Any':  # pylint: disable=unused-argument
            return Timestamp(type=code, length=opt.length, timestamp=int.from_bytes(opt.data, 'big'))

        self.addCleanup(DCCP.__option__.__setitem__, Option.Timestamp, DCCP.__option__[Option.Timestamp])
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            DCCP.register_option(Option.Timestamp, (parser, maker))
        data = packet(option(41, 4))
        proto, parsed, rebuilds = read(data)
        self.assertEqual(proto.info.options[41].data, b'\x01\x02')
        self.assertEqual((parsed, rebuilds[0]), ([message(41, 4)], (data, [message(41, 4)])))


class OptionLengthMimicTests(unittest.TestCase):
    """Under ``PCAPKIT_MIMIC``, each engine's row of the Mimic Mode table."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_every_engine_is_as_unset(self) -> None:
        from pcapkit.protocols.transport.dccp.protocol import DCCP
        from pcapkit.utilities.exceptions import ProtocolError

        for value in ENGINES:
            for code, length, data in cases(BAD):
                if (value, code, length) == ('wireshark', 37, 2):
                    continue
                with self.subTest(mimic=value, code=code, length=length), mimic(value):
                    proto, parsed, rebuilds = read(data)
                    self.assertEqual(parsed, [message(code, length)])
                    self.assertEqual(rebuilds[0], (data, parsed))
                    with self.assertRaisesRegex(ProtocolError, re.escape(message(code, length))):
                        DCCP.from_fields(options=proto.info.options, **FIELDS)

    def test_wireshark_refuses_an_ndp_count_of_no_octet(self) -> None:
        # ``dissect_options`` adds the zero-octet NDP Count, which ``get_uint64_value`` throws on.
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.transport.dccp.protocol import DCCP
        from pcapkit.utilities.exceptions import ProtocolError

        data = packet(option(37, 2))
        with mimic('wireshark'):
            with self.assertRaisesRegex(ProtocolError, re.escape(message(37, 2))):
                DCCP(data)
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                ip = IPv4(wire.ipv4(data, proto=33))
            self.assertEqual((type(ip.payload).__name__, protocol_warnings(caught)), ('Raw', []))
            with self.assertRaisesRegex(ProtocolError, re.escape(message(37, 2))):
                DCCP.from_fields(options=[option(37, 2)], **FIELDS)
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            info = DCCP(data).info
        with mimic('wireshark'), warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            self.assertEqual(DCCP.from_data(info).data, data)
        self.assertEqual(protocol_warnings(caught), [message(37, 2)])

    def test_the_lengths_rfc_4340_allows_are_the_control(self) -> None:
        from pcapkit.protocols.transport.dccp.protocol import DCCP

        for value in (None, *ENGINES):
            for code, length, data in cases(GOOD):
                with self.subTest(mimic=value, code=code, length=length), mimic(value):
                    proto, parsed, rebuilds = read(data)
                    self.assertEqual((parsed, rebuilds[0]), ([], (data, [])))
                    made = DCCP.from_fields(options=proto.info.options, **FIELDS)
                    self.assertEqual(made.data, data)


if __name__ == '__main__':
    unittest.main()
