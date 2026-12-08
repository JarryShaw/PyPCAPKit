# -*- coding: utf-8 -*-
"""GitHub issue #3259: HOPOPT, MH, HIP and SCTP lists read an option on by its Length.

#3236 had :class:`~pcapkit.corekit.fields.collections.OptionField` end each option
where its Length says; #3259 wires the remaining lists. Each case below holds an
option whose Length disagrees with the layout its RFC fixes, followed by another
item, and checks that:

* the item after it is read where it begins;
* the parse warns once, through :func:`pcapkit.utilities.conformance.nonconforming`,
  and the reader no longer refuses the option;
* the option's data keeps the octets its Length declared as ``__declared__``, so
  ``from_data(info)`` and ``from_data(info.to_dict())`` rebuild the octets read;
* a construction from those octets is refused.

Every octet string is built here, by hand or from a well-formed construction.

"""
from __future__ import annotations

import struct
import unittest
from typing import TYPE_CHECKING

from tests._support import reimport_once_per_class
from tests.protocols._rebuild import reported

if TYPE_CHECKING:
    from typing import Any, Callable

#: Test tier (#1958): hand-picked round trips of each list wired.
__tier__ = 'ALL'

#: What a parse of an option whose Length disagrees with its fields warns.
WARNED = 'has an option whose Length disagrees with its fields: '


def hopopt(options: bytes) -> bytes:
    """A Hop-by-Hop Options header (RFC 8200 Section 4.3) of one word, carrying ``options``."""
    return bytes([59, 0]) + options


def mh_brr(options: bytes) -> bytes:
    """A Binding Refresh Request (RFC 6275 Section 6.1.2) carrying ``options``, a multiple of 8 octets."""
    return bytes([59, (8 + len(options)) // 8 - 1, 0, 0, 0, 0, 0, 0]) + options


def sctp_error(causes: bytes) -> bytes:
    """An SCTP packet (RFC 9260 Section 3) of one ERROR chunk (Section 3.3.10) carrying ``causes``."""
    return struct.pack('!HHII', 5000, 80, 0x11223344, 0) + struct.pack('!BBH', 9, 0, 4 + len(causes)) + causes


class OptionLengthTestCase(unittest.TestCase):
    """Helpers: parse a layer, check what it warns, its rebuilds and a construction."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def parse(self, parse: 'Callable[[bytes], Any]', raw: bytes) -> 'Any':
        """``raw`` parsed, which warns once that a Length disagrees and rebuilds as ``raw``."""
        with reported() as messages:
            layer = parse(raw)
        warned = [message for message in messages if message.startswith('warned: ')]
        self.assertEqual(len(warned), 1, messages)
        self.assertIn(WARNED, warned[0])

        cls = type(layer)
        with reported() as messages:
            self.assertEqual(bytes(cls.from_data(layer.info)).hex(), raw.hex())
        self.assertEqual(len([message for message in messages if WARNED in message and
                              message.startswith('warned: ')]), 1, messages)
        with reported():
            self.assertEqual(bytes(cls.from_data(layer.info.to_dict())).hex(), raw.hex())
        return layer

    def refused(self, build: 'Callable[[], Any]') -> None:
        """``build()``, a construction, is refused for the Length."""
        from pcapkit.utilities.exceptions import ProtocolError

        with self.assertRaisesRegex(ProtocolError, WARNED):
            build()


class HOPOPTOptionLengthTests(OptionLengthTestCase):
    """HOPOPT, RFC 8200 Section 4.2: ``Opt Data Len`` leaves out the type and itself."""

    @staticmethod
    def read(raw: bytes) -> 'Any':
        from pcapkit.protocols.internet.hopopt.protocol import HOPOPT
        return HOPOPT(raw, len(raw), extension=True)

    def test_a_length_past_the_fields(self) -> None:
        from pcapkit.const.ipv6.option import Option as Enum_Option
        from pcapkit.protocols.internet.hopopt.protocol import HOPOPT

        # Tunnel Encapsulation Limit, of Opt Data Len 1 (RFC 2473 Section 5.1), declaring 2:
        # its surplus octet is a Pad1's type, so a PadN follows it, not a Pad1.
        raw = hopopt(bytes.fromhex('040205000100'))
        options = list(self.parse(self.read, raw).info.options.values())
        self.assertEqual([(option.type, option.length) for option in options],
                         [(Enum_Option.Tunnel_Encapsulation_Limit, 4), (Enum_Option.PadN, 2)])
        self.assertEqual((options[0].limit, options[0]['__declared__']), (5, bytes.fromhex('04020500')))
        self.refused(lambda: HOPOPT.from_fields(next=59, options=[raw[2:6]], extension=True))

    def test_a_length_inside_the_fields(self) -> None:
        from pcapkit.const.ipv6.option import Option as Enum_Option

        # Router Alert, of Opt Data Len 2 (RFC 2711 Section 2.1), declaring 1.
        raw = hopopt(bytes.fromhex('050100010100'))
        options = list(self.parse(self.read, raw).info.options.values())
        self.assertEqual([(option.type, option.length) for option in options],
                         [(Enum_Option.Router_Alert, 3), (Enum_Option.PadN, 3)])
        self.assertEqual(options[0]['__declared__'], bytes.fromhex('050100'))

    def test_the_helper_stays_with_the_family(self) -> None:
        from pcapkit.protocols.internet.hopopt.schema import HOPOPT
        from pcapkit.protocols.internet.ipv6_ext.schema import option_length
        from pcapkit.protocols.internet.ipv6_opts.schema import IPv6_Opts

        self.assertIs(HOPOPT.__fields__['options'].option_length, option_length)
        self.assertIs(IPv6_Opts.__fields__['options'].option_length, option_length)


class MHOptionLengthTests(OptionLengthTestCase):
    """The Mobility Header, RFC 6275 Section 6.2.1: ``Option Length`` leaves out the type and itself."""

    @staticmethod
    def read(raw: bytes) -> 'Any':
        from pcapkit.protocols.internet.mh.protocol import MH
        return MH(raw, len(raw), extension=True)

    def test_a_length_past_the_fields(self) -> None:
        import datetime

        from pcapkit.const.mh.option import Option as Enum_Option
        from pcapkit.protocols.internet.mh.protocol import MH

        # Binding Refresh Advice, of Option Length 2 (RFC 6275 Section 6.2.4), declaring 3,
        # then a PadN of one octet.
        raw = mh_brr(bytes.fromhex('0203000a00010100'))
        options = list(self.parse(self.read, raw).info.options.values())
        self.assertEqual([option.type for option in options], [Enum_Option.Binding_Refresh_Advice, Enum_Option.PadN])
        self.assertEqual(options[0].interval, datetime.timedelta(seconds=40))
        self.assertEqual(options[0]['__declared__'], bytes.fromhex('0203000a00'))
        self.refused(lambda: MH.from_fields(next=59, type=0, checksum=b'\x00\x00',
                                            data={'options': [raw[8:]]}, extension=True))

    def test_a_length_inside_the_fields(self) -> None:
        from pcapkit.const.mh.option import Option as Enum_Option

        # The same option declaring 1, then a PadN of three octets.
        raw = mh_brr(bytes.fromhex('0201000103000000'))
        options = list(self.parse(self.read, raw).info.options.values())
        self.assertEqual([option.type for option in options], [Enum_Option.Binding_Refresh_Advice, Enum_Option.PadN])
        self.assertEqual(options[0]['__declared__'], bytes.fromhex('020100'))

    def test_a_sub_option(self) -> None:
        from pcapkit.const.mh.option import Option as Enum_Option
        from pcapkit.const.mh.qos_attribute import QoSAttribute as Enum_QoSAttribute
        from pcapkit.protocols.internet.mh.protocol import MH

        # A QoS option's Per-MN-Agg-Max-DL-Bit-Rate attribute, of Length 6 (RFC 7222
        # Section 4.2.1), declaring 7, then a PadN of five octets.
        rate = Enum_QoSAttribute.Per_MN_Agg_Max_DL_Bit_Rate
        with reported():
            made = MH.from_fields(next=59, type=0, checksum=b'\x00\x00', extension=True, data={
                'options': [(Enum_Option.Quality_of_Service, {'attributes': [(rate, {'rate': 1000})]})]})
        option = bytes(made.__header__.data.options[0])
        self.assertEqual(option[-8:], bytes.fromhex('01060000000003e8'))
        mutated = bytes([option[0], option[1] + 1]) + option[2:-7] + bytes([7]) + option[-6:] + b'\x00'
        raw = mh_brr(mutated + bytes.fromhex('01050000000000'))

        layer = self.parse(self.read, raw)
        attributes = list(layer.info.options[Enum_Option.Quality_of_Service].attributes.values())
        self.assertEqual((attributes[0].type, attributes[0].rate), (rate, 1000))
        self.assertEqual(attributes[0]['__declared__'], bytes.fromhex('0107000000000' + '3e800'))


class HIPParameterLengthTests(OptionLengthTestCase):
    """HIP, RFC 7401 Section 5.2.1: a parameter's Length leaves out its type, itself and its padding."""

    @staticmethod
    def read(raw: bytes) -> 'Any':
        from pcapkit.protocols.internet.hip.protocol import HIP
        return HIP(raw, len(raw), extension=True)

    @staticmethod
    def build(code: 'Any', **kwargs: 'Any') -> bytes:
        """A HIPv2 I1 packet (RFC 7401 Section 5.3.1) carrying one parameter of ``code``."""
        from pcapkit.protocols.internet.hip.protocol import HIP

        with reported():
            return bytes(HIP.from_fields(next=59, packet=1, version=2, checksum=b'\x00\x00', shit=1, rhit=2,
                                         parameters=[(code, kwargs)], extension=True))

    @staticmethod
    def declare(raw: bytes, length: int, contents: bytes) -> bytes:
        """``raw`` with its first parameter declaring ``length`` octets of ``contents``, padded to 8."""
        param = raw[40:42] + struct.pack('!H', length) + contents
        param += bytes(-len(param) % 8)
        return raw[:1] + bytes([(40 + len(param)) // 8 - 1]) + raw[2:40] + param

    def test_a_length_past_the_fields(self) -> None:
        from pcapkit.const.hip.parameter import Parameter as Enum_Parameter
        from pcapkit.protocols.internet.hip.protocol import HIP

        # ESP_INFO, of Length 12 (RFC 7402 Section 5.1.1), declaring 16.
        made = self.build(Enum_Parameter.ESP_INFO, index=1, old_spi=2, new_spi=3)
        self.assertEqual(made[42:44], b'\x00\x0c')
        raw = self.declare(made, 16, made[44:56] + b'\xaa' * 4)
        param = self.parse(self.read, raw).info.parameters[Enum_Parameter.ESP_INFO]
        self.assertEqual((param.index, param.old_spi, param.new_spi), (1, 2, 3))
        self.assertEqual(param['__declared__'], raw[40:])
        self.refused(lambda: HIP.from_fields(next=59, packet=1, version=2, checksum=b'\x00\x00', shit=1, rhit=2,
                                             parameters=[raw[40:]], extension=True))

    def test_a_length_inside_the_fields(self) -> None:
        from pcapkit.const.hip.parameter import Parameter as Enum_Parameter

        # The same parameter declaring 10: its new SPI ends inside the Length.
        made = self.build(Enum_Parameter.ESP_INFO, index=1, old_spi=2, new_spi=3)
        raw = self.declare(made, 10, made[44:54])
        param = self.parse(self.read, raw).info.parameters[Enum_Parameter.ESP_INFO]
        self.assertEqual(param['__declared__'], raw[40:56])

    def test_a_length_padding_to_the_fields(self) -> None:
        from pcapkit.const.hip.parameter import Parameter as Enum_Parameter

        # REG_FROM, of Length 20 (RFC 8004 Section 4.3), declaring 13: both pad to 24 octets,
        # so the padding its Length implies is what disagrees.
        made = self.build(Enum_Parameter.REG_FROM, port=1, protocol=17, address='2001:db8::1')
        self.assertEqual(made[42:44], b'\x00\x14')
        raw = self.declare(made, 13, made[44:57])
        param = self.parse(self.read, raw).info.parameters[Enum_Parameter.REG_FROM]
        self.assertEqual(param['__declared__'], raw[40:64])


class SCTPItemLengthTests(OptionLengthTestCase):
    """SCTP, RFC 9260 Section 3.2: an item's Length counts its header but not its padding."""

    @staticmethod
    def read(raw: bytes) -> 'Any':
        from pcapkit.protocols.transport.sctp.protocol import SCTP
        return SCTP(raw, len(raw))

    def causes(self, raw: bytes) -> 'list[Any]':
        """The causes of ``raw``'s ERROR chunk, read rather than kept raw."""
        chunk, = self.parse(self.read, raw).info.chunks.values()
        self.assertNotIsInstance(chunk.error, bytes)
        return [cause for _, cause in chunk.error.items(multi=True)]

    def test_a_length_past_the_fields(self) -> None:
        from pcapkit.const.sctp.cause_code import CauseCode as Enum_CauseCode
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        # Invalid Stream Identifier, of Length 8 (RFC 9260 Section 3.3.10.1), declaring 12,
        # then Out of Resource (Section 3.3.10.4).
        raw = sctp_error(bytes.fromhex('0001000c 00070000 aaaaaaaa 00040004'))
        causes = self.causes(raw)
        self.assertEqual([cause.code for cause in causes],
                         [Enum_CauseCode.Invalid_Stream_Identifier, Enum_CauseCode.Out_of_Resource])
        self.assertEqual((causes[0].stream_id, causes[0]['__declared__']),
                         (7, bytes.fromhex('0001000c00070000aaaaaaaa')))
        self.refused(lambda: SCTP.from_fields(srcport=5000, dstport=80, vtag=0x11223344, chksum=bytes(4),
                                              chunks=[(9, {'error': [raw[16:28]]})]))

    def test_a_length_inside_the_fields(self) -> None:
        from pcapkit.const.sctp.cause_code import CauseCode as Enum_CauseCode

        # The same cause declaring 6, padded to 8: it ends with its stream, so its reserved
        # octets are its padding.
        raw = sctp_error(bytes.fromhex('00010006 00070000 00040004'))
        causes = self.causes(raw)
        self.assertEqual([cause.code for cause in causes],
                         [Enum_CauseCode.Invalid_Stream_Identifier, Enum_CauseCode.Out_of_Resource])
        self.assertEqual(causes[0]['__declared__'], bytes.fromhex('0001000600070000'))

    def test_a_list_its_reader_refuses_keeps_the_surplus(self) -> None:
        # Missing Mandatory Parameter, its count of 1 (RFC 9260 Section 3.3.10.2) disagreeing
        # with a Length of 13: the list is kept raw (#3221), surplus and all.
        area = bytes.fromhex('0002000d 00000001 00070000 00000000')
        with reported():
            layer = self.read(sctp_error(area))
            self.assertEqual(next(iter(layer.info.chunks.values())).error, area)
            self.assertEqual(bytes(type(layer).from_data(layer.info)), sctp_error(area))

    def test_a_length_below_the_header_keeps_the_list_raw(self) -> None:
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        # A Length of 2 delimits nothing, so the list is kept raw on a parse and a construction.
        area = bytes.fromhex('00010002 00040004')
        with reported() as messages:
            self.assertEqual(next(iter(self.read(sctp_error(area)).info.chunks.values())).error, area)
            made = SCTP.from_fields(srcport=5000, dstport=80, vtag=0x11223344, chksum=bytes(4),
                                    chunks=[(9, {'error': [area]})])
        self.assertEqual((next(iter(made.info.chunks.values())).error, messages), (area, []))


class DeclaredLengthHelperTests(unittest.TestCase):
    """:mod:`pcapkit.corekit.schema.declared_length` on its own."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_a_cut_is_no_declared_length(self) -> None:
        from pcapkit.corekit.schema.declared_length import declared_octets
        from pcapkit.protocols.internet.ipv6_ext.schema import option_length
        from pcapkit.protocols.internet.hopopt.schema import HOPOPT

        # Router Alert cut inside its value: its Length is past the data, which is the cut's.
        with reported():
            option = HOPOPT.unpack(hopopt(bytes.fromhex('050200')), 5, {'__data_end__': True}).options[0]
        self.assertEqual(option.__dict__['__short_read__'], ('alert', 1))
        self.assertIsNone(declared_octets(option, option_length))

    def test_the_record_is_read_back(self) -> None:
        from pcapkit.corekit.schema.declared_length import keep_declared, replay_declared
        from pcapkit.protocols.data import Data

        class Item(Data):
            value: int

        item = Item(value=1)
        self.assertIs(keep_declared(item, None), item)
        self.assertIsNone(replay_declared(item))
        keep_declared(item, b'\x01\x02')
        self.assertEqual((replay_declared(item), replay_declared(item.to_dict())), (b'\x01\x02', b'\x01\x02'))
        self.assertEqual((list(item.to_dict()), repr(item)), (['value', '__declared__'], '<Item value=1>'))
        for other in (None, b'\x01', {'__declared__': 'x'}):
            with self.subTest(other=other):
                self.assertIsNone(replay_declared(other))


if __name__ == '__main__':
    unittest.main()
