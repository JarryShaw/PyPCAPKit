# -*- coding: utf-8 -*-
"""GitHub issue #3296: under :envvar:`PCAPKIT_MIMIC`, an item a Length disagrees with reads as the engine does.

:class:`~pcapkit.corekit.fields.collections.OptionField` ends such an item at its Length
and warns, as #3236, #3258 and #3259 have it unset. Under each engine, the list's
``length_mimic`` frames and reports it as that engine's source does, the item:

* *as unset*, where the engine flags it: warned of on a parse, refused on a construction;
* *accepted*, where it reads it by its Length silently: read and built silently;
* *by its fields*, where it reads it so silently: the next item read where they end,
  read and built silently, a rebuild writing the Length back;
* *refused*, where it throws or ends the read.

Each case below holds an item one Length off what its RFC fixes, under the engine whose
source the comment cites, and checks the parse, its rebuild from data and from
:obj:`dict`, and a construction. Every octet string is built here.

"""
from __future__ import annotations

import contextlib
import io
import os
import struct
import tempfile
import types
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class
from tests.protocols._rebuild import reported
from tests.protocols.misc.test_pcapng_option_length_extraction_3236_unit import capture
from tests.protocols.test_option_length_fixed_refusals_3258_unit import (ipv4, router_solicitation,
                                                                         sctp, tcp)
from tests.protocols.test_option_length_remaining_lists_3259_unit import hopopt, mh_brr, sctp_error

if TYPE_CHECKING:
    from typing import Any, Callable, Iterator, Optional

#: Test tier (#1958): hand-picked items of each list, under each engine.
__tier__ = 'ALL'

#: What a parse of an item whose Length disagrees with its fields warns.
WARNED = 'has an option whose Length disagrees with its fields: '


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


def ipv6_opts(options: bytes) -> bytes:
    """A Destination Options header (RFC 8200 Section 4.6) of one word, carrying ``options``."""
    return bytes([59, 0]) + options


class MimicTestCase(unittest.TestCase):
    """Helpers: read an item under an engine, and check the outcome its source gives."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def read(self, read: 'Callable[[bytes], Any]', raw: bytes, engine: 'Optional[str]',
             warned: int = 0) -> 'Any':
        """``raw`` read under ``engine``, warning ``warned`` times of a Length and rebuilding as ``raw``."""
        with mimic(engine):
            with reported() as messages:
                layer = read(raw)
            self.assertEqual(len(self.warnings(messages)), warned, messages)
            cls = type(layer)
            for data in (layer.info, layer.info.to_dict()):
                with reported() as messages:
                    self.assertEqual(bytes(cls.from_data(data)).hex(), raw.hex())
                self.assertLessEqual(len(self.warnings(messages)), warned, messages)
        return layer

    @staticmethod
    def warnings(messages: 'list[str]') -> 'list[str]':
        """The warnings of a Length among ``messages``."""
        return [message for message in messages if WARNED in message and message.startswith('warned: ')]

    def refused(self, call: 'Callable[[], Any]', engine: 'Optional[str]', message: str = WARNED) -> None:
        """``call()`` under ``engine`` is refused with ``message``, warning nothing of a Length first."""
        from pcapkit.utilities.exceptions import ProtocolError

        with mimic(engine), reported() as messages, self.assertRaisesRegex(ProtocolError, message):
            call()
        self.assertEqual(self.warnings(messages), [])

    def built(self, call: 'Callable[[], Any]', engine: 'Optional[str]') -> 'Any':
        """``call()`` under ``engine`` builds, warning nothing of a Length."""
        with mimic(engine), reported() as messages:
            made = call()
        self.assertEqual(self.warnings(messages), [])
        return made


class TCPTests(MimicTestCase):
    """TCP, RFC 9293 Section 3.2."""

    @staticmethod
    def parse(raw: bytes) -> 'Any':
        from pcapkit.protocols.transport.tcp.protocol import TCP
        return TCP(raw, len(raw))

    @staticmethod
    def build(options: 'list[Any]', flags: 'dict[str, bool]') -> 'Any':
        from pcapkit.protocols.transport.tcp.protocol import TCP
        return TCP.from_fields(srcport=1234, dstport=80, options=options, **flags)

    def test_the_issue_example(self) -> None:
        from pcapkit.const.tcp.option import Option as Enum_Option

        # MSS, of Length 4, declaring 5, then three NOPs. ``tcp_option_len_check`` flags it
        # (packet-tcp.c); ``TCP.unpack`` keeps the options raw (dpkt/tcp.py); and
        # ``TCPOptionsField.m2i`` steps over it by its Length (scapy/layers/inet.py).
        raw = tcp(bytes([2, 5, 0x05, 0xB4, 5, 1, 1, 1]))
        build = lambda: self.build([raw[20:25]], {'syn': True})  # noqa: E731
        self.read(self.parse, raw, 'wireshark', warned=1)
        self.refused(build, 'wireshark')
        for engine in ('dpkt', 'scapy'):
            with self.subTest(engine=engine):
                options = self.read(self.parse, raw, engine).info.options
                self.assertEqual([key for key, _ in options.items(multi=True)],
                                 [Enum_Option.Maximum_Segment_Size] + [Enum_Option.No_Operation] * 3)
                self.assertEqual(options[Enum_Option.Maximum_Segment_Size]['__declared__'], raw[20:25])
                self.assertEqual(bytes(self.built(build, engine))[20:25], raw[20:25])

    def test_a_kind_wireshark_has_no_dissector_for(self) -> None:
        # Partial Order Connection Permitted, of Length 2 (RFC 1693), declaring 3: no
        # ``tcp.option`` dissector is registered for kind 9, so ``dissect_tcpopt_unknown``
        # reads it by its Length silently (packet-tcp.c).
        raw = tcp(bytes([9, 3, 0, 1]))
        self.read(self.parse, raw, None, warned=1)
        self.read(self.parse, raw, 'wireshark')

    def test_a_multipath_subtype(self) -> None:
        # MP_FAIL, of Length 12 (RFC 8684 Section 3.7), declaring 9: ``dissect_tcpopt_mptcp``
        # reads its Data Sequence Number past the Length (packet-tcp.c).
        raw = tcp(bytes([30, 9, 0x60, 0]) + bytes(5), flags=0x10)
        self.refused(lambda: self.parse(raw), 'wireshark')
        self.read(self.parse, raw, 'dpkt', warned=0)

        # MP_CAPABLE, of Length 12 on a SYN (RFC 8684 Section 3.1), declaring 11 or 13: it reads
        # its version and flags alone, as neither is a length it reads keys for.
        for length in (11, 13):
            with self.subTest(length=length):
                raw = tcp(bytes([30, length, 0x01, 0x81]) + bytes(length - 4) + b'\x01')
                self.read(self.parse, raw, None, warned=1)
                self.read(self.parse, raw, 'wireshark')


class IPv4Tests(MimicTestCase):
    """IPv4, RFC 791 Section 3.1."""

    @staticmethod
    def parse(raw: bytes) -> 'Any':
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        return IPv4(raw, len(raw))

    @staticmethod
    def build(options: 'list[Any]') -> 'Any':
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        return IPv4.from_fields(protocol=253, src='1.2.3.4', dst='5.6.7.8', options=options, payload=b'')

    def test_a_length_past_the_fields(self) -> None:
        from pcapkit.const.ipv4.option_number import OptionNumber as Enum_OptionNumber

        # Router Alert, of Length 4 (RFC 2113 Section 2.1), declaring 5, its surplus a NOP.
        raw = ipv4(bytes.fromhex('9405000001'))
        build = lambda: self.build([raw[20:25]])  # noqa: E731

        # ``ip_fixed_option_header`` flags it (packet-ip.c).
        self.read(self.parse, raw, 'wireshark', warned=1)
        self.refused(build, 'wireshark')

        # ``IPOption_Router_Alert`` reads its four octets, and ``IPOption.extract_padding``
        # hands the fifth on as a NOP (scapy/layers/inet.py).
        options = self.read(self.parse, raw, 'scapy').info.options
        self.assertEqual([key for key, _ in options.items(multi=True)][:2],
                         [Enum_OptionNumber.RTRALT, Enum_OptionNumber.NOP])
        self.assertEqual(options[Enum_OptionNumber.RTRALT]['__declared__'], raw[20:24])
        self.built(build, 'scapy')

        # ``IP.unpack`` keeps the options raw (dpkt/ip.py).
        options = self.read(self.parse, raw, 'dpkt').info.options
        self.assertEqual(options[Enum_OptionNumber.RTRALT]['__declared__'], raw[20:25])

    def test_a_length_inside_the_fields(self) -> None:
        # The same option declaring 3: its dissector reads the value past the Length
        # ``dissect_ip_options`` hands it (packet-ip.c).
        raw = ipv4(bytes.fromhex('940300') + bytes.fromhex('0101'))
        self.read(self.parse, raw, None, warned=1)
        self.refused(lambda: self.parse(raw), 'wireshark')

        # A Quick-Start option, which Scapy has no class for, is read by its Length.
        raw = ipv4(bytes.fromhex('190700000000') + bytes.fromhex('0101'))
        self.read(self.parse, raw, 'scapy')


class IPv6OptionTests(MimicTestCase):
    """HOPOPT and IPv6-Opts, RFC 8200 Section 4.2."""

    @staticmethod
    def parse(raw: bytes) -> 'Any':
        from pcapkit.protocols.internet.ipv6_opts.protocol import IPv6_Opts
        return IPv6_Opts(raw, len(raw), extension=True)

    @staticmethod
    def parse_hopopt(raw: bytes) -> 'Any':
        from pcapkit.protocols.internet.hopopt.protocol import HOPOPT
        return HOPOPT(raw, len(raw), extension=True)

    def test_a_length_past_the_fields(self) -> None:
        from pcapkit.protocols.internet.ipv6_opts.protocol import IPv6_Opts

        # Tunnel Encapsulation Limit, of Opt Data Len 1 (RFC 2473 Section 5.1), declaring 2.
        raw = ipv6_opts(bytes.fromhex('040205000100'))
        build = lambda: IPv6_Opts.from_fields(next=59, options=[raw[2:6]], extension=True)  # noqa: E731

        # ``dissect_opts`` flags the octet it leaves (packet-ipv6.c).
        self.read(self.parse, raw, 'wireshark', warned=1)
        self.refused(build, 'wireshark')

        # ``IP6OptsHeader.unpack`` steps over it by its Length (dpkt/ip6.py), and so does
        # ``HBHOptUnknown``, Scapy having no class for it (scapy/layers/inet6.py).
        for engine in ('dpkt', 'scapy'):
            with self.subTest(engine=engine):
                self.read(self.parse, raw, engine)
                self.built(build, engine)

    def test_a_length_inside_the_fields(self) -> None:
        from pcapkit.const.ipv6.option import Option as Enum_Option

        # Router Alert, of Opt Data Len 2 (RFC 2711 Section 2.1), declaring 1, then a PadN.
        for parse, raw in ((self.parse, ipv6_opts(bytes.fromhex('050100010100'))),
                           (self.parse_hopopt, hopopt(bytes.fromhex('050100010100')))):
            with self.subTest(header=raw.hex()):
                # ``dissect_opts`` flags it and goes on at its Length (packet-ipv6.c).
                options = list(self.read(parse, raw, 'wireshark', warned=1).info.options.values())
                self.assertEqual([option.type for option in options], [Enum_Option.Router_Alert, Enum_Option.PadN])

                self.assertEqual([option.length for option in options], [3, 3])

                # ``RouterAlert`` reads its value past the Length, and its ``extract_padding``
                # hands on what follows it, a PadN of two octets (scapy/layers/inet6.py).
                options = list(self.read(parse, raw, 'scapy').info.options.values())
                self.assertEqual([(option.type, option.length) for option in options],
                                 [(Enum_Option.Router_Alert, 3), (Enum_Option.PadN, 2)])
                self.assertEqual(options[0]['__declared__'], raw[2:6])

    def test_fields_past_the_data(self) -> None:
        # A Jumbo Payload option declaring 0 at the end of the data, its value past it:
        # reading it throws (packet-ipv6.c).
        raw = ipv6_opts(bytes.fromhex('01000000c200'))
        self.read(self.parse, raw, None, warned=1)
        self.refused(lambda: self.parse(raw), 'wireshark')

    def test_a_line_identification_option(self) -> None:
        # A Line Identification option, its Line ID of 5 octets in an Opt Data Len of 1:
        # ``dissect_opt_lio`` clamps the Line ID to the Length silently (packet-ipv6.c).
        raw = ipv6_opts(bytes.fromhex('8c0105') + bytes.fromhex('010100'))
        self.read(self.parse, raw, None, warned=1)
        self.read(self.parse, raw, 'wireshark')


class NeighborDiscoveryTests(MimicTestCase):
    """ICMPv6 Neighbor Discovery, RFC 4861 Section 4.6."""

    @staticmethod
    def parse(raw: bytes) -> 'Any':
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        return ICMPv6(raw, len(raw))

    def test_a_length_past_the_fields(self) -> None:
        from pcapkit.const.icmpv6.nd_option import NDOption as Enum_NDOption

        # MTU, of Length 1 (RFC 4861 Section 4.6.4), declaring 2, its surplus a Source
        # Link-Layer Address option.
        surplus = bytes.fromhex('0101') + bytes(range(6))
        raw = router_solicitation(bytes.fromhex('0502000000000500') + surplus)

        # ``dissect_icmpv6_nd_opt`` flags the octets it leaves (packet-icmpv6.c), and
        # ``ICMP6`` reads no option (dpkt/icmp6.py).
        for engine in ('wireshark', 'dpkt'):
            with self.subTest(engine=engine):
                options = self.read(self.parse, raw, engine, warned=1).info.options
                self.assertEqual([key for key, _ in options.items(multi=True)], [Enum_NDOption.MTU])

        # ``ICMPv6NDOptMTU`` reads its eight octets and hands the rest on (scapy/layers/inet6.py).
        options = self.read(self.parse, raw, 'scapy').info.options
        self.assertEqual([key for key, _ in options.items(multi=True)],
                         [Enum_NDOption.MTU, Enum_NDOption.Source_Link_layer_Address])

    def test_a_length_inside_the_fields(self) -> None:
        # Prefix Information, of Length 4 (RFC 4861 Section 4.6.2), declaring 3:
        # ``dissect_icmpv6_nd_opt`` reads its fields on and goes on at its Length silently.
        raw = router_solicitation(bytes.fromhex('0303') + bytes(22) + bytes.fromhex('0101') + bytes(range(6)))
        self.read(self.parse, raw, None, warned=1)
        self.read(self.parse, raw, 'wireshark')


class SCTPTests(MimicTestCase):
    """SCTP, RFC 9260 Section 3.2."""

    @staticmethod
    def parse(raw: bytes) -> 'Any':
        from pcapkit.protocols.transport.sctp.protocol import SCTP
        return SCTP(raw, len(raw))

    def test_a_shutdown_inside_its_fields(self) -> None:
        # SHUTDOWN, of Length 8 (RFC 9260 Section 3.3.8), declaring 4, then a COOKIE ACK:
        # ``dissect_shutdown_chunk`` reads its TSN past the Length (packet-sctp.c).
        raw = sctp(bytes.fromhex('07000004') + bytes.fromhex('0b000004'))
        self.read(self.parse, raw, None, warned=1)
        self.refused(lambda: self.parse(raw), 'wireshark')

        # ``SCTP.unpack`` steps over it by its Length (dpkt/sctp.py).
        self.read(self.parse, raw, 'dpkt')

    def test_a_chunk_past_its_fields(self) -> None:
        # COOKIE ACK, of Length 4 (RFC 9260 Section 3.3.12), declaring 8: no dissector flags
        # its surplus (packet-sctp.c).
        raw = sctp(bytes.fromhex('0b000008') + bytes(4) + bytes.fromhex('0b000004'))
        self.read(self.parse, raw, None, warned=1)
        for engine in ('wireshark', 'dpkt', 'scapy'):
            with self.subTest(engine=engine):
                self.read(self.parse, raw, engine)

    def test_a_parameter_its_fields_overrun(self) -> None:
        # An INIT's IPv4 Address parameter, of Length 8 (RFC 9260 Section 3.3.2.1), declaring
        # 4: reading its address throws, so the list is kept raw, as a refused item keeps it.
        init = bytes.fromhex('01000018') + struct.pack('!IIHHI', 1, 0x10000, 1, 1, 1)
        raw = sctp(init + bytes.fromhex('00050004') + bytes.fromhex('80000004'))
        self.read(self.parse, raw, None, warned=1)
        layer = self.read(self.parse, raw, 'wireshark')
        self.assertIsInstance(layer.__header__.chunks[0].parameters[0], bytes)

        # DPKT reads no parameter, and Scapy reads it by its Length within the INIT.
        self.read(self.parse, raw, 'dpkt', warned=1)
        layer = self.read(self.parse, raw, 'scapy')
        self.assertNotIsInstance(layer.__header__.chunks[0].parameters[0], bytes)

    def test_an_error_cause(self) -> None:
        # An ERROR chunk's Invalid Stream Identifier cause, of Length 8 (RFC 9260 Section
        # 3.3.10.1), declaring 9: ``dissect_error_causes`` hands it on padded, and flags none
        # (packet-sctp.c); neither DPKT nor Scapy reads a cause.
        raw = sctp_error(bytes.fromhex('00010009') + bytes(8) + bytes.fromhex('00040004'))
        self.read(self.parse, raw, 'wireshark')
        for engine in ('dpkt', 'scapy'):
            with self.subTest(engine=engine):
                self.read(self.parse, raw, engine, warned=1)

    def test_a_framed_item_lies_within_the_chunk(self) -> None:
        from pcapkit.protocols.transport.sctp.schema import NestedOptionField

        # An item an engine framed by its fields still lies within its chunk's Length.
        octets = {'type': b'\x00\x05', 'length': b'\x00\x04', 'address': bytes(4)}
        item: 'Any' = types.SimpleNamespace(length=4, __fields_framed__=True, __buffer__=octets)
        self.assertTrue(NestedOptionField._within([item], 8, 8))  # pylint: disable=protected-access
        self.assertFalse(NestedOptionField._within([item], 6, 8))  # pylint: disable=protected-access


class PCAPNGTests(MimicTestCase):
    """PCAP-NG, draft-ietf-opsawg-pcapng-06 section 3.5."""

    def extract(self, kind: str, area: bytes, engine: 'Optional[str]') -> 'tuple[Any, list[str]]':
        """A file holding ``area`` in the block of ``kind`` extracted under ``engine``."""
        import pcapkit

        with tempfile.TemporaryDirectory(prefix='pcapkit-3296-') as tmp:
            path = os.path.join(tmp, 'options.pcapng')
            with open(path, 'wb') as file:
                file.write(b''.join(capture(kind, area).values()))
            with mimic(engine), reported() as messages:
                extractor = pcapkit.extract(fin=path, store=True)
        return extractor.engine._ctx_list[0], messages  # pylint: disable=protected-access

    def outcome(self, kind: str, area: bytes, engine: 'Optional[str]') -> str:
        """``'unset'``, ``'accept'`` or ``'refuse'``, as the block's area reads under ``engine``."""
        _, messages = self.extract(kind, area, engine)
        if any('kept as captured' in message for message in messages):
            return 'refuse'
        return 'unset' if self.warnings(messages) else 'accept'

    def test_an_interface_option(self) -> None:
        # ``if_tsresol``, of Length 1 (section 4.2), declaring 2: ``pcapng_process_uint8_option``
        # skips it (wiretap/pcapng.c), ``Reader.__init__`` fails to unpack it (dpkt/pcapng.py),
        # and ``_read_block_idb`` warns of it (scapy/utils.py).
        area = struct.pack('<HH', 9, 2) + bytes.fromhex('0600 0000') + bytes(4)
        self.assertEqual({engine: self.outcome('idb', area, engine) for engine in (None, 'wireshark', 'dpkt', 'scapy')},
                         {None: 'unset', 'wireshark': 'accept', 'dpkt': 'refuse', 'scapy': 'unset'})

    def test_a_packet_option(self) -> None:
        # ``epb_flags``, of Length 4 (section 4.3), declaring 3: ``pcapng_process_packet_block_option``
        # returns ``WTAP_ERR_BAD_FILE`` (wiretap/pcapng.c), and ``_read_block_epb`` raises
        # ``EOFError`` (scapy/utils.py), while ``PcapngOption.unpack`` reads it (dpkt/pcapng.py).
        area = struct.pack('<HH', 2, 3) + bytes.fromhex('010000 00') + bytes(4)
        self.assertEqual({engine: self.outcome('epb', area, engine) for engine in (None, 'wireshark', 'dpkt', 'scapy')},
                         {None: 'unset', 'wireshark': 'refuse', 'dpkt': 'accept', 'scapy': 'refuse'})

    def test_an_end_record(self) -> None:
        from pcapkit.const.pcapng.option_type import OptionType as Enum_OptionType

        # An NRB end record, of Length 0 (section 4.5), declaring 4:
        # ``pcapng_read_name_resolution_block`` reads the options right after its header
        # (wiretap/pcapng.c), here an ``opt_comment``.
        records = struct.pack('<HH', 0, 4) + struct.pack('<HH', 1, 4) + b'abcd' + bytes(4)
        context, messages = self.extract('records', records, None)
        self.assertTrue(self.warnings(messages), messages)
        context, messages = self.extract('records', records, 'wireshark')
        self.assertEqual([message for message in messages if WARNED in message or 'captured' in message], [])
        names = context.names[0]
        self.assertEqual([option.type for option in names.options.values()][:1], [Enum_OptionType.opt_comment])

    def test_an_empty_epb_flags(self) -> None:
        # ``epb_flags`` declaring 0, measured on Scapy: ``_read_block_epb`` skips an empty value,
        # where it raises ``EOFError`` for one of another size (scapy/utils.py).
        area = struct.pack('<HH', 2, 0) + bytes(4)
        self.assertEqual(self.outcome('epb', area, 'scapy'), 'accept')
        area = struct.pack('<HH', 2, 3) + bytes.fromhex('010000 00') + bytes(4)
        self.assertEqual(self.outcome('epb', area, 'scapy'), 'refuse')


class MobilityHeaderTests(MimicTestCase):
    """The Mobility Header, RFC 6275 Section 6.2.1."""

    @staticmethod
    def parse(raw: bytes) -> 'Any':
        from pcapkit.protocols.internet.mh.protocol import MH
        return MH(raw, len(raw), extension=True)

    def test_a_length_past_the_fields(self) -> None:
        from pcapkit.const.mh.option import Option as Enum_Option
        from pcapkit.protocols.internet.mh.protocol import MH

        # Binding Refresh Advice, of Option Length 2 (RFC 6275 Section 6.2.4), declaring 3,
        # then a PadN of one octet. ``mip6_fixed_option_header`` flags it (packet-mip6.c).
        raw = mh_brr(bytes.fromhex('0203000a00010100'))
        build = lambda: MH.from_fields(next=59, type=0, checksum=b'\x00\x00',  # noqa: E731
                                       data={'options': [raw[8:]]}, extension=True)
        self.read(self.parse, raw, 'wireshark', warned=1)
        self.refused(build, 'wireshark')

        # ``MIP6OptBRAdvice`` reads its four octets, ``_MIP6OptAlign.extract_padding`` handing
        # the surplus on as a Pad1 (scapy/layers/inet6.py).
        options = list(self.read(self.parse, raw, 'scapy').info.options.values())
        self.assertEqual([option.type for option in options][:2],
                         [Enum_Option.Binding_Refresh_Advice, Enum_Option.Pad1])
        self.built(build, 'scapy')

        # DPKT reads no Mobility Header (dpkt/ip6.py).
        self.read(self.parse, raw, 'dpkt', warned=1)

    def test_wireshark_by_type(self) -> None:
        # A GRE Key option, of Option Length 6 (RFC 5845 Section 3.1), declaring 7: its
        # dissector checks a minimum alone (packet-mip6.c).
        raw = mh_brr(bytes.fromhex('2107 0000 00000001 00') + bytes.fromhex('0105') + bytes(5))
        self.read(self.parse, raw, 'wireshark')

        # A Nonce Indices option, of Option Length 4 (RFC 6275 Section 6.2.6), declaring 3:
        # its dissector reads its care-of nonce index past the Length.
        raw = mh_brr(bytes.fromhex('0403000100') + bytes.fromhex('010100'))
        self.read(self.parse, raw, None, warned=1)
        self.refused(lambda: self.parse(raw), 'wireshark')

    def test_an_ani_sub_option(self) -> None:
        from pcapkit.const.mh.ani_suboption import ANISuboption as Enum_ANISuboption
        from pcapkit.const.mh.option import Option as Enum_Option

        # An Access Network Identifier option's Geo-Location sub-option, of length 6 (RFC 6757
        # Section 3.1.2), declaring 9, its surplus an Operator-Identifier sub-option of length 1:
        # ``dissect_pmip6_opt_acc_net_id`` reads it by its fields (packet-mip6.c).
        raw = mh_brr(bytes.fromhex('340b 0209 010203040506 030101') + bytes.fromhex('010100'))
        layer = self.read(self.parse, raw, None, warned=1)
        suboptions = list(layer.info.options[Enum_Option.Access_Network_Identifier].suboptions.values())
        self.assertEqual([suboption.type for suboption in suboptions], [Enum_ANISuboption.Geo_Location])
        layer = self.read(self.parse, raw, 'wireshark')
        suboptions = list(layer.info.options[Enum_Option.Access_Network_Identifier].suboptions.values())
        self.assertEqual([suboption.type for suboption in suboptions],
                         [Enum_ANISuboption.Geo_Location, Enum_ANISuboption.Operator_Identifier])


class HIPTests(MimicTestCase):
    """HIP, RFC 7401 Section 5.2.1."""

    @staticmethod
    def parse(raw: bytes) -> 'Any':
        from pcapkit.protocols.internet.hip.protocol import HIP
        return HIP(raw, len(raw), extension=True)

    def test_a_length_past_the_fields(self) -> None:
        from pcapkit.const.hip.parameter import Parameter as Enum_Parameter
        from pcapkit.protocols.internet.hip.protocol import HIP

        # ESP_INFO, of Length 12 (RFC 7402 Section 5.1.1), declaring 16:
        # ``dissect_hip_common`` steps over it by its Length and flags nothing (packet-hip.c);
        # neither DPKT nor Scapy reads HIP.
        with reported():
            made = bytes(HIP.from_fields(next=59, packet=1, version=2, checksum=b'\x00\x00', shit=1, rhit=2,
                                         parameters=[(Enum_Parameter.ESP_INFO, {'index': 1, 'old_spi': 2,
                                                                                'new_spi': 3})],
                                         extension=True))
        param = made[40:42] + struct.pack('!H', 16) + made[44:56] + b'\xaa' * 4
        param += bytes(-len(param) % 8)
        raw = made[:1] + bytes([(40 + len(param)) // 8 - 1]) + made[2:40] + param
        self.read(self.parse, raw, 'wireshark')
        for engine in ('dpkt', 'scapy'):
            with self.subTest(engine=engine):
                self.read(self.parse, raw, engine, warned=1)


class EngineMeasuredTests(MimicTestCase):
    """Items whose outcome was measured on the engine itself, each against its source.

    Wireshark is tshark 4.6.10, its expert info and whether it ends a frame
    "Malformed Packet"; Scapy is 2.7.0, the layers it dissects. Each case reads
    as the engine did.

    """

    @staticmethod
    def hopopt(raw: bytes) -> 'Any':
        from pcapkit.protocols.internet.hopopt.protocol import HOPOPT
        return HOPOPT(raw, len(raw), extension=True)

    @staticmethod
    def sctp(raw: bytes) -> 'Any':
        from pcapkit.protocols.transport.sctp.protocol import SCTP
        return SCTP(raw, len(raw))

    def read_header(self, raw: bytes, engine: 'Optional[str]', warned: int) -> 'Any':
        """``raw``, a Hop-by-Hop Options header and what follows it, read under ``engine``."""
        from pcapkit.protocols.internet.hopopt.protocol import HOPOPT

        with mimic(engine):
            with reported() as messages:
                layer = self.hopopt(raw)
            self.assertEqual(len(self.warnings(messages)), warned, messages)
            with reported():
                self.assertEqual(bytes(HOPOPT.from_data(layer.info, extension=True)).hex(), raw[:8].hex())
        return layer

    def test_an_ipv6_option_read_past_its_header(self) -> None:
        # A Router Alert declaring Opt Data Len 0, last in its header: tshark flags it,
        # "Router alert: Invalid Length (0 bytes)", and reads its value from the octets after
        # the header; it throws only where none follow (packet-ipv6.c, ``dissect_opts``).
        header = hopopt(bytes.fromhex('010200000500'))
        self.read_header(header + bytes(range(1, 9)), 'wireshark', warned=1)
        self.refused(lambda: self.hopopt(header), 'wireshark')

        # Scapy keeps the octets its class cannot read in the header as ``Raw``
        # (scapy/layers/inet6.py, ``_OptionsField``), as read by the Length.
        self.read_header(header + bytes(range(1, 9)), 'scapy', warned=0)

    def test_a_last_init_parameter_padded_in_its_chunk(self) -> None:
        # An INIT's last parameter, IPv4 Address declaring 7, its chunk's Length counting the
        # padding: tshark flags "The padding of this final parameter should be the padding of
        # the chunk" (packet-sctp.c, ``dissect_parameter``).
        init = bytes.fromhex('0100001c') + struct.pack('!IIHHI', 1, 0x10000, 1, 1, 1)
        raw = sctp(init + bytes.fromhex('0005000710000201'))
        layer = self.read(self.sctp, raw, 'wireshark', warned=1)
        self.assertNotIsInstance(layer.__header__.chunks[0].parameters[0], bytes)

    def test_a_last_parameter_padded_past_its_chunk(self) -> None:
        # A last parameter of Length 10, padded past its chunk's Length: tshark flags none, as
        # ``dissect_parameters`` and ``dissect_heartbeat_chunk`` hand it what is left of that
        # Length; one covering the padding it flags, as above (packet-sctp.c).
        init = struct.pack('!IIHHI', 1, 0x10000, 1, 1, 1)
        cases = [(f'INIT {name}', struct.pack('!BBH', 1, 0, length) + init + bytes.fromhex(param), length - 30)
                 for name, param in (('IPv4 Address', '0005000a0a000001aabb'),
                                     ('Cookie Preservative', '0009000a00000001aabb')) for length in (30, 32)]
        cases += [('HEARTBEAT', struct.pack('!BBH', 4, 0, length) + bytes.fromhex('0005000a0a000001aabb'), length - 14)
                  for length in (14, 16)]
        for name, chunk, inside in cases:
            with self.subTest(chunk=name, padding_inside=bool(inside)):
                with mimic('wireshark'), reported() as messages:
                    layer = self.sctp(sctp(chunk + bytes(2)))
                self.assertEqual(len(self.warnings(messages)), 1 if inside else 0, messages)
                self.assertNotIsInstance(layer.__header__.chunks[0].parameters[0], bytes)

    def test_an_item_read_past_its_chunk(self) -> None:
        # An IPv4 Address parameter or Invalid Stream Identifier cause of Length 6, its fields
        # reaching into its chunk's padding: reading them throws, "Malformed Packet".
        init = struct.pack('!IIHHI', 1, 0x10000, 1, 1, 1)
        for name, raw in (('INIT', sctp(struct.pack('!BBH', 1, 0, 26) + init + bytes.fromhex('000500060a000001'))),
                          ('HEARTBEAT', sctp(bytes.fromhex('0400000a 000500060a000001'))),
                          ('ERROR', sctp(bytes.fromhex('0900000a 0001000600010000')))):
            with self.subTest(chunk=name):
                chunk = self.read(self.sctp, raw, 'wireshark').__header__.chunks[0]
                self.assertIsInstance((chunk.error if name == 'ERROR' else chunk.parameters)[0], bytes)

    def test_a_heartbeat_parameter_its_value_outlasts(self) -> None:
        # A HEARTBEAT's first parameter, IPv4 Address declaring 7 or 9, its chunk's value longer:
        # ``dissect_heartbeat_chunk`` hands the value to ``dissect_parameter`` as the last
        # parameter, which tshark flags as padded (packet-sctp.c).
        for value in (bytes.fromhex('000500070a000001') + bytes.fromhex('80000004') * 2,
                      bytes.fromhex('000500090a000001') + bytes(4)):
            with self.subTest(value=value.hex()):
                raw = sctp(struct.pack('!BBH', 4, 0, 4 + len(value)) + value)
                self.read(self.sctp, raw, 'wireshark', warned=1)

    def test_a_heartbeat_parameter_wireshark_reads_none_of(self) -> None:
        # A HEARTBEAT's IPv4 Address parameter, then one declaring 7: tshark reads the first
        # alone, flagging the rest as its padding, and none after it (packet-sctp.c,
        # ``dissect_heartbeat_chunk``), so the second is as unset.
        value = bytes.fromhex('000500080a000001') + bytes.fromhex('000500070a000002')
        self.read(self.sctp, sctp(struct.pack('!BBH', 4, 0, 4 + len(value)) + value), 'wireshark', warned=1)

        # One declaring 4, the value its Length: reading its address throws, "Malformed Packet".
        layer = self.read(self.sctp, sctp(bytes.fromhex('04000008') + bytes.fromhex('00050004')), 'wireshark')
        self.assertIsInstance(layer.__header__.chunks[0].parameters[0], bytes)

    def test_a_parameter_scapy_frames_by_its_fields(self) -> None:
        from pcapkit.const.sctp.parameter import Parameter as Enum_Parameter

        # An INIT's IPv4 Address parameter declaring 12, then an ECN Capable and a Cookie
        # Preservative parameter: Scapy reads ``SCTPChunkParamIPv4Addr`` of 8 octets, then the
        # other two (scapy/layers/sctp.py), and tshark both silently by the Length.
        init = bytes.fromhex('01000028') + struct.pack('!IIHHI', 1, 0x10000, 1, 1, 1)
        raw = sctp(init + bytes.fromhex('0005000c0a000001 80000004 0009000800000001'))
        layer = self.read(self.sctp, raw, 'scapy')
        self.assertEqual([param.type for param in layer.__header__.chunks[0].parameters],
                         [Enum_Parameter.IPv4_Address, Enum_Parameter.Reserved_for_ECN_Capable,
                          Enum_Parameter.Cookie_Preservative])
        layer = self.read(self.sctp, raw, 'wireshark')
        self.assertEqual([param.type for param in layer.__header__.chunks[0].parameters],
                         [Enum_Parameter.IPv4_Address, Enum_Parameter.Cookie_Preservative])

    def test_a_parameter_scapy_frames_whatever_its_length(self) -> None:
        from pcapkit.const.sctp.parameter import Parameter as Enum_Parameter

        # An INIT's IPv4 Address parameter declaring 0 or 2, below its four-octet header, then
        # an ECN Capable parameter: Scapy reads ``SCTPChunkParamIPv4Addr`` of 8 octets, then the
        # other (scapy/layers/sctp.py); with no engine named, the list is kept as octets.
        init = bytes.fromhex('01000020') + struct.pack('!IIHHI', 1, 0x10000, 1, 1, 1)
        for length in (0, 2):
            with self.subTest(length=length):
                raw = sctp(init + struct.pack('!HH', 5, length) + bytes.fromhex('0a000001 80000004'))
                layer = self.read(self.sctp, raw, 'scapy')
                self.assertEqual([param.type for param in layer.__header__.chunks[0].parameters],
                                 [Enum_Parameter.IPv4_Address, Enum_Parameter.Reserved_for_ECN_Capable])
                layer = self.read(self.sctp, raw, None)
                self.assertIsInstance(layer.__header__.chunks[0].parameters[0], bytes)

        # One declaring 4, its address reaching into the chunk's padding: Scapy keeps the six
        # octets the chunk's Length leaves as ``Raw``, as the list is kept here.
        raw = sctp(bytes.fromhex('0100001a') + init[4:] + bytes.fromhex('00050004 0a000001'))
        layer = self.read(self.sctp, raw, 'scapy')
        self.assertEqual(layer.__header__.chunks[0].parameters, [raw[32:38]])


class LengthMimicHookTests(unittest.TestCase):
    """:meth:`OptionField._mimic_length` is as unset with no engine named, or no hook given."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_no_engine_or_no_hook(self) -> None:
        from pcapkit.corekit.fields.collections import LengthMismatch, OptionField
        from pcapkit.protocols.transport.tcp.schema import TCP, Option, option_length_mimic

        field = TCP.__fields__['options']
        self.assertIs(field.length_mimic, option_length_mimic)
        option = Option.registry[2].unpack(io.BytesIO(bytes([2, 5, 5, 0xB4])), 4, {})
        mismatch = LengthMismatch(5, 4, False, 0, 8)
        for engine, mode in ((None, None), ('dpkt', 'accept'), ('wireshark', None)):
            with self.subTest(engine=engine), mimic(engine):
                self.assertEqual(field._mimic_length(option, mismatch), mode)  # pylint: disable=protected-access
        bare = OptionField(base_schema=Option, type_name='kind', registry=Option.registry)
        self.assertIsNone(bare.length_mimic)
        with mimic('dpkt'):
            self.assertIsNone(bare._mimic_length(option, mismatch))  # pylint: disable=protected-access

    def test_a_hook_framing_by_fields(self) -> None:
        from pcapkit.const.tcp.option import Option as Enum_Option
        from pcapkit.corekit.fields.collections import OptionField
        from pcapkit.protocols.transport.tcp.schema import Option, option_length
        from pcapkit.utilities.exceptions import ProtocolError

        def field(length: int) -> 'OptionField':
            made = OptionField(length=length, base_schema=Option, type_name='kind', registry=Option.registry,
                               eool=Enum_Option.End_of_Option_List, option_length=option_length,
                               length_mimic=lambda engine, option, mismatch: 'fields')
            made.name = 'options'
            return made

        # An MSS declaring 3 is read by its four octets, the next option where they end; one
        # whose fields run past the area is refused, and one the data ends inside is the cut's.
        with mimic('dpkt'), reported() as messages:
            options = field(8).unpack(bytes([2, 3, 5, 0xB4, 1, 1, 1, 0]), {})
            self.assertEqual([option.__dict__.get('__fields_framed__', False) for option in options],
                             [True, False, False, False, False])
            with self.assertRaisesRegex(ProtocolError, 'fields run past its area'):
                field(2).unpack(bytes([2, 3, 5, 0xB4]), {})
            options = field(4).unpack(bytes([2, 3, 5]), {'__capture_cut__': True})
            self.assertNotIn('__fields_framed__', options[0].__dict__)
        self.assertFalse([message for message in messages if WARNED in message], messages)


if __name__ == '__main__':
    unittest.main()
