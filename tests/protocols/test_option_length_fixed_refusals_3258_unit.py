# -*- coding: utf-8 -*-
"""GitHub issue #3258: readers no longer refuse a Length their option list reads on.

#3236 had :class:`~pcapkit.corekit.fields.collections.OptionField` end each option
where its Length says, and warn where it disagrees with the option's fields; the TCP,
IPv4, IPv6-Opts, ICMPv6 Neighbor Discovery and SCTP chunk readers then refused the same
Length. Each case below holds an item whose Length disagrees with the layout its RFC
fixes, and checks that:

* the parse warns once, through :func:`pcapkit.utilities.conformance.nonconforming`,
  and the layer stands, its reader no longer refusing the item;
* the item's data keeps the octets its Length declared as ``__declared__``, so
  ``from_data(info)`` and ``from_data(info.to_dict())`` rebuild the octets read;
* a construction from those octets is refused.

A Length whose disagreement the option list does not report, as the Multipath TCP
octets past a subtype's fields, stays refused by the reader. A TCP or IPv4 option the
capture cuts before its Length is the short read's (#3830). Every octet string is
built here.

"""
from __future__ import annotations

import struct
import unittest
from typing import TYPE_CHECKING

from tests._support import WARNED
from tests.protocols._rebuild import reported

if TYPE_CHECKING:
    from typing import Any, Callable

#: Test tier (#1958): hand-picked round trips of each reader changed.
__tier__ = 'ALL'


def tcp(options: bytes, flags: int = 0x02) -> bytes:
    """A TCP header (RFC 9293 Section 3.1) carrying ``options``, padded to a word."""
    options += bytes(-len(options) % 4)
    return struct.pack('!HHIIBBH2sH', 1234, 80, 1, 0, (20 + len(options)) // 4 << 4, flags, 1024,
                       b'\x00\x00', 0) + options


def ipv4(options: bytes) -> bytes:
    """An IPv4 header (RFC 791 Section 3.1) carrying ``options``, padded to a word."""
    options += bytes(-len(options) % 4)
    ihl = 5 + len(options) // 4
    return struct.pack('!BBHHHBBH4s4s', 0x40 | ihl, 0, ihl * 4, 1, 0, 64, 253, 0,
                       b'\x01\x02\x03\x04', b'\x05\x06\x07\x08') + options


def router_solicitation(options: bytes) -> bytes:
    """An ICMPv6 Router Solicitation (RFC 4861 Section 4.1) carrying ``options``."""
    return bytes([133, 0, 0, 0]) + bytes(4) + options


def sctp(chunks: bytes) -> bytes:
    """An SCTP packet (RFC 9260 Section 3) carrying ``chunks``."""
    return struct.pack('!HHII', 5000, 80, 0x11223344, 0) + chunks


def data_chunk(length: int, user: bytes, kind: int = 0) -> bytes:
    """A first fragment of a DATA (RFC 9260 Section 3.3.1), or an I-DATA, chunk declaring ``length``."""
    fields = struct.pack('!IHHI', 0x22222222, 1, 2, 3) if kind == 0 else struct.pack('!IHHII', 0x22222222, 1, 0, 2, 3)
    chunk = struct.pack('!BBH', kind, 0x02, length) + fields + user
    return chunk + bytes(-len(chunk) % 4)


#: A COOKIE ACK chunk (RFC 9260 Section 3.3.12), to follow another.
COOKIE_ACK = bytes.fromhex('0b000004')


class OptionLengthTestCase(unittest.TestCase):
    """Helpers: parse a layer, check what it warns, its rebuilds and a construction."""

    def parse(self, parse: 'Callable[[bytes], Any]', raw: bytes, past: int = 0) -> 'Any':
        """``raw`` parsed, which warns once that a Length disagrees and rebuilds as ``raw``.

        ``past`` counts the warnings of a read past the octets the Length declares,
        before the option list reads the item again within them.

        """
        with reported() as messages:
            layer = parse(raw)
        warned = [message for message in messages if message.startswith('warned: ')]
        self.assertEqual(len(warned), 1 + past, messages)
        self.assertEqual(len([message for message in warned if WARNED in message]), 1, messages)
        self.assertEqual(len([message for message in warned if 'packet length < 0' in message]), past, messages)

        cls = type(layer)
        for data in (layer.info, layer.info.to_dict()):
            with reported() as messages:
                self.assertEqual(bytes(cls.from_data(data)).hex(), raw.hex())
            self.assertEqual(len([message for message in messages if WARNED in message
                                  and message.startswith('warned: ')]), 1, messages)
        return layer

    def cut(self, parse: 'Callable[[bytes], Any]', raw: bytes) -> None:
        """``raw`` reads short after its first option's type octet, warning nothing, and rebuilds as ``raw``."""
        with reported() as messages:
            layer = parse(raw)
            for data in (layer.info, layer.info.to_dict()):
                self.assertEqual(bytes(type(layer).from_data(data)).hex(), raw.hex())
        self.assertEqual(layer.info['__short_read__'], ('options', 1))
        self.assertEqual([item for item in messages if item.startswith('warned: ')], [])

    def quiet(self, read: 'Callable[[], Any]', message: str) -> None:
        """``read()`` is refused with ``message``, warning nothing first."""
        with reported() as messages:
            self.refused(read, message)
        self.assertEqual([item for item in messages if item.startswith('warned: ')], [])

    def refused(self, build: 'Callable[[], Any]', message: str = WARNED) -> None:
        """``build()`` is refused with ``message``."""
        from pcapkit.utilities.exceptions import ProtocolError

        with reported(), self.assertRaisesRegex(ProtocolError, message):
            build()


class TCPOptionLengthTests(OptionLengthTestCase):
    """TCP, RFC 9293 Section 3.2: the option-length counts the kind and itself."""

    @staticmethod
    def read(raw: bytes) -> 'Any':
        from pcapkit.protocols.transport.tcp.protocol import TCP
        return TCP(raw, len(raw))

    @staticmethod
    def build(options: 'list[Any]', **kwargs: 'Any') -> 'Any':
        from pcapkit.protocols.transport.tcp.protocol import TCP
        return TCP.from_fields(srcport=1234, dstport=80, syn=True, options=options, **kwargs)

    def test_the_issue_example(self) -> None:
        from pcapkit.const.tcp.option import Option as Enum_Option

        # MSS, of Length 4 (RFC 9293 Section 3.2), declaring 5, whose fifth octet is Echo
        # Reply's kind (RFC 1072), then three NOPs.
        raw = tcp(bytes([2, 5, 0x05, 0xB4, 5, 1, 1, 1]))
        options = self.parse(self.read, raw).info.options
        self.assertEqual([key for key, _ in options.items(multi=True)], [Enum_Option.Maximum_Segment_Size]
                         + [Enum_Option.No_Operation] * 3)
        mss = options[Enum_Option.Maximum_Segment_Size]
        self.assertEqual((mss.length, mss.mss, mss['__declared__']), (5, 1460, bytes([2, 5, 0x05, 0xB4, 5])))
        self.refused(lambda: self.build([raw[20:25]]))

    def test_a_length_inside_the_fields(self) -> None:
        from pcapkit.const.tcp.option import Option as Enum_Option

        # Timestamps, of Length 10 (RFC 7323 Section 3.2), declaring 7, then four NOPs and an
        # end of the list.
        raw = tcp(bytes([8, 7, 0, 0, 0, 1, 0, 1, 1, 1, 1, 0]))
        option = self.parse(self.read, raw).info.options[Enum_Option.Timestamps]
        self.assertEqual((option.length, option['__declared__']), (7, bytes([8, 7, 0, 0, 0, 1, 0])))

    def test_a_fast_open_cookie_is_its_length_less_2(self) -> None:
        # TCP Fast Open: "Cookie 0, or 4 to 16 bytes (Length - 2)", the Length "range 6 to 18"
        # and even, or 2 (RFC 7413 Section 4.1.1). The cookie takes the Length whatever it is,
        # so the list reports none, and the reader refuses each Length the RFC does not give.
        for length in (3, 4, 5, 7, 20):
            with self.subTest(length=length):
                raw = tcp(bytes([34, length]) + bytes(length - 2))
                self.quiet(lambda: self.read(raw), 'invalid format')  # pylint: disable=cell-var-from-loop

    def test_an_option_cut_before_its_length_reads_short(self) -> None:
        # The capture cuts an MSS after its kind: the zero left of its Length is the short read's (#3830).
        self.cut(self.read, tcp(bytes([2, 4, 0x05, 0xB4]))[:21])

    def test_a_multipath_subtype_short_of_its_fields(self) -> None:
        from pcapkit.const.tcp.option import Option as Enum_Option

        # MP_FAIL, of Length 12 (RFC 8684 Section 3.7), declaring 9: its subtype is read within
        # those 9 octets first, which its Data Sequence Number runs past.
        raw = tcp(bytes([30, 9, 0x60, 0]) + bytes(5), flags=0x10)
        option = self.parse(self.read, raw, past=2).info.options[Enum_Option.Multipath_TCP]
        self.assertEqual((option.length, option['__declared__']), (9, raw[20:29]))

    def test_a_multipath_subtype_past_its_fields_stays_refused(self) -> None:
        # The same option declaring 13: the subtype is read within that Length, so the list
        # reports nothing past its fields, and the reader refuses it.
        raw = tcp(bytes([30, 13, 0x60, 0]) + bytes(9), flags=0x10)
        self.quiet(lambda: self.read(raw), 'invalid format')


class IPv4OptionLengthTests(OptionLengthTestCase):
    """IPv4, RFC 791 Section 3.1: the option-length counts the type and itself."""

    @staticmethod
    def read(raw: bytes) -> 'Any':
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        return IPv4(raw, len(raw))

    def test_a_length_past_the_fields(self) -> None:
        from pcapkit.const.ipv4.option_number import OptionNumber as Enum_OptionNumber
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        # Router Alert, of Length 4 (RFC 2113 Section 2.1), declaring 5.
        raw = ipv4(bytes.fromhex('9405000000'))
        option = self.parse(self.read, raw).info.options[Enum_OptionNumber.RTRALT]
        self.assertEqual((option.length, option['__declared__']), (5, bytes.fromhex('9405000000')))
        self.refused(lambda: IPv4.from_fields(protocol=253, src='1.2.3.4', dst='5.6.7.8',
                                              options=[raw[20:25]], payload=b''))

    def test_an_option_cut_before_its_length_reads_short(self) -> None:
        # The capture cuts a Router Alert after its type, as it cuts TCP's.
        self.cut(self.read, ipv4(bytes.fromhex('94040000'))[:21])

    def test_a_route_ending_before_its_pointer(self) -> None:
        from pcapkit.const.ipv4.option_number import OptionNumber as Enum_OptionNumber
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        # Record Route declaring 2 (RFC 791 Section 3.1: at least 3), inside a frame, where its
        # pointer, which the Length leaves out, is no pointer too small.
        raw = ipv4(bytes.fromhex('0702'))
        frame = bytes(12) + b'\x08\x00' + raw
        layer = self.parse(lambda octets: Ethernet(octets, len(octets)), frame)
        option = layer.payload.info.options[Enum_OptionNumber.RR]
        self.assertEqual((option.length, option['__declared__']), (2, bytes.fromhex('0702')))

        # A route of no whole number of addresses is no disagreement the list reports.
        self.quiet(lambda: self.read(ipv4(bytes.fromhex('070504') + bytes(2))), 'invalid format')


class IPv6OptsOptionLengthTests(OptionLengthTestCase):
    """IPv6-Opts, RFC 8200 Section 4.2: ``Opt Data Len`` leaves out the type and itself."""

    @staticmethod
    def read(raw: bytes) -> 'Any':
        from pcapkit.protocols.internet.ipv6_opts.protocol import IPv6_Opts
        return IPv6_Opts(raw, len(raw), extension=True)

    def test_a_length_past_the_fields(self) -> None:
        from pcapkit.const.ipv6.option import Option as Enum_Option
        from pcapkit.protocols.internet.ipv6_opts.protocol import IPv6_Opts

        # Tunnel Encapsulation Limit, of Opt Data Len 1 (RFC 2473 Section 5.1), declaring 2:
        # its surplus octet is a Pad1's type, so a PadN follows it.
        raw = bytes([59, 0]) + bytes.fromhex('040205000100')
        options = list(self.parse(self.read, raw).info.options.values())
        self.assertEqual([(option.type, option.length) for option in options],
                         [(Enum_Option.Tunnel_Encapsulation_Limit, 4), (Enum_Option.PadN, 2)])
        self.assertEqual((options[0].limit, options[0]['__declared__']), (5, bytes.fromhex('04020500')))
        self.refused(lambda: IPv6_Opts.from_fields(next=59, options=[raw[2:6]], extension=True))

    def test_a_length_inside_the_fields(self) -> None:
        from pcapkit.const.ipv6.option import Option as Enum_Option

        # Router Alert, of Opt Data Len 2 (RFC 2711 Section 2.1), declaring 1, then a PadN.
        raw = bytes([59, 0]) + bytes.fromhex('050100010100')
        options = list(self.parse(self.read, raw).info.options.values())
        self.assertEqual([(option.type, option.length) for option in options],
                         [(Enum_Option.Router_Alert, 3), (Enum_Option.PadN, 3)])
        self.assertEqual(options[0]['__declared__'], bytes.fromhex('050100'))


class ICMPv6OptionLengthTests(OptionLengthTestCase):
    """ICMPv6 Neighbor Discovery, RFC 4861 Section 4.6: the Length counts 8-octet units."""

    @staticmethod
    def read(raw: bytes) -> 'Any':
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        return ICMPv6(raw, len(raw))

    def test_a_length_past_the_fields(self) -> None:
        from pcapkit.const.icmpv6.nd_option import NDOption as Enum_NDOption
        from pcapkit.const.icmpv6.type import Type as Enum_Type
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        # MTU, of Length 1 (RFC 4861 Section 4.6.4), declaring 2, then a Source Link-layer Address.
        mtu = bytes([5, 2]) + bytes(2) + struct.pack('!I', 1500) + bytes(8)
        raw = router_solicitation(mtu + bytes([1, 1]) + bytes(6))
        options = self.parse(self.read, raw).info.options
        self.assertEqual([key for key, _ in options.items(multi=True)],
                         [Enum_NDOption.MTU, Enum_NDOption.Source_Link_layer_Address])
        self.assertEqual((options[Enum_NDOption.MTU].mtu, options[Enum_NDOption.MTU]['__declared__']),
                         (1500, mtu))
        self.refused(lambda: ICMPv6.from_fields(type=Enum_Type.Router_Solicitation, code=0,
                                                body={'options': [mtu]}))

    def test_an_rdnss_of_half_an_address(self) -> None:
        from pcapkit.const.icmpv6.nd_option import NDOption as Enum_NDOption

        # RDNSS, its Length 1 plus 2 per address (RFC 8106 Section 5.1), declaring 2.
        rdnss = bytes([25, 2]) + bytes(2) + struct.pack('!I', 600) + bytes(8)
        option = self.parse(self.read, router_solicitation(rdnss)).info.options[
            Enum_NDOption.Recursive_DNS_Server_Option]
        self.assertEqual((option.addresses, option['__declared__']), ((), rdnss))

        # A Length of 1 holds no address, under the minimum the receiver checks (Section 5.3.1):
        # warned of, and read on (#3417).
        with reported() as messages:
            option = self.read(router_solicitation(rdnss[:8].replace(b'\x19\x02', b'\x19\x01'))).info.options[
                Enum_NDOption.Recursive_DNS_Server_Option]
        self.assertEqual(option.addresses, ())
        self.assertEqual([item for item in messages if item.startswith('warned: ')],
                         ['warned: ICMPv6: [OptNo 25] invalid RDNSS option length: 1, below 3'])


class SCTPChunkLengthTests(OptionLengthTestCase):
    """SCTP, RFC 9260 Section 3.2: a chunk's Length counts its header but not its padding."""

    @staticmethod
    def read(raw: bytes) -> 'Any':
        from pcapkit.protocols.transport.sctp.protocol import SCTP
        return SCTP(raw, len(raw))

    def test_a_length_past_the_fields(self) -> None:
        from pcapkit.const.sctp.chunk import Chunk as Enum_Chunk
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        # SHUTDOWN, of Length 8 (RFC 9260 Section 3.3.8), declaring 12, then SHUTDOWN COMPLETE.
        shutdown = struct.pack('!BBHI', 7, 0, 12, 99) + bytes(4)
        raw = sctp(shutdown + struct.pack('!BBH', 14, 0, 4))
        chunks = self.parse(self.read, raw).info.chunks
        self.assertEqual([key for key, _ in chunks.items(multi=True)],
                         [Enum_Chunk.Shutdown, Enum_Chunk.Shutdown_Complete])
        chunk = chunks[Enum_Chunk.Shutdown]
        self.assertEqual((chunk.cum_tsn_ack, chunk['__declared__']), (99, shutdown))
        self.refused(lambda: SCTP.from_fields(srcport=5000, dstport=80, vtag=0x11223344, chksum=bytes(4),
                                              chunks=[shutdown]))

    def test_a_length_inside_the_fields(self) -> None:
        from pcapkit.const.sctp.chunk import Chunk as Enum_Chunk

        # FORWARD TSN, of Length 8 at least (RFC 3758 Section 3.2), declaring 6.
        raw = sctp(struct.pack('!BBH', 192, 0, 6) + bytes([0, 1, 0, 0]))
        chunk = self.parse(self.read, raw).info.chunks[Enum_Chunk.Forward_TSN]
        self.assertEqual(chunk['__declared__'], raw[12:])

    def test_the_next_chunk_completes_no_fields(self) -> None:
        from pcapkit.const.sctp.chunk import Chunk as Enum_Chunk
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        # A DATA chunk declaring 9, padded to 12, then a COOKIE ACK, whose octets would
        # complete the DATA chunk's fixed fields: each chunk is read within its own Length.
        chunk = bytes.fromhex('00030009 2222222222 000000')
        raw = sctp(chunk + COOKIE_ACK)
        chunks = self.parse(self.read, raw).info.chunks
        self.assertEqual([key for key, _ in chunks.items(multi=True)],
                         [Enum_Chunk.Payload_Data, Enum_Chunk.Cookie_Acknowledgement])
        self.assertEqual(chunks[Enum_Chunk.Payload_Data]['__declared__'], chunk)
        self.refused(lambda: SCTP.from_fields(srcport=5000, dstport=80, vtag=0x11223344, chksum=bytes(4),
                                              chunks=[chunk, COOKIE_ACK]))

    def test_reassembly_takes_every_whole_data_chunk_alone(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.transport.sctp.protocol import SCTP
        from pcapkit.toolkit.pcap import _sctp_fragments

        def fragments(chunks: bytes) -> 'Any':
            packet = sctp(chunks)
            header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(packet), 1, 0, 64, 132, 0,
                                 b'\x01\x02\x03\x04', b'\x05\x06\x07\x08')
            with reported():
                layer = IPv4(header + packet)
            self.assertIsInstance(layer.payload, SCTP)
            self.assertEqual(len(layer.payload.info.chunks), 2)
            return _sctp_fragments(layer, num=1, timestamp=0.0)

        # Each fragment whose Length holds its fixed fields is a record, whatever follows it.
        for kind, fixed in ((0, 16), (64, 20)):
            for user in (b'a', b'abcd', b'abcde'):
                with self.subTest(kind=kind, user=user):
                    records = fragments(data_chunk(fixed + len(user), user, kind) + COOKIE_ACK)
                    self.assertEqual([(record.tsn, record.payload) for record in records], [(0x22222222, user)])
            # One whose Length ends inside them is none: the fields past it hold no values.
            whole = data_chunk(fixed, b'', kind)
            for length in range(4, fixed):
                with self.subTest(kind=kind, length=length):
                    chunk = whole[:2] + struct.pack('!H', length) + whole[4:length]
                    self.assertIsNone(fragments(chunk + bytes(-len(chunk) % 4) + COOKIE_ACK))

    def test_a_sack_short_of_its_counts_stays_refused(self) -> None:
        # SACK (RFC 9260 Section 3.3.4) counting one gap block its Length of 16 leaves out:
        # the lists are read within the Length, so the chunk list reports nothing.
        sack = struct.pack('!BBHIIHH', 3, 0, 16, 1, 2, 1, 0)
        self.quiet(lambda: self.read(sctp(sack)), 'invalid format')

    def test_a_sack_past_its_counts(self) -> None:
        from pcapkit.const.sctp.chunk import Chunk as Enum_Chunk

        # The same chunk counting no gap block, its Length of 20 holding four octets more.
        sack = struct.pack('!BBHIIHH', 3, 0, 20, 1, 2, 0, 0) + b'\xaa' * 4
        chunk = self.parse(self.read, sctp(sack)).info.chunks[Enum_Chunk.Selective_Acknowledgement]
        self.assertEqual(chunk['__declared__'], sack)


class SchemaHelperTests(unittest.TestCase):
    """The option lists measure their items with the named helpers the readers share."""

    def test_each_list_and_its_reader_share_a_measure(self) -> None:
        from pcapkit.protocols.internet.icmpv6.schema import RouterSolicitation, nd_option_octets
        from pcapkit.protocols.internet.ipv4.schema import IPv4
        from pcapkit.protocols.internet.ipv4.schema import option_length as ipv4_length
        from pcapkit.protocols.transport.tcp.schema import TCP
        from pcapkit.protocols.transport.tcp.schema import option_length as tcp_length

        self.assertIs(TCP.__fields__['options'].option_length, tcp_length)
        self.assertIs(IPv4.__fields__['options'].option_length, ipv4_length)
        self.assertIs(RouterSolicitation.__fields__['options'].option_length, nd_option_octets)

    def test_a_pcapng_value_disagreeing_with_its_length(self) -> None:
        from pcapkit.protocols.misc.pcapng.schema import (NS_DNSIP4AddrOption, declared_option,
                                                          value_length)

        # ``ns_dnsIP4addr`` declaring 3, whose four-octet address pads its Length out.
        raw = bytes.fromhex('03000300 01020304')
        option = NS_DNSIP4AddrOption.unpack(raw, len(raw), {'byteorder': 'little'})
        self.assertEqual((value_length(option), declared_option(option)), (4, raw))

        raw = bytes.fromhex('03000400 01020304')
        option = NS_DNSIP4AddrOption.unpack(raw, len(raw), {'byteorder': 'little'})
        self.assertIsNone(declared_option(option))


if __name__ == '__main__':
    unittest.main()
