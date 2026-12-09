# -*- coding: utf-8 -*-
"""Under ``PCAPKIT_MIMIC``, an RDNSS option reads as its engine does at three more Lengths.

GitHub issue #3417, after #3411 and #3446. An RDNSS option (RFC 8106 section 5.1) holds
``(Length - 1) / 2`` addresses, the minimum Length 3, below which a host discards it
(section 5.3.1):

* a Length of 1 is warned of on a parse and a rebuild unset and under ``dpkt``, and read
  on, and a construction of no address is refused; ``wireshark`` and ``scapy`` read and
  build it silently, as ``dissect_icmpv6_nd_opt`` (``epan/dissectors/packet-icmpv6.c``)
  reads no address without flagging it, and Scapy 2.8.0's ``ICMPv6NDOptRDNSS``
  (``scapy/layers/inet6.py``) reads an empty ``dns`` and writes one at Length 1;
* ``wireshark`` refuses an even Length whose last address, which ``dissect_icmpv6_nd_opt``
  reads sixteen octets from the eight past the whole ones, runs past the message, as at
  its end, and reads the rest by the Length;
* ``scapy`` reads a Length past the message by the whole addresses the message holds, the
  octets of one it ends inside as the next option, as ``IP6ListField.getfield`` does, and
  of a message the capture cuts inside the list, those captured (#3450), as it does a
  Source or Target Address List option's (#3416).

tshark 5.0.0 reads each Wireshark case so, "Malformed Packet" where it refuses. Where Scapy is
installed, it reads each case as the mimic does, on the release CI pins alone (#3404). Every
octet string is built here.

"""
from __future__ import annotations

import io
import ipaddress
import unittest
from typing import TYPE_CHECKING

from tests._support import skip_unless_pinned
from tests.protocols._rebuild import reported
from tests.protocols.internet.test_icmpv6_dnssl_wireshark_name_3304_unit import MTU, RA
from tests.protocols.internet.test_icmpv6_mld_2812_unit import ipv6 as mld_ipv6
from tests.protocols.internet.test_icmpv6_scapy_address_lists_3407_unit import (HAS_SCAPY, SLLA, UNASSIGNED,
                                                                                ReadTestCase, address, mimic, rdnss)

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): one option under each value of one process variable,
#: interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Every value of ``PCAPKIT_MIMIC``, unset first.
VALUES = (None, 'wireshark', 'dpkt', 'scapy')

#: The values that warn of a Length of 1 and refuse its construction.
STRICT = (None, 'dpkt')

#: The options holding a list of addresses: Source and Target Address List (RFC 3122
#: section 3.1) and RDNSS (RFC 8106 section 5.1).
LISTS = (9, 10, 25)

#: The RDNSS option type (RFC 8106 section 5.1), as ``make()`` takes it.
KINDS = ('Recursive_DNS_Server_Option', 25)

#: RDNSS Lengths past the message, the whole addresses it holds, and the octets past them.
PAST = (
    (5, 1, b''),
    (5, 1, address(1)[:8]),
    (7, 2, MTU),
    (9, 1, UNASSIGNED),
    (3, 0, b''),
    (3, 0, address(0)[:8]),
    (6, 1, SLLA),
)


def addresses(count: int) -> bytes:
    """The first ``count`` addresses of a list."""
    return b''.join(address(index) for index in range(count))


def listed(kind: int, length: int, count: int) -> bytes:
    """An option of :data:`LISTS` declaring ``length``, holding the first ``count`` addresses."""
    if kind == 25:
        return rdnss(length, addresses(count))
    # RFC 3122 section 3.1: six octets of Reserved ahead of the addresses
    return bytes([kind, length]) + bytes(6) + addresses(count)


def keys(layer: 'Any') -> 'list[int]':
    """The types of ``layer``'s options, in order."""
    return [int(key) for key, _ in layer.info.options.items(multi=True)]


def first(layer: 'Any') -> 'Any':
    """``layer``'s first option."""
    return next(value for _, value in layer.info.options.items(multi=True))


def make(options: 'list[Any]') -> bytes:
    """A construction of a Router Advertisement holding ``options``, as :data:`RA` has its fields."""
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    return bytes(ICMPv6.from_fields(type=134, checksum=b'\xab\xcd', body={
        'cur_hop_limit': 64, 'm_flag': True, 'o_flag': True, 'router_lifetime': 1800,
        'reachable_time': 30000, 'retrans_timer': 1000, 'options': options}))


class RDNSSTests(ReadTestCase):
    """An RDNSS option at each of the three Lengths, under each value."""

    def assert_refused_in_a_frame(self, raw: bytes) -> None:
        """``raw`` behind IPv6 is kept as its octets, a handled refusal, quietly."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        frame = mld_ipv6(raw, len(raw))
        with reported() as messages:
            layer = IPv6(io.BytesIO(frame), len(frame)).payload
        self.assertEqual(messages, [])
        self.assertNotIsInstance(layer, ICMPv6)
        self.assertEqual(bytes(layer).hex(), raw.hex())

    def rebuilds_reporting(self, layer: 'Any', raw: bytes, count: int) -> None:
        """``layer`` rebuilds as ``raw``, reporting what its parse did, ``count`` reports."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for data in (layer.info, layer.info.to_dict()):
            with reported() as messages:
                self.assertEqual(bytes(ICMPv6.from_data(data)).hex(), raw.hex())
            self.assertEqual(len(messages), count)

    def test_a_length_of_1(self) -> None:
        from pcapkit.protocols.internet.icmpv6.data import RDNSSOption

        for after in ((MTU,), (), (SLLA, MTU)):
            raw = RA + rdnss(1, b'') + b''.join(after)
            for value in VALUES:
                for framed in (False, True):
                    with self.subTest(after=len(after), mimic=value, framed=framed), mimic(value):
                        layer, messages = self.read(raw, framed=framed)
                        # RFC 8106 section 5.3.1: below the minimum of 3, which the host discards
                        warned = [each for each in messages if each.startswith('warned: ')]
                        self.assertEqual(warned, ['warned: ICMPv6: [OptNo 25] invalid RDNSS option length: 1, '
                                                  'below 3'] if value in STRICT else [])
                        if value not in STRICT:
                            self.assertEqual(messages, [])
                        self.assertEqual(keys(layer), [25, *(each[0] for each in after)])
                        read = first(layer)
                        self.assertIs(type(read), RDNSSOption)
                        # RFC 8106 section 5.1: the Length counts eight octets for the Type, Length,
                        # Reserved and Lifetime, and sixteen for each address
                        self.assertEqual((read.length, read.lifetime, read.addresses), (8, 600, ()))
                        self.rebuilds_reporting(layer, raw, len(messages))

    def test_a_construction_of_no_address(self) -> None:
        from pcapkit.const.icmpv6.nd_option import NDOption
        from pcapkit.utilities.exceptions import ProtocolError

        for kind in KINDS:
            code = getattr(NDOption, kind) if isinstance(kind, str) else kind
            for value in VALUES:
                with self.subTest(kind=kind, mimic=value), mimic(value), reported() as messages:
                    options = [(code, {'lifetime': 600, 'addresses': []}), (5, {'mtu': 1500})]
                    if value in STRICT:
                        with self.assertRaisesRegex(ProtocolError, 'an RDNSS option carries at least one'):
                            make(options)
                        continue
                    made = make(options)
                    self.assertEqual(made.hex(), (RA + rdnss(1, b'') + MTU).hex())
                    self.rebuilds(self.read(made)[0], made)
                self.assertEqual(messages, [])

    def test_wireshark_refuses_an_even_length_whose_last_address_runs_past_the_message(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        # the eight octets past the whole addresses, and those after the option: Wireshark reads
        # sixteen octets from the first, and ends the frame "Malformed Packet" where they run past
        for after in (b'', MTU[:4], SLLA[:6]):
            for length in (2, 4, 254):
                raw = RA + rdnss(length, addresses((length - 1) // 2) + SLLA) + after
                with self.subTest(length=length, after=after.hex()), mimic('wireshark'):
                    with reported(), self.assertRaisesRegex(ProtocolError, 'Length disagrees'):
                        ICMPv6(io.BytesIO(raw), len(raw))
                    self.assert_refused_in_a_frame(raw)
                for value in (None, 'dpkt', 'scapy'):
                    with self.subTest(length=length, after=after.hex(), mimic=value), mimic(value):
                        self.assertIsInstance(self.read(raw)[0], ICMPv6)

    def test_wireshark_reads_an_even_length_whose_last_address_the_message_holds(self) -> None:
        for after in ((MTU,), (SLLA, MTU)):
            for length in (2, 4, 254):
                count = (length - 1) // 2
                raw = RA + rdnss(length, addresses(count) + SLLA) + b''.join(after)
                for framed in (False, True):
                    with self.subTest(length=length, after=len(after), framed=framed), mimic('wireshark'):
                        layer, messages = self.read(raw, framed=framed)
                        self.assertEqual(messages, [])
                        self.assertEqual(keys(layer), [25, *(each[0] for each in after)])
                        self.assertEqual((first(layer).length, len(first(layer).addresses)), (8 * length, count))
                        self.rebuilds(layer, raw)

    def test_scapy_reads_the_whole_addresses_the_message_holds(self) -> None:
        for length, count, rest in PAST:
            raw = RA + rdnss(length, addresses(count) + rest)
            for framed in (False, True):
                with self.subTest(length=length, count=count, rest=rest.hex(), framed=framed), mimic('scapy'):
                    layer, messages = self.read(raw, framed=framed)
                    self.assertEqual(messages, [])
                    self.assertIsNone(layer.info.get('__short_read__'))
                    self.assertEqual(keys(layer), [25, *([rest[0]] if rest else [])])
                    read = first(layer)
                    self.assertEqual(read.length, 8 * length)
                    self.assertEqual(read.addresses, tuple(ipaddress.IPv6Address(address(index))
                                                           for index in range(count)))
                    self.rebuilds(layer, raw)
            for value in VALUES[:-1]:
                with self.subTest(length=length, count=count, rest=rest.hex(), mimic=value), mimic(value):
                    self.assert_refused_in_a_frame(raw)

    def test_scapy_refuses_zeros_read_as_an_option_of_length_0(self) -> None:
        """Zeros past the whole addresses read as an option of Length 0, and are refused.

        Scapy 2.8.0 reads them as ``ICMPv6NDOptUnknown``, which pcapkit does not follow, as RFC
        4861 section 4.6 has a node silently discard an ND message holding an option of Length 0.
        Behind IPv6, the list reads to its Length, cut at the message's end, as where the capture
        cuts it there (#3499).

        """
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        raw = RA + rdnss(5, addresses(1) + bytes(8))
        with mimic('scapy'):
            with reported(), self.assertRaisesRegex(ProtocolError, 'Length declares no octet'):
                ICMPv6(io.BytesIO(raw), len(raw))
            layer, messages = self.read(raw, framed=True)
            cut, _ = self.read(raw, framed=True, declared=len(RA) + 40)
        self.assertEqual(messages, [])
        self.assertEqual(keys(layer), [25])
        self.assertEqual(first(layer), first(cut))
        self.assertEqual(first(layer).addresses, (ipaddress.IPv6Address(address(0)), ipaddress.IPv6Address(0)))
        self.rebuilds(layer, raw)

    def test_a_capture_cut_at_the_header_of_a_length_past_the_message(self) -> None:
        """A capture cut at or inside the first eight octets of an address list.

        Behind IPv6 declaring 30 octets more, an RDNSS, Source Address List or Target Address
        List option's Length of 5 runs past the message, so every value refuses it quietly, but
        ``scapy``, which reads it as the cut (#3450): of the eight whole, the octets captured, no
        address; of three, the short read, the addresses the Length declares as zeros.

        """
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for kind in LISTS:
            for part in (listed(kind, 5, 0)[:3], listed(kind, 5, 0)):
                raw = RA + part
                frame = mld_ipv6(raw, len(raw) + 30)
                for value in VALUES:
                    with self.subTest(part=part.hex(), mimic=value), mimic(value):
                        with reported() as messages:
                            layer = IPv6(io.BytesIO(frame), len(frame)).payload
                        self.assertEqual(messages, [])
                        if value == 'scapy':
                            self.assertEqual((keys(layer), len(first(layer).addresses)), ([kind], 2 * (len(part) < 8)))
                            self.rebuilds(layer, raw)
                            continue
                        self.assertNotIsInstance(layer, ICMPv6)
                        self.assertEqual(bytes(layer).hex(), raw.hex())

    def test_scapy_reads_a_capture_cut_outside_the_list_as_unset(self) -> None:
        """An option of a list cut ahead of the list or past it, behind IPv6 declaring the whole message or 30 more.

        The cuts run through the option's first eight octets, and from its end on through the
        MTU option after it. ``scapy`` reads each as unset does, its addresses those the Length
        declares, for an RDNSS, Source Address List or Target Address List option alike; a cut
        inside the list reads as the octets captured (#3450). Where the Length runs past the
        message the frame declares, which unset refuses quietly, ``scapy`` reads it as the cut, a
        short read (#3450).

        """
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for kind in LISTS:
            for length in (1, 3, 5, 7):
                whole = RA + listed(kind, length, (length - 1) // 2) + MTU
                for cut in (*range(len(RA) + 1, len(RA) + 8), *range(len(RA) + 8 * length, len(whole))):
                    part = whole[:cut]
                    for declared in (len(whole), cut + 30):
                        frame = mld_ipv6(part, declared)
                        layers, messages = {}, {}
                        for value in (None, 'scapy'):
                            with mimic(value), reported() as messages[value]:
                                layers[value] = IPv6(io.BytesIO(frame), len(frame)).payload
                        with self.subTest(kind=kind, length=length, cut=cut, declared=declared):
                            self.assertEqual(messages['scapy'], [])
                            self.assertIsInstance(layers['scapy'], ICMPv6)
                            if isinstance(layers[None], ICMPv6):
                                self.assertEqual(layers['scapy'].info, layers[None].info)
                            else:
                                # the Length runs past the message the frame declares
                                self.assertGreater(len(RA) + 8 * length, declared)
                                self.assertIsNotNone(layers['scapy'].info.get('__short_read__'))
                                self.assertEqual(len(first(layers['scapy']).addresses), (length - 1) // 2)
                            with mimic('scapy'):
                                self.rebuilds(layers['scapy'], part)

    def test_on_its_own_unset_reads_a_list_the_data_ends_inside_as_a_cut(self) -> None:
        for length, count, rest in PAST[:2]:
            raw = RA + rdnss(length, addresses(count) + rest)
            for value in VALUES[:-1]:
                with self.subTest(length=length, rest=rest.hex(), mimic=value), mimic(value):
                    layer, _ = self.read(raw)
                    self.assertIsNotNone(layer.info.get('__short_read__'))
                    # RFC 8106 section 5.1: (Length - 1) / 2 addresses, those the data cuts as zeros
                    self.assertEqual(len(first(layer).addresses), (length - 1) // 2)
                    self.rebuilds(layer, raw)


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(ReadTestCase):
    """Scapy itself reads each case as the mimic does."""

    def setUp(self) -> None:
        from scapy import VERSION

        super().setUp()
        skip_unless_pinned(self, 'scapy', VERSION)

    @staticmethod
    def theirs(raw: bytes) -> 'list[Any]':
        """``raw`` read by Scapy as a Router Advertisement, its options in order."""
        from scapy.layers.inet6 import ICMPv6ND_RA
        from scapy.packet import NoPayload

        layer = ICMPv6ND_RA(raw).payload
        options = []
        while not isinstance(layer, NoPayload):
            options.append(layer)
            layer = layer.payload
        return options

    def agrees(self, raw: bytes) -> None:
        """Scapy and the mimic read ``raw`` as the same options, the same addresses first."""
        from scapy.layers.inet6 import ICMPv6NDOptRDNSS

        theirs = self.theirs(raw)
        with mimic('scapy'):
            ours, messages = self.read(raw)
        self.assertEqual(messages, [])
        self.assertIs(type(theirs[0]), ICMPv6NDOptRDNSS)
        self.assertEqual([each.type for each in theirs], keys(ours))
        self.assertEqual((theirs[0].len, theirs[0].lifetime), (first(ours).length // 8, first(ours).lifetime))
        self.assertEqual(theirs[0].dns, [str(each) for each in first(ours).addresses])

    def test_a_length_of_1(self) -> None:
        for after in (MTU, b'', SLLA + MTU):
            with self.subTest(after=after.hex()):
                self.agrees(RA + rdnss(1, b'') + after)

    def test_an_even_length(self) -> None:
        for length in (2, 4):
            for after in (b'', MTU):
                with self.subTest(length=length, after=after.hex()):
                    self.agrees(RA + rdnss(length, addresses((length - 1) // 2) + SLLA) + after)

    def test_past_the_message(self) -> None:
        for length, count, rest in PAST:
            with self.subTest(length=length, count=count, rest=rest.hex()):
                self.agrees(RA + rdnss(length, addresses(count) + rest))

    def test_the_departure(self) -> None:
        """What :meth:`RDNSSTests.test_scapy_refuses_zeros_read_as_an_option_of_length_0` refuses."""
        from scapy.layers.inet6 import ICMPv6NDOptUnknown

        theirs = self.theirs(RA + rdnss(5, addresses(1) + bytes(8)))
        self.assertEqual([(type(each), each.len) for each in theirs[1:]], [(ICMPv6NDOptUnknown, 0)])

    def test_construction_of_no_address(self) -> None:
        from scapy.layers.inet6 import ICMPv6NDOptRDNSS

        with mimic('scapy'), reported() as messages:
            self.assertEqual(bytes(ICMPv6NDOptRDNSS(res=0, lifetime=600, dns=[])).hex(),
                             make([(25, {'lifetime': 600, 'addresses': []})])[len(RA):].hex())
        self.assertEqual(messages, [])


if __name__ == '__main__':
    unittest.main()
