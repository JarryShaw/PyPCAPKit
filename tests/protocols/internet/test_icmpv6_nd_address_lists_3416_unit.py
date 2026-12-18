# -*- coding: utf-8 -*-
"""ND Source and Target Address List options are dissected as RFC 3122 section 3.1 lays them out.

GitHub issue #3416, after #3411. Options 9 and 10 read as ``AddressListOption``: Type, Length,
six octets of Reserved, kept as captured, then ``(Length - 1) / 2`` IPv6 addresses. Each reads
and builds byte-exactly, from its data and from ``make()``, its type an enum member or an int.

* A Length of 1 or 2 holds no address, under the minimum of 3: unset and ``dpkt`` warn of it
  on a parse and a rebuild and refuse it on a construction. ``wireshark`` and ``scapy`` read
  and build it silently, as ``dissect_icmpv6_nd_opt`` (``epan/dissectors/packet-icmpv6.c``)
  and Scapy 2.8.0's ``ICMPv6NDOptSrcAddrList`` (``scapy/layers/inet6.py``) do. A Length of 0
  is refused under every value.
* An even Length leaves eight octets past the whole addresses: the option list warns of it
  unset, ``scapy`` reads them as the next option, as ``IP6ListField.getfield`` does, and
  ``wireshark`` reads it silently by its Length, but refuses it where its last address, which
  ``dissect_icmpv6_nd_opt`` reads on past the Length, runs past the message.
* A Length past the message is refused, read as a cut on its own where the data ends inside
  the list; ``scapy`` reads the whole addresses the message holds.
* A Reserved other than zeros is warned of as reserved bits, and refused on a construction, as a
  Length under 3 is (#3808).

tshark 5.0.0 reads each Wireshark case so, "Malformed Packet" where it refuses. Where Scapy is
installed, it reads each case as the mimic does, on the release CI pins alone (#3404). Every
octet string is built here.

"""
from __future__ import annotations

import io
import ipaddress
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import HAS_SCAPY, VALUES, mimic, skip_unless_pinned
from tests.protocols._rebuild import reported
from tests.protocols.internet.test_icmpv6_dnssl_wireshark_name_3304_unit import MTU, RA
from tests.protocols.internet.test_icmpv6_mld_2812_unit import ipv6 as mld_ipv6
from tests.protocols.internet.test_icmpv6_scapy_address_lists_3407_unit import SLLA, UNASSIGNED, ReadTestCase
from tests.protocols.internet.test_icmpv6_scapy_link_layer_address_3415_unit import HEADS

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): two options under each value of one process variable, and a
#: sweep of every cut, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Source and Target Address List, the option types (RFC 3122 section 3.1).
KINDS = (9, 10)

#: The values that warn of a Length under 3 and refuse its construction.
STRICT = (None, 'dpkt')

#: The values that read an even Length by the Length, and warn of it.
WARN_EVEN = (None, 'dpkt')

#: A Reserved other than zeros, which RFC 3122 section 3.1 has the receiver ignore.
RESERVED = bytes.fromhex('a1a2a3a4a5a6')


def address(index: int) -> bytes:
    """The ``index``-th address of a list, ``2001:db8::<index + 1>``."""
    return ipaddress.IPv6Address(0x2001_0db8 << 96 | index + 1).packed


def addresses(count: int) -> bytes:
    """The first ``count`` addresses of a list."""
    return b''.join(address(index) for index in range(count))


def option(kind: int, length: int, body: bytes, reserved: bytes = bytes(6)) -> bytes:
    """An Address List option of ``kind`` declaring ``length``: ``reserved``, then ``body``."""
    return bytes([kind, length]) + reserved + body


def keys(layer: 'Any') -> 'list[int]':
    """The types of ``layer``'s options, in order."""
    return [int(key) for key, _ in layer.info.options.items(multi=True)]


def first(layer: 'Any') -> 'Any':
    """``layer``'s first option."""
    return next(value for _, value in layer.info.options.items(multi=True))


def make(options: 'list[Any]', head: str = 'RA') -> bytes:
    """A construction of the Neighbor Discovery message ``head`` holding ``options``, as :data:`HEADS` has it."""
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    body = {'cur_hop_limit': 64, 'm_flag': True, 'o_flag': True, 'router_lifetime': 1800,
            'reachable_time': 30000, 'retrans_timer': 1000} if head == 'RA' else {}
    return bytes(ICMPv6.from_fields(type={'RS': 133, 'RA': 134}[head], checksum=b'\xab\xcd',
                                    body={**body, 'options': options}))


class AddressListTests(ReadTestCase):
    """Each option, as RFC 3122 section 3.1 lays it out, under each value."""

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

    def test_each_message_reads_the_addresses(self) -> None:
        from pcapkit.const.icmpv6.nd_option import NDOption
        from pcapkit.protocols.internet.icmpv6.data import AddressListOption

        for name, head in HEADS.items():
            for kind in KINDS:
                for count in (1, 2, 3):
                    raw = head + option(kind, 2 * count + 1, addresses(count), RESERVED) + MTU
                    for value in VALUES:
                        for framed in (False, True):
                            with self.subTest(message=name, kind=kind, count=count, mimic=value,
                                              framed=framed), mimic(value):
                                layer, messages = self.read(raw, framed=framed)
                                text = f'ICMPv6: [OptNo {kind}] invalid reserved: reserved bits 0xa1a2a3a4a5a6, not 0'
                                self.assertEqual((messages, keys(layer)), ([f'logged: {text}', f'warned: {text}']
                                                                           if value in STRICT else [], [kind, 5]))
                                read = first(layer)
                                self.assertIs(type(read), AddressListOption)
                                self.assertEqual(read.type, NDOption(kind))
                                # RFC 3122 section 3.1: the Length counts eight octets for the
                                # Type, Length and Reserved, and sixteen for each address
                                self.assertEqual((read.length, read.reserved), (16 * count + 8, RESERVED))
                                self.assertEqual(read.addresses, tuple(ipaddress.IPv6Address(address(index))
                                                                       for index in range(count)))
                                self.rebuilds_reporting(layer, raw, len(messages))

    def test_make_writes_rfc_3122_octets(self) -> None:
        from pcapkit.const.icmpv6.nd_option import NDOption
        from pcapkit.utilities.exceptions import ProtocolError

        given = ('2001:db8::1', address(1), ipaddress.IPv6Address(address(2)), int.from_bytes(address(3), 'big'))
        for kind in (NDOption.Source_Address_List, NDOption.Target_Address_List, 9, 10):
            for count in (1, 4):
                with self.subTest(kind=kind, count=count), mimic(None), reported() as messages:
                    made = make([(kind, {'addresses': given[:count]})])
                    self.assertEqual(made.hex(), (RA + option(int(kind), 2 * count + 1, addresses(count))).hex())
                    self.rebuilds(self.read(made)[0], made)
                self.assertEqual(messages, [])
        with mimic(None), reported(), self.assertRaisesRegex(ProtocolError, 'invalid reserved: reserved bits'):
            make([(9, {'reserved': RESERVED})], 'RS')
        with mimic('scapy'):
            self.assertEqual(make([(9, {'reserved': RESERVED})], 'RS')[8:].hex(),
                             option(9, 3, bytes(16), RESERVED).hex())

    def test_make_refuses_a_bad_reserved_or_too_many_addresses(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        with mimic(None):
            # 127 addresses fill the 255 units of eight octets a Length holds
            self.assertEqual(len(make([(9, {'addresses': ['::1'] * 127})], 'RS')), 8 + 255 * 8)
            for kwargs, error in (({'reserved': bytes(5)}, 'reserved'), ({'reserved': bytes(7)}, 'reserved'),
                                  ({'addresses': ['::1'] * 128}, 'invalid option size')):
                with self.subTest(kwargs=list(kwargs)), reported(), self.assertRaisesRegex(ProtocolError, error):
                    make([(10, kwargs)], 'RS')

    def test_a_length_under_3(self) -> None:
        from pcapkit.protocols.internet.icmpv6.data import AddressListOption

        for kind in KINDS:
            for length, body in ((1, b''), (2, MTU)):
                raw = RA + option(kind, length, body) + MTU
                for value in VALUES:
                    with self.subTest(kind=kind, length=length, mimic=value), mimic(value):
                        layer, messages = self.read(raw)
                        self.assertIs(type(first(layer)), AddressListOption)
                        self.assertEqual(first(layer).addresses, ())
                        below = [each for each in messages if each.startswith('warned: ') and 'below 3' in each]
                        self.assertEqual(len(below), 1 if value in STRICT else 0)
                        # Scapy reads the eight octets a Length of 2 leaves as the next option
                        self.assertEqual(keys(layer), [kind, 5, 5] if value == 'scapy' and length == 2 else [kind, 5])
                        self.rebuilds_reporting(layer, raw, len(messages))

    def test_a_construction_of_no_address(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for kind in KINDS:
            for value in VALUES:
                with self.subTest(kind=kind, mimic=value), mimic(value), reported() as messages:
                    if value in STRICT:
                        with self.assertRaisesRegex(ProtocolError, 'invalid Address List option length: 1'):
                            make([(kind, {'addresses': []}), (5, {'mtu': 1500})])
                        continue
                    made = make([(kind, {'addresses': []}), (5, {'mtu': 1500})])
                    self.assertEqual(made[16:].hex(), (option(kind, 1, b'') + MTU).hex())
                    self.rebuilds(self.read(made)[0], made)
                self.assertEqual(messages, [])

    def test_a_length_of_0_is_refused(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for kind in KINDS:
            raw = RA + option(kind, 0, addresses(1)) + MTU
            for value in VALUES:
                with self.subTest(kind=kind, mimic=value), mimic(value):
                    with reported(), self.assertRaisesRegex(ProtocolError, 'Length declares no octet'):
                        ICMPv6(io.BytesIO(raw), len(raw))
                    self.assert_refused_in_a_frame(raw)

    def test_an_even_length(self) -> None:
        for kind in KINDS:
            for length in (2, 4, 6, 254):
                count = (length - 1) // 2
                inner = option(kind, length, addresses(count) + SLLA)
                raw = RA + inner + MTU
                for value in VALUES:
                    for framed in (False, True):
                        with self.subTest(kind=kind, length=length, mimic=value, framed=framed), mimic(value):
                            layer, messages = self.read(raw, framed=framed)
                            disagrees = sum(message.startswith('warned: ') and 'Length disagrees' in message
                                            for message in messages)
                            self.assertEqual(disagrees, 1 if value in WARN_EVEN else 0)
                            self.assertEqual(keys(layer), [kind, 1, 5] if value == 'scapy' else [kind, 5])
                            self.assertEqual(len(first(layer).addresses), count)
                            if value == 'scapy':
                                self.assertEqual(first(layer)['__declared__'].hex(), inner[:-8].hex())
                            self.rebuilds_reporting(layer, raw, len(messages))

    def test_wireshark_refuses_an_even_length_whose_last_address_runs_past_the_message(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        # the eight octets past the whole addresses, and those after the option: Wireshark reads
        # sixteen octets from the first, and ends the frame "Malformed Packet" where they run past
        for after in (b'', MTU[:4], SLLA[:6]):
            for length in (2, 4):
                raw = RA + option(9, length, addresses((length - 1) // 2) + SLLA) + after
                with self.subTest(length=length, after=after.hex()), mimic('wireshark'):
                    with reported(), self.assertRaisesRegex(ProtocolError, 'Length disagrees'):
                        ICMPv6(io.BytesIO(raw), len(raw))
                    self.assert_refused_in_a_frame(raw)
                with self.subTest(length=length, after=after.hex(), mimic=None), mimic(None):
                    self.assertIsInstance(self.read(raw)[0], ICMPv6)

    def test_scapy_refuses_zeros_read_as_an_option_of_length_0_on_their_own(self) -> None:
        """Zeros past the whole addresses read as an option of Length 0, refused on their own.

        Scapy 2.8.0 reads them as ``ICMPv6NDOptUnknown``, which pcapkit does not follow, as RFC
        4861 section 4.6 has a node silently discard an ND message holding an option of Length 0.
        In a frame holding the message whole, the list reads to its Length instead (#3498).

        """
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        inner = option(10, 4, addresses(1) + bytes(8))
        raw = RA + inner
        with mimic('scapy'):
            with reported(), self.assertRaisesRegex(ProtocolError, 'Length declares no octet'):
                ICMPv6(io.BytesIO(raw), len(raw))
            layer, messages = self.read(raw, framed=True)
            self.assertEqual((messages, keys(layer)), ([], [10]))
            self.assertEqual((first(layer).length, first(layer)['__declared__'].hex()), (32, inner.hex()))
            self.rebuilds(layer, raw)

    def test_a_length_past_the_message(self) -> None:
        # the Length, the addresses the message holds, and the octets past them
        for length, count, rest in ((5, 1, b''), (7, 2, b''), (7, 2, MTU), (9, 1, UNASSIGNED), (6, 1, b'')):
            raw = RA + option(9, length, addresses(count) + rest)
            for framed in (False, True):
                with self.subTest(length=length, count=count, rest=rest.hex(), framed=framed), mimic('scapy'):
                    layer, messages = self.read(raw, framed=framed)
                    self.assertEqual(messages, [])
                    self.assertIsNone(layer.info.get('__short_read__'))
                    self.assertEqual(keys(layer), [9, *([rest[0]] if rest else [])])
                    self.assertEqual(len(first(layer).addresses), count)
                    self.rebuilds(layer, raw)
            for value in VALUES[:-1]:
                with self.subTest(length=length, count=count, rest=rest.hex(), mimic=value), mimic(value):
                    self.assert_refused_in_a_frame(raw)

    def test_on_its_own_a_list_the_data_ends_inside_is_a_cut(self) -> None:
        for length, count in ((5, 1), (7, 2), (7, 0)):
            raw = RA + option(10, length, addresses(count))
            for value in VALUES[:-1]:
                with self.subTest(length=length, count=count, mimic=value), mimic(value):
                    layer, _ = self.read(raw)
                    self.assertIsNotNone(layer.info.get('__short_read__'))
                    # RFC 3122 section 3.1: (Length - 1) / 2 addresses, those the data lacks as zeros
                    missing = (length - 1) // 2 - count
                    self.assertEqual(first(layer).addresses[count:], (ipaddress.IPv6Address(0),) * missing)
                    self.rebuilds(layer, raw)

    def test_every_cut(self) -> None:
        """Cut at every octet, behind IPv6 declaring the whole message and on its own.

        On its own, ``scapy`` reads the end of the data as the message's, so the octets of an
        address it ends inside read as the next option, as Scapy reads them; their zeros read
        as an option of Length 0, which is refused. Behind IPv6 it reads a cut so too, but where
        pcapkit refuses those octets, which it reads with the list to its Length, as unset (#3450).
        A cut ahead of the options ``scapy`` refuses, keeping it as ``Raw`` behind IPv6 (#3488).

        """
        from pcapkit.protocols.internet.icmpv6.data import AddressListOption, UnknownOption
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.utilities.exceptions import ProtocolError

        whole = HEADS['NA'] + option(10, 5, addresses(2), RESERVED) + MTU
        # a cut before the Length reads the option undecoded, whatever its type
        model = {len(HEADS['NA']) + 1: UnknownOption}
        for cut in range(4, len(whole)):
            part = whole[:cut]
            for value in VALUES:
                with self.subTest(cut=cut, mimic=value), mimic(value), warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    frame = mld_ipv6(part, len(whole))
                    layers = [IPv6(io.BytesIO(frame), len(frame)).payload]
                    if value == 'scapy' and cut < len(HEADS['NA']):
                        # scapy keeps a message short of its options as ``Raw`` (#3488)
                        self.assertNotIsInstance(layers[0], ICMPv6)
                        with self.assertRaisesRegex(ProtocolError, 'message cut short'):
                            ICMPv6(io.BytesIO(part), len(part))
                        continue
                    try:
                        layers.append(ICMPv6(io.BytesIO(part), len(part)))
                    except ProtocolError as error:
                        self.assertEqual(value, 'scapy')
                        self.assertIn('Length declares no octet: <NDOption.Unassigned: 0>', str(error))
                    for layer in layers:
                        self.assertIsInstance(layer, ICMPv6)
                        self.assertEqual(type(layer.info).__name__, 'NeighborAdvertisement')
                        if cut > len(HEADS['NA']):
                            self.assertIs(type(first(layer)), model.get(cut, AddressListOption))
                        for data in (layer.info, layer.info.to_dict()):
                            self.assertEqual(bytes(ICMPv6.from_data(data)).hex(), part.hex())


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

    def test_each_length(self) -> None:
        from scapy.layers.inet6 import ICMPv6NDOptSrcAddrList, ICMPv6NDOptTgtAddrList

        for kind, klass in zip(KINDS, (ICMPv6NDOptSrcAddrList, ICMPv6NDOptTgtAddrList)):
            for length in range(1, 8):
                for rest in (MTU, SLLA + MTU, UNASSIGNED + SLLA):
                    raw = RA + option(kind, length, (addresses(3) + rest)[:8 * length - 8], RESERVED) + rest
                    with self.subTest(kind=kind, length=length, rest=rest.hex()), mimic('scapy'):
                        theirs = self.theirs(raw)
                        ours, messages = self.read(raw)
                        self.assertEqual(messages, [])
                        self.assertIs(type(theirs[0]), klass)
                        self.assertEqual([each.type for each in theirs], keys(ours))
                        self.assertEqual((theirs[0].len, theirs[0].res), (length, RESERVED))
                        self.assertEqual(theirs[0].addrlist, [str(each) for each in first(ours).addresses])

    def test_past_the_message(self) -> None:
        for length, count, rest in ((5, 1, b''), (7, 2, MTU), (9, 1, UNASSIGNED)):
            raw = RA + option(9, length, addresses(count) + rest)
            with self.subTest(length=length, count=count), mimic('scapy'):
                theirs = self.theirs(raw)
                ours, _ = self.read(raw, framed=True)
                self.assertEqual([each.type for each in theirs], keys(ours))
                self.assertEqual(theirs[0].addrlist, [str(each) for each in first(ours).addresses])

    def test_the_departures(self) -> None:
        """What :meth:`AddressListTests.test_a_length_of_0_is_refused` and zeros past the addresses refuse."""
        from scapy.layers.inet6 import ICMPv6NDOptUnknown

        # a Length of 0 reads the addresses of all but the message's last eight octets past the Reserved
        theirs = self.theirs(RA + option(9, 0, addresses(1)) + MTU)
        self.assertEqual((theirs[0].len, theirs[0].addrlist, theirs[1].type),
                         (0, [str(ipaddress.IPv6Address(address(0)))], 5))
        theirs = self.theirs(RA + option(10, 4, addresses(1) + bytes(8)))
        self.assertEqual([(type(each), each.len) for each in theirs[1:]], [(ICMPv6NDOptUnknown, 0)])

    def test_construction(self) -> None:
        from scapy.layers.inet6 import ICMPv6NDOptSrcAddrList, ICMPv6NDOptTgtAddrList

        for kind, klass in zip(KINDS, (ICMPv6NDOptSrcAddrList, ICMPv6NDOptTgtAddrList)):
            for count in (0, 1, 3):
                listed = [str(ipaddress.IPv6Address(address(index))) for index in range(count)]
                with self.subTest(kind=kind, count=count), mimic('scapy'), reported() as messages:
                    self.assertEqual(bytes(klass(addrlist=listed)).hex(),
                                     make([(kind, {'addresses': listed})], 'RS')[8:].hex())
                self.assertEqual(messages, [])


if __name__ == '__main__':
    unittest.main()
