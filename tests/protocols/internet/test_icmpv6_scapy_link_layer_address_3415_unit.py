# -*- coding: utf-8 -*-
"""Under ``PCAPKIT_MIMIC=scapy``, a Link-Layer Address option reads as Scapy 2.8.0 reads it.

GitHub issue #3415, after #3407. Scapy 2.8.0's ``ICMPv6NDOptSrcLLAddr`` and
``ICMPv6NDOptDstLLAddr`` in ``scapy/layers/inet6.py`` read a ``SourceMACField`` of six octets
whatever the Length, and ``guess_payload_class`` hands the octets past it on as the next option.
Under ``scapy``, a Source or Target Link-Layer Address option (RFC 4861 section 4.6.1) of any
Length, 0 included, takes eight octets and the rest read as options, as
``link_layer_address_length`` and ``nd_option_length_mimic`` have it; it reads and builds
silently and rebuilds byte-exactly, its Length kept. Zeros past the six octets read as an
option of Length 0, refused as RFC 4861 section 4.6 has the message discarded, and a fresh
construction of an address other than six octets is refused, as it would not read back.

Unset, ``wireshark`` and ``dpkt`` read the address by the Length, as ``dissect_icmpv6_nd_opt``
(``epan/dissectors/packet-icmpv6.c``) reads ``opt_len - 2`` octets silently, as tshark 5.0.0
shows. Where Scapy is installed, it reads each case as the mimic does, on the release CI pins
alone (#3404). Every octet string is built here.

"""
from __future__ import annotations

import ipaddress
import unittest
from typing import TYPE_CHECKING

from tests._support import skip_unless_pinned
from tests.protocols._rebuild import reported
from tests.protocols.internet.test_icmpv6_dnssl_wireshark_name_3304_unit import MTU, RA
from tests.protocols.internet.test_icmpv6_scapy_address_lists_3407_unit import (HAS_SCAPY, SLLA, UNASSIGNED,
                                                                                ReadTestCase, mimic)

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): one process variable's switch at one site, interpreter-independent
#: pure Python.
__tier__ = 'LATEST'

#: The values that read the address by the Length.
OTHERS = (None, 'wireshark', 'dpkt')

#: The address each option carries, of six octets.
MAC = bytes.fromhex('020000000001')

#: Source and Target Link-Layer Address, the option types (RFC 4861 section 4.6.1).
KINDS = (1, 2)

#: Lengths other than the one unit six octets fill.
LENGTHS = (0, 2, 3, 4)

#: The options filling a Length past one unit, eight octets each.
INNER = (MTU, UNASSIGNED, SLLA)

#: The Neighbor Discovery messages ahead of their options (RFC 4861 sections 4.1 to 4.5).
HEADS = {
    'RS': bytes.fromhex('8500' 'abcd' '00000000'),
    'RA': RA,
    'NS': bytes.fromhex('8700' 'abcd' '00000000') + ipaddress.IPv6Address('fe80::1').packed,
    'NA': bytes.fromhex('8800' 'abcd' 'e0000000') + ipaddress.IPv6Address('fe80::1').packed,
    'Redirect': (bytes.fromhex('8900' 'abcd' '00000000') + ipaddress.IPv6Address('fe80::1').packed
                 + ipaddress.IPv6Address('2001:db8::1').packed),
}


def lla(kind: int, length: int, inner: bytes = MTU) -> bytes:
    """A Link-Layer Address option of ``kind`` declaring ``length``: :data:`MAC`, then ``inner`` to fill it."""
    return bytes([kind, length]) + MAC + inner * max(length - 1, 0)


def keys(layer: 'Any') -> 'list[int]':
    """The types of ``layer``'s options, in order."""
    return [int(key) for key, _ in layer.info.options.items(multi=True)]


def first(layer: 'Any') -> 'Any':
    """``layer``'s first option."""
    return next(value for _, value in layer.info.options.items(multi=True))


class LinkLayerAddressTests(ReadTestCase):
    """A Source or Target Link-Layer Address option, under each value."""

    def test_scapy_reads_six_octets_and_the_rest_as_options(self) -> None:
        for name, head in HEADS.items():
            for kind in KINDS:
                for length in LENGTHS:
                    for inner in INNER:
                        option = lla(kind, length, inner)
                        raw = head + option + MTU
                        for framed in (False, True):
                            with self.subTest(message=name, kind=kind, length=length, inner=inner.hex(),
                                              framed=framed), mimic('scapy'):
                                layer, messages = self.read(raw, framed=framed)
                                self.assertEqual(messages, [])
                                self.assertEqual(keys(layer), [kind, *[inner[0]] * max(length - 1, 0), 5])
                                read = first(layer)
                                self.assertEqual((read.length, read.link_layer_address), (8 * length, MAC))
                                self.assertEqual(read['__declared__'].hex(), option[:8].hex())
                                self.rebuilds(layer, raw)

    def test_the_other_values_read_it_by_its_length(self) -> None:
        for kind in KINDS:
            for length in LENGTHS[1:]:
                raw = RA + lla(kind, length) + MTU
                for value in OTHERS:
                    with self.subTest(kind=kind, length=length, mimic=value), mimic(value):
                        layer, messages = self.read(raw)
                        self.assertEqual((messages, keys(layer)), ([], [kind, 5]))
                        self.assertEqual(first(layer).link_layer_address, MAC + MTU * (length - 1))
                        self.rebuilds(layer, raw)

    def test_the_other_values_refuse_a_length_of_0(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        raw = RA + lla(1, 0) + MTU
        for value in OTHERS:
            with self.subTest(mimic=value), mimic(value), reported():
                with self.assertRaisesRegex(ProtocolError, 'Length declares no octet'):
                    ICMPv6(raw, len(raw))

    def test_a_length_of_1_is_the_control(self) -> None:
        for kind in KINDS:
            raw = RA + lla(kind, 1) + MTU
            with mimic(None):
                unset, _ = self.read(raw)
            for value in (*OTHERS, 'scapy'):
                with self.subTest(kind=kind, mimic=value), mimic(value):
                    layer, messages = self.read(raw)
                    self.assertEqual((messages, keys(layer)), ([], [kind, 5]))
                    self.assertEqual(layer.info, unset.info)
                    self.rebuilds(layer, raw)

    def test_scapy_reads_one_whose_length_runs_past_the_message(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from tests.protocols.internet.test_icmpv6_mld_2812_unit import ipv6 as mld_ipv6

        for length in (2, 3, 255):
            raw = RA + lla(1, length)[:8]
            for framed in (False, True):
                with self.subTest(length=length, framed=framed), mimic('scapy'):
                    layer, messages = self.read(raw, framed=framed)
                    self.assertEqual((messages, keys(layer)), ([], [1]))
                    self.assertIsNone(layer.info.get('__short_read__'))
                    self.assertEqual(first(layer).link_layer_address, MAC)
                    self.rebuilds(layer, raw)
            # on its own the message ends where the data does, a cut; behind IPv6 it is refused
            for value in OTHERS:
                with self.subTest(length=length, mimic=value), mimic(value):
                    self.assertIsNotNone(self.read(raw)[0].info.get('__short_read__'))
                    frame = mld_ipv6(raw, len(raw))
                    with reported():
                        self.assertNotIsInstance(IPv6(frame, len(frame)).payload, ICMPv6)

    def test_scapy_refuses_zeros_read_as_an_option_of_length_0(self) -> None:
        """Zeros padding a longer address read as an option of Length 0, and are refused.

        Scapy 2.8.0 reads them as ``ICMPv6NDOptUnknown``, which pcapkit does not follow, as
        RFC 4861 section 4.6 has a node silently discard an ND message holding an option of
        Length 0, as after any option Scapy frames by its fields. They read as the address
        under unset.

        """
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.utilities.exceptions import ProtocolError
        from tests.protocols.internet.test_icmpv6_mld_2812_unit import ipv6 as mld_ipv6

        for option in (lla(1, 2, bytes(8)), lla(2, 3, bytes(8))):
            raw = RA + option + MTU
            with self.subTest(option=option.hex()), mimic('scapy'):
                with reported(), self.assertRaisesRegex(ProtocolError, 'Length declares no octet'):
                    ICMPv6(raw, len(raw))
                frame = mld_ipv6(raw, len(raw))
                with reported() as messages:
                    layer = IPv6(frame, len(frame)).payload
                self.assertEqual(messages, [])
                self.assertNotIsInstance(layer, ICMPv6)
                self.assertEqual(bytes(layer).hex(), raw.hex())
            with mimic(None):
                self.assertEqual(first(self.read(raw)[0]).link_layer_address, option[2:])

    def test_scapy_keeps_a_capture_cut(self) -> None:
        whole = RA + lla(1, 2) + MTU
        for cut in range(len(RA) + 2, len(whole)):
            with self.subTest(cut=cut), mimic('scapy'):
                layer, messages = self.read(whole[:cut], framed=True, declared=len(whole))
                self.assertEqual(messages, [])
                self.assertIsNotNone(layer.info.get('__short_read__'))
                self.assertEqual(first(layer).length, 16)
                self.rebuilds(layer, whole[:cut])

    def test_scapy_construction(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        def make(kind: int, address: bytes) -> bytes:
            return bytes(object.__new__(ICMPv6).make(type=133, checksum=b'\xab\xcd', body={
                'options': [(kind, {'link_layer_address': address})]}))

        for kind in KINDS:
            with self.subTest(kind=kind), mimic('scapy'), reported() as messages:
                made = make(kind, MAC)
                self.assertEqual(made.hex(), (HEADS['RS'] + lla(kind, 1)).hex())
                layer, _ = self.read(made)
                self.assertEqual((keys(layer), first(layer).link_layer_address), ([kind], MAC))
                self.rebuilds(layer, made)
            self.assertEqual(messages, [])
            for address in (b'', MAC[:4], MAC + MTU, bytes(22)):
                with self.subTest(kind=kind, address=address.hex()), mimic('scapy'), reported():
                    with self.assertRaisesRegex(ProtocolError, 'invalid link_layer_address'):
                        make(kind, address)
                    if len(address) % 8 == 6:
                        with mimic(None):
                            self.assertEqual(make(kind, address).hex(),
                                             (HEADS['RS'] + bytes([kind, len(address) // 8 + 1]) + address).hex())


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(ReadTestCase):
    """Scapy itself reads each case as the mimic does."""

    def setUp(self) -> None:
        from scapy import VERSION

        super().setUp()
        skip_unless_pinned(self, 'scapy', VERSION)

    @staticmethod
    def theirs(name: str, raw: bytes) -> 'list[Any]':
        """``raw`` read by Scapy as the message ``name``, its options in order."""
        from scapy.layers import inet6
        from scapy.packet import NoPayload

        layer = getattr(inet6, {'RS': 'ICMPv6ND_RS', 'RA': 'ICMPv6ND_RA', 'NS': 'ICMPv6ND_NS',
                                'NA': 'ICMPv6ND_NA', 'Redirect': 'ICMPv6ND_Redirect'}[name])(raw).payload
        options = []
        while not isinstance(layer, NoPayload):
            options.append(layer)
            layer = layer.payload
        return options

    def test_each_length(self) -> None:
        for name, head in HEADS.items():
            for kind in KINDS:
                for length in (0, 1, 2, 3):
                    for inner in INNER:
                        raw = head + lla(kind, length, inner) + MTU
                        with self.subTest(message=name, kind=kind, length=length, inner=inner.hex()), mimic('scapy'):
                            theirs = self.theirs(name, raw)
                            ours, messages = self.read(raw)
                            self.assertEqual(messages, [])
                            self.assertEqual([each.type for each in theirs], keys(ours))
                            self.assertEqual((theirs[0].len, theirs[0].lladdr),
                                             (first(ours).length // 8, ':'.join(f'{octet:02x}' for octet in MAC)))

    def test_past_the_message(self) -> None:
        for length in (2, 3, 255):
            raw = RA + lla(1, length)[:8]
            with self.subTest(length=length), mimic('scapy'):
                theirs = self.theirs('RA', raw)
                ours, _ = self.read(raw)
                self.assertEqual([each.type for each in theirs], keys(ours))

    def test_zeros_scapy_reads_as_an_unknown_option(self) -> None:
        """The departure :meth:`LinkLayerAddressTests.test_scapy_refuses_zeros_read_as_an_option_of_length_0` pins."""
        from scapy.layers.inet6 import ICMPv6NDOptUnknown

        theirs = self.theirs('RA', RA + lla(1, 2, bytes(8)) + MTU)
        self.assertEqual([(type(each), each.type, each.len) for each in theirs[1:2]], [(ICMPv6NDOptUnknown, 0, 0)])

    def test_construction(self) -> None:
        from scapy.layers.inet6 import ICMPv6NDOptDstLLAddr, ICMPv6NDOptSrcLLAddr

        for kind, option in zip(KINDS, (ICMPv6NDOptSrcLLAddr, ICMPv6NDOptDstLLAddr)):
            with self.subTest(kind=kind):
                self.assertEqual(bytes(option(lladdr=':'.join(f'{octet:02x}' for octet in MAC))).hex(),
                                 lla(kind, 1).hex())
                # Scapy zero-pads a short address and cuts a long one, which the mimic refuses
                self.assertEqual(bytes(option(lladdr=MAC[:4])).hex(), bytes([kind, 1]).hex() + MAC[:4].hex() + '0000')
                self.assertEqual(bytes(option(lladdr=MAC + MTU)).hex(), lla(kind, 1).hex())


if __name__ == '__main__':
    unittest.main()
