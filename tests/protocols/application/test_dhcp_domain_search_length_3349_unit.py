# -*- coding: utf-8 -*-
"""A DHCP Domain Search name over 255 octets is warned of and refused, and under ``PCAPKIT_MIMIC=wireshark`` has no text.

GitHub issue #3349, after #3343 for DNS. RFC 3397 section 2 writes the Domain Search
option's names as RFC 1035 does, in the data of the option's instances concatenated
(RFC 3396 section 7), its pointers offsets into that data. RFC 1035 section 2.3.4 caps a
name at 255 octets, the labels its pointers lead to counted. As ruled on #3234, a
length cap is a value rule:

* unset, a parse warns once per such name and reads on, a rebuild warns and gives the
  octets back, and a construction is refused;
* under ``wireshark``, ``dissect_dhcpopt_dhcp_domain_search`` in
  ``epan/dissectors/packet-dhcp.c`` reads each name with ``get_dns_name``, and
  ``expand_dns_name`` in ``epan/dissectors/packet-dns.c`` names it ``<Name too long>``,
  with no expert info, so it is read and built silently, with no text;
* under ``dpkt``, ``DHCP.unpack`` in ``dpkt/dhcp.py`` keeps each option's octets, and
  under ``scapy``, ``DHCPOptionsField.m2i`` in ``scapy/layers/dhcp.py`` keeps option
  119's, so it is read and built silently.

One option can hold such a name too: :data:`NEST`'s backward pointers each re-read the
octets of the label before it. #3304's port of ``get_dns_name`` is the oracle the
``wireshark`` reads are held to; tshark 4.6.10 reads the fixed cases as it does. Every
octet string is built here.

"""
from __future__ import annotations

import contextlib
import importlib.util
import random
import re
import struct
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class
from tests.protocols._rebuild import reported
from tests.protocols.internet.test_icmpv6_dnssl_wireshark_name_3304_unit import LONG, get_dns_name

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): per-protocol field tests and a process variable's switch at one
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Whether DPKT and Scapy are installed, for the tests holding them to the rows.
HAS_DPKT = importlib.util.find_spec('dpkt') is not None
HAS_SCAPY = importlib.util.find_spec('scapy') is not None

#: The magic cookie, 99.130.83.99 (RFC 2132 section 2).
COOKIE = bytes((99, 130, 83, 99))


def label(size: int, octet: bytes = b'a') -> bytes:
    """A plain label of ``size`` octets."""
    return bytes([size]) + octet * size


def pointer(offset: int) -> bytes:
    """A compression pointer to ``offset``."""
    return struct.pack('!H', 0xC000 | offset)


#: A name of 255 octets, the most RFC 1035 section 2.3.4 allows.
AT_CAP = label(63) * 3 + label(61) + b'\x00'
#: A name of 256 octets, one past the cap.
PAST_CAP = label(63) * 3 + label(62) + b'\x00'
#: Five 63-octet labels: 321 octets, a 320-character name.
FIVE = label(63) * 5 + b'\x00'
#: A name of 203 octets, which :data:`OWNER265` points to.
Q203 = label(63) * 3 + label(9) + b'\x00'
#: Two 30-octet labels, then a pointer to :data:`Q203` at offset 0: 64 octets where
#: it is, and 265 with the labels it points to.
OWNER265 = label(30) * 2 + pointer(0)
#: A name well within the cap, its root octet at offset 4.
NET = b'\x03net\x00'
#: Labels of 254 octets, then a pointer to the root octet of :data:`NET` at offset 4:
#: 256 octets where it is, but a 255-octet name.
OWNER255 = label(63) * 3 + label(61) + pointer(4)


def nest() -> bytes:
    """A 66-octet option holding one 281-octet name, its pointers all backward.

    At offset ``2 * j`` a label of ``63 - 4 * j`` octets ends just before a pointer to
    offset ``2 * j + 2``, inside the label before it, for ``j`` up to 3; the fifth label
    ends at a root octet. So the name is labels of 63, 59, 55, 51 and 47 octets.

    """
    data = bytearray(b'n' * 66)
    for index in range(5):
        data[2 * index] = 63 - 4 * index
    data[56] = 0
    for index in range(4):
        data[64 - 2 * index:66 - 2 * index] = pointer(2 * index + 2)
    return bytes(data)


#: One option holding a 281-octet name.
NEST = nest()


def header() -> bytes:
    """The fixed 236 octets of a message from an Ethernet client (RFC 2131 section 2)."""
    chaddr = bytes.fromhex('000b8201fc42')
    return (struct.pack('!BBBBIHH', 1, 1, len(chaddr), 0, 0x3349, 0, 0) + bytes(16)
            + chaddr.ljust(16, b'\x00') + bytes(192))


def opt(data: bytes) -> bytes:
    """A Domain Search option carrying ``data``."""
    return bytes((119, len(data))) + data


def split(data: bytes, *cuts: int) -> 'list[bytes]':
    """``data`` cut at each offset of ``cuts``, each piece one instance's data."""
    bounds = (0, *cuts, len(data))
    return [data[start:stop] for start, stop in zip(bounds, bounds[1:])]


def dhcp(*pieces: bytes) -> bytes:
    """A DHCPDISCOVER carrying a Domain Search instance of each of ``pieces``."""
    return header() + COOKIE + b'\x35\x01\x01' + b''.join(opt(piece) for piece in pieces) + b'\xff'


def bootp(*pieces: bytes) -> bytes:
    """A BOOTREQUEST, with no DHCP Message Type, carrying ``pieces`` likewise."""
    return header() + COOKIE + b''.join(opt(piece) for piece in pieces) + b'\xff'


def fields(*pieces: bytes) -> 'dict[str, Any]':
    """The keywords that construct :func:`dhcp`'s message, each instance given as octets."""
    return {'xid': 0x3349, 'chaddr': '00:0b:82:01:fc:42',
            'options': [{'code': 53, 'data': {'type': 1}}, *({'code': 119, 'data': piece} for piece in pieces),
                        {'code': 255}]}


#: A name of 321 octets, split across two instances (200 octets and 121).
SPLIT321 = split(FIVE, 200)
#: One of 256 octets, likewise.
SPLIT256 = split(PAST_CAP, 200)
#: :data:`OWNER265` in a second instance, its pointer into the first.
COMPRESSED = [Q203, OWNER265]
#: Two names over the cap, 321 octets and 256, across three instances.
TWO = split(FIVE + PAST_CAP, 250, 500)


def text(name: bytes) -> str:
    """``name``'s labels in presentation form; every label here is plain ASCII."""
    from pcapkit.corekit.schema.domain_name import name_to_text, read_name

    return name_to_text(read_name(name, 0, follow=False)[0])


def message(octets: int) -> str:
    """The warning for a name of ``octets`` octets."""
    return f'DHCP: [Option 119] invalid domain name: {octets} octets, over 255'


def warned(*octets: int) -> 'list[str]':
    """What :func:`~tests.protocols._rebuild.reported` collects for names of ``octets`` octets: logged, then warned."""
    return [f'logged: {message(size)}' for size in octets] + [f'warned: {message(size)}' for size in octets]


def wireshark_names(data: bytes) -> 'list[Optional[bytes]]':
    """Each name of the option data ``data``, as ``dissect_dhcpopt_dhcp_domain_search``
    shows it, None for ``<Name too long>``; pointers are offsets into ``data``."""
    found = []  # type: list[Optional[bytes]]
    offset = 0
    while offset < len(data):
        written, used, _ = get_dns_name(data, offset, 0)
        found.append(None if written == LONG else written)  # type: ignore[arg-type]
        offset += used
    return found


class TestDomainSearchNameLength(unittest.TestCase):
    """Parse, rebuild and construction of a Domain Search name over 255 octets, under each ``PCAPKIT_MIMIC`` value."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    @contextlib.contextmanager
    def mimic(self, value: 'Optional[str]') -> 'Iterator[None]':
        """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
        from pcapkit.utilities import config

        with mock.patch.object(config, 'MIMIC', value):
            yield

    def parse(self, data: bytes) -> 'Any':
        """``data`` parsed through the family base."""
        from pcapkit.protocols.application.dhcp.protocol import DHCP

        return DHCP(data)

    def datagram(self, data: bytes) -> bytes:
        """``data`` in a UDP datagram from port 68 to 67."""
        return struct.pack('!HHHH', 68, 67, 8 + len(data), 0) + data

    def search(self, layer: 'Any') -> 'Any':
        """The decoded Domain Search data of ``layer``: its split option's, or its one option's."""
        found = [option.data for option in (*layer.info.options, *layer.info.split_options) if option.code == 119
                 and not isinstance(option.data, bytes)]
        self.assertEqual(len(found), 1)
        return found[0]

    def names(self, layer: 'Any') -> 'list[Optional[str]]':
        """The text of each Domain Search name of ``layer``."""
        return [name.name for name in self.search(layer).names]

    def assertRebuilds(self, layer: 'Any', expected: 'list[str]') -> None:  # pylint: disable=invalid-name
        """``layer`` rebuilt from its data model and its dict: its octets and info, reporting ``expected``."""
        for path, data in (('model', layer.info), ('dict', layer.info.to_dict())):
            with self.subTest(path=path):
                with reported() as messages:
                    rebuilt = type(layer).from_data(data)
                self.assertEqual((rebuilt.data.hex(), rebuilt.info, messages),
                                 (layer.data.hex(), layer.info, expected))

    def test_the_cap_and_the_cases(self) -> None:
        from pcapkit.corekit.const.domain_name import NAME_LIMIT
        from pcapkit.corekit.schema.domain_name import name_length, read_name

        self.assertEqual(NAME_LIMIT, 255)
        self.assertEqual((len(AT_CAP), len(PAST_CAP), len(FIVE), len(Q203)), (255, 256, 321, 203))
        self.assertEqual((len(OWNER265), len(OWNER255), len(NEST)), (64, 256, 66))
        self.assertEqual([len(piece) for piece in TWO], [250, 250, 77])
        # A pointer counts the labels it leads to.
        self.assertEqual(name_length(read_name(b''.join(COMPRESSED), len(Q203))[0]), 265)
        self.assertEqual(name_length(read_name(NET + OWNER255, len(NET))[0]), 255)
        labels, literal, target, end = read_name(NEST, 0)
        self.assertEqual(([len(item) for item in labels], literal, target, end), ([63, 59, 55, 51, 47], 1, 2, 66))
        self.assertEqual(name_length(labels), 281)
        # tshark 4.6.10: the 255-octet names in full, the longer ones as <Name too long>.
        for data, expected in (
                (AT_CAP, [text(AT_CAP)[:-1].encode()]),
                (PAST_CAP, [None]),
                (FIVE, [None]),
                (b''.join(COMPRESSED), [text(Q203)[:-1].encode(), None]),
                (NET + OWNER255, [b'net', text(AT_CAP)[:-1].encode()]),
                (FIVE + PAST_CAP, [None, None]),
                (NEST, [None]),
        ):
            with self.subTest(data=data.hex()):
                self.assertEqual(wireshark_names(data), expected)

    def test_a_name_at_the_cap_reads_silently(self) -> None:
        from pcapkit.protocols.application.dhcpv4.protocol import DHCPv4

        for value in (None, 'wireshark', 'dpkt', 'scapy'):
            for case, pieces in (
                    ('split', split(AT_CAP, 200)),
                    # 256 octets where it is, but the pointer stands for the root label alone.
                    ('a compressed name', split(NET + OWNER255, 200)),
            ):
                with self.subTest(mimic=value, case=case), self.mimic(value):
                    with reported() as messages:
                        layer = self.parse(dhcp(*pieces))
                    self.assertEqual((self.names(layer)[-1], messages), (text(AT_CAP), []))
                    self.assertRebuilds(layer, [])
                    with reported() as messages:
                        built = DHCPv4.from_fields(**fields(*pieces))
                    self.assertEqual((built.data.hex(), messages), (dhcp(*pieces).hex(), []))

    def test_a_parse_warns_and_reads_on(self) -> None:
        from pcapkit.protocols.application.dhcp.data import DomainSearch
        from pcapkit.protocols.transport.udp.protocol import UDP

        for case, pieces, sizes in (
                ('321 octets, split', SPLIT321, (321,)),
                ('256 octets, split', SPLIT256, (256,)),
                # 64 octets where it is: the labels its pointer leads to, in the first instance, count.
                ('a compressed name', COMPRESSED, (265,)),
                # Warned of once per name.
                ('two names', TWO, (321, 256)),
                # One instance, no concatenation.
                ('one option', [NEST], (281,)),
        ):
            with self.subTest(case=case), self.mimic(None):
                with reported() as messages:
                    layer = self.parse(dhcp(*pieces))
                self.assertEqual(messages, warned(*sizes))
                # Decoded, not kept raw, every name with its text.
                self.assertIsInstance(self.search(layer), DomainSearch)
                self.assertNotIn(None, self.names(layer))
                self.assertRebuilds(layer, warned(*sizes))
                # Behind UDP, it decodes too.
                with reported() as messages:
                    outer = UDP(self.datagram(dhcp(*pieces)))
                self.assertEqual((str(outer.protochain), messages), ('UDP:DHCP', warned(*sizes)))
                self.assertRebuilds(outer, warned(*sizes))

    def test_bootp_concatenates_and_decodes_none(self) -> None:
        for value in (None, 'wireshark'):
            with self.subTest(mimic=value), self.mimic(value):
                with reported() as messages:
                    layer = self.parse(bootp(*SPLIT321))
                self.assertEqual((type(layer).__name__, messages), ('BOOTP', []))
                self.assertEqual([option.data for option in layer.info.vend[:2]], SPLIT321)
                self.assertRebuilds(layer, [])

    def test_a_construction_is_refused(self) -> None:
        from pcapkit.corekit.schema.domain_name import read_name
        from pcapkit.protocols.application.dhcpv4.protocol import DHCPv4
        from pcapkit.utilities.exceptions import ProtocolError

        labels, literal, target, _ = read_name(NEST, 0)
        with self.mimic(None):
            with reported():
                parsed = self.parse(dhcp(*SPLIT321))
            for case, size, build in (
                    ('split octets', 321, lambda: DHCPv4.from_fields(**fields(*SPLIT321))),
                    ('the class', 256, lambda: DHCPv4(**fields(*SPLIT256))),
                    ('compressed', 265, lambda: DHCPv4.from_fields(**fields(*COMPRESSED))),
                    ('the first of two', 321, lambda: DHCPv4.from_fields(**fields(*TWO))),
                    ('parsed data', 321, lambda: DHCPv4.from_fields(options=parsed.info.options)),
                    ('one option', 281, lambda: DHCPv4.from_fields(**fields(NEST))),
                    # Refused, not kept as raw octets.
                    ('one option, its fields', 281, lambda: DHCPv4.from_fields(options=[
                        {'code': 53, 'data': {'type': 1}},
                        {'code': 119, 'data': {'names': [{'labels': labels, 'literal': literal,
                                                          'pointer': target}]}},
                        {'code': 255}])),
            ):
                with self.subTest(call=case), reported():
                    with self.assertRaisesRegex(ProtocolError, f'^{re.escape(message(size))}$'):
                        build()

    def test_wireshark_reads_it_silently_with_no_text(self) -> None:
        from pcapkit.protocols.transport.udp.protocol import UDP

        for case, pieces in (
                ('321 octets, split', SPLIT321),
                ('256 octets, split', SPLIT256),
                ('a compressed name', COMPRESSED),
                ('two names', TWO),
                ('one option', [NEST]),
        ):
            with self.subTest(case=case), self.mimic('wireshark'):
                with reported() as messages:
                    layer = self.parse(dhcp(*pieces))
                self.assertEqual(messages, [])
                self.assertEqual([item if item is None else item.encode()[:-1] for item in self.names(layer)],
                                 wireshark_names(b''.join(pieces)))
                self.assertRebuilds(layer, [])
                with reported() as messages:
                    outer = UDP(self.datagram(dhcp(*pieces)))
                self.assertEqual((str(outer.protochain), messages), ('UDP:DHCP', []))
                self.assertRebuilds(outer, [])
        # The labels and the compression are kept.
        with self.mimic('wireshark'), reported():
            name = self.search(self.parse(dhcp(*COMPRESSED))).names[1]
        self.assertEqual((name.name, name.labels, name.literal, name.pointer),
                         (None, (b'a' * 30,) * 2 + (b'a' * 63,) * 3 + (b'a' * 9,), 2, 0))

    def test_wireshark_builds_it(self) -> None:
        from pcapkit.protocols.application.dhcpv4.protocol import DHCPv4

        with self.mimic('wireshark'):
            for case, pieces in (('split octets', SPLIT321), ('one option', [NEST])):
                with self.subTest(case=case):
                    with reported() as messages:
                        made = DHCPv4.from_fields(**fields(*pieces))
                    self.assertEqual((made.data.hex(), self.names(made), messages),
                                     (dhcp(*pieces).hex(), [None], []))
                    self.assertRebuilds(made, [])

    def test_dpkt_and_scapy_read_and_build_it_silently(self) -> None:
        from pcapkit.protocols.application.dhcpv4.protocol import DHCPv4

        for value in ('dpkt', 'scapy'):
            for case, pieces in (('321 octets, split', SPLIT321), ('a compressed name', COMPRESSED),
                                 ('two names', TWO), ('one option', [NEST])):
                with self.subTest(mimic=value, case=case), self.mimic(value):
                    with reported() as messages:
                        layer = self.parse(dhcp(*pieces))
                        made = DHCPv4.from_fields(**fields(*pieces))
                    self.assertEqual((made.data.hex(), messages), (dhcp(*pieces).hex(), []))
                    self.assertNotIn(None, self.names(layer))
                    self.assertRebuilds(layer, [])

    def test_a_rebuild_under_a_mimic_is_silent(self) -> None:
        # What a parse read unset rebuilds silently where the engine reads it silently.
        with self.mimic(None), reported():
            layer = self.parse(dhcp(*SPLIT321))
        for value in ('dpkt', 'scapy'):
            with self.subTest(mimic=value), self.mimic(value):
                self.assertRebuilds(layer, [])

    @unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
    def test_the_installed_dpkt_agrees(self) -> None:
        import dpkt

        for pieces in (SPLIT321, COMPRESSED, TWO, [NEST]):
            with self.subTest(pieces=len(pieces)):
                packet = dpkt.dhcp.DHCP(dhcp(*pieces))
                self.assertEqual([data for code, data in packet.opts if code == 119], pieces)
                self.assertEqual(bytes(packet), dhcp(*pieces))

    @unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
    def test_the_installed_scapy_agrees(self) -> None:
        from scapy.layers.dhcp import BOOTP, DHCP

        for pieces in (SPLIT321, COMPRESSED, TWO, [NEST]):
            with self.subTest(pieces=len(pieces)):
                packet = BOOTP(dhcp(*pieces))
                self.assertEqual([item[1] for item in packet[DHCP].options
                                  if isinstance(item, tuple) and item[0] == 119], pieces)
                self.assertEqual(bytes(packet), dhcp(*pieces))

    def test_the_oracle(self) -> None:
        """Random names around the cap, compressed or not and split at random, held to the
        port of ``get_dns_name`` and to the cap."""
        rng = random.Random(3349)
        seen = set()
        for _ in range(200):
            target, first = rng.randint(2, 254), b''
            while len(first) + 1 < target:
                first += label(rng.randint(1, min(63, max(1, target - len(first) - 2))), b'q')
            first += b'\x00'
            second = b''.join(label(rng.randint(1, 63), b'o') for _ in range(rng.randint(1, 6)))
            compressed = rng.random() < 0.5
            data = first + second + (pointer(0) if compressed else b'\x00')
            sizes = [len(first), len(second) + (len(first) if compressed else 1)]
            over = [size for size in sizes if size > 255]
            seen.add(bool(over))
            # Instances of at most 255 octets, or the data whole where it fits and a coin says so.
            cuts = [] if len(data) <= 255 and rng.random() < 0.5 else [rng.randint(1, min(255, len(data) - 1))]
            while cuts and len(data) - cuts[-1] > 255:
                cuts.append(cuts[-1] + rng.randint(128, 255))
            pieces = split(data, *cuts)
            with self.subTest(data=data.hex()):
                with self.mimic('wireshark'), reported() as messages:
                    layer = self.parse(dhcp(*pieces))
                self.assertEqual(messages, [])
                self.assertEqual([item if item is None else item.encode()[:-1] for item in self.names(layer)],
                                 wireshark_names(data))
                with self.mimic(None), reported() as messages:
                    self.parse(dhcp(*pieces))
                self.assertEqual(messages, warned(*over))
        self.assertEqual(seen, {False, True})


if __name__ == '__main__':
    unittest.main()
