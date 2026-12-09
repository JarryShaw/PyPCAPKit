# -*- coding: utf-8 -*-
"""Under ``PCAPKIT_MIMIC``, an even RDNSS Length and a short MLDv2 source list read as their engine does.

GitHub issue #3407, after #3404. Scapy 2.8.0's ``IP6ListField.getfield`` in
``scapy/layers/inet6.py`` reads whole 16-octet addresses and leaves the octets short of
one to the next layer, where 2.7.0 raised (secdev/scapy#5149). Under ``scapy``:

* an RDNSS option (RFC 8106 section 5.1) of an even Length reads its whole addresses, and
  the eight octets past them as the next option, as ``nd_option_length_mimic`` has it; a
  next option of Length 0 is refused, as RFC 4861 section 4.6 has the message discarded,
  but in a frame holding the message whole, where the RDNSS option reads to its Length (#3498);
* an MLDv2 Query (RFC 9777 section 5.1) whose Number of Sources runs past the message
  reads the whole addresses it holds, the octets of one it ends inside as its data, as
  ``mldv2_source_length`` has it, as does one the capture cuts inside the list (#3436);
* each reads and builds silently, and rebuilds byte-exactly.

Under ``wireshark``, such a Query is refused, as ``dissect_icmpv6``
(``epan/dissectors/packet-icmpv6.c``) throws at the first field the data does not hold:
"Malformed Packet" where it is a source past the message, and "Packet size limited during
capture", read as unset, where the capture ends first, as tshark 5.0.0 ends each.
A fresh construction of one is refused too, as under unset and ``dpkt``, which read the
list on its own as a cut and warn of it inside a frame (#3418); unset, ``wireshark`` and
``dpkt`` read the option by its Length. Where Scapy is installed, it reads each case as the
mimic does, on the release CI pins alone (#3404). Every octet string is built here.

"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import ipaddress
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class, skip_unless_pinned
from tests.protocols._rebuild import reported
from tests.protocols.internet.test_icmpv6_dnssl_wireshark_name_3304_unit import MTU, RA
from tests.protocols.internet.test_icmpv6_mld_2812_unit import GROUP, SOURCE_1, SOURCE_2
from tests.protocols.internet.test_icmpv6_mld_2812_unit import ipv6 as mld_ipv6

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): one process variable's switch at two sites, interpreter-independent
#: pure Python.
__tier__ = 'LATEST'

#: Whether Scapy is installed, for :class:`TheInstalledScapyTests`.
HAS_SCAPY = importlib.util.find_spec('scapy') is not None

#: The values that read an even RDNSS Length by the Length.
OTHERS = (None, 'wireshark', 'dpkt')

#: The values that read a short source list on its own as a cut.
CUT = (None, 'dpkt')

#: A Source Link-Layer Address option (RFC 4861 section 4.6.1), of one unit.
SLLA = bytes.fromhex('0101' '020000000001')

#: An option of the unassigned type 200, of one unit.
UNASSIGNED = bytes([200, 1]) + bytes(range(1, 7))

#: Even RDNSS Lengths, the largest included.
EVEN = (2, 4, 6, 254)

#: MLDv2 Queries' Number of Sources, and the octets the message holds past it.
SHORT = (
    (2, SOURCE_1),
    (2, SOURCE_1 + SOURCE_2[:8]),
    (1, SOURCE_1[:8]),
    (2, b''),
    (3, SOURCE_1 + SOURCE_2 + b'abcd'),
)


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


def address(index: int) -> bytes:
    """The ``index``-th address of an RDNSS option, ``2001:db8::<index + 1>``."""
    return ipaddress.IPv6Address(0x2001_0db8 << 96 | index + 1).packed


def rdnss(length: int, body: bytes) -> bytes:
    """An RDNSS option (RFC 8106 section 5.1) declaring ``length``: Lifetime 600, then ``body``."""
    return bytes([25, length]) + bytes(2) + (600).to_bytes(4, 'big') + body


def addresses(length: int) -> bytes:
    """The whole addresses an RDNSS option of ``length`` holds, ``(length - 1) // 2`` of them."""
    return b''.join(address(index) for index in range((length - 1) // 2))


def query(count: int, sources: bytes) -> bytes:
    """An MLDv2 Query (RFC 9777 section 5.1) of group ff02::1:3, counting ``count``, then ``sources``."""
    return (bytes.fromhex('8200' 'abcd' '8123' '0000') + GROUP + bytes.fromhex('0a' '7d')
            + count.to_bytes(2, 'big') + sources)


class ReadTestCase(unittest.TestCase):
    """Helpers: read a message under an engine, and check its rebuild."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def read(self, raw: bytes, *, framed: bool = False, declared: 'Optional[int]' = None) -> 'tuple[Any, list[str]]':
        """``raw`` read as ICMPv6, on its own or behind IPv6 declaring ``declared`` octets, and its reports."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        with reported() as messages:
            if framed:
                frame = mld_ipv6(raw, len(raw) if declared is None else declared)
                layer = IPv6(io.BytesIO(frame), len(frame)).payload
            else:
                layer = ICMPv6(io.BytesIO(raw), len(raw))
        self.assertIsInstance(layer, ICMPv6)
        return layer, messages

    def rebuilds(self, layer: 'Any', raw: bytes) -> None:
        """``layer`` rebuilds as ``raw`` from its data and from :obj:`dict`, reporting nothing new."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for data in (layer.info, layer.info.to_dict()):
            with reported() as messages:
                again = ICMPv6.from_data(data)
                self.assertEqual(bytes(again).hex(), raw.hex())
            self.assertEqual(messages, [])
        self.assertEqual(ICMPv6.from_data(layer.info).info, layer.info)


class RDNSSTests(ReadTestCase):
    """An RDNSS option of an even Length, under each value."""

    @staticmethod
    def keys(layer: 'Any') -> 'list[int]':
        """The types of ``layer``'s options, in order."""
        return [int(key) for key, _ in layer.info.options.items(multi=True)]

    def test_scapy_reads_its_whole_addresses_and_the_rest_as_the_next_option(self) -> None:
        from pcapkit.const.icmpv6.nd_option import NDOption

        for length in EVEN:
            option = rdnss(length, addresses(length) + SLLA)
            raw = RA + option + MTU
            with self.subTest(length=length), mimic('scapy'):
                layer, messages = self.read(raw)
                self.assertEqual(messages, [])
                self.assertEqual(self.keys(layer), [25, 1, 5])
                read = layer.info.options[NDOption.Recursive_DNS_Server_Option]
                # RFC 8106 section 5.1: the Length counts the whole option in units of eight octets
                self.assertEqual((read.length, read.lifetime), (8 * length, 600))
                self.assertEqual(read.addresses, tuple(ipaddress.IPv6Address(address(index))
                                                       for index in range((length - 1) // 2)))
                self.assertEqual(read['__declared__'].hex(), option[:-8].hex())
                self.rebuilds(layer, raw)

    def test_the_other_values_read_it_by_its_length(self) -> None:
        for length in EVEN:
            raw = RA + rdnss(length, addresses(length) + SLLA) + MTU
            for value in OTHERS:
                with self.subTest(length=length, mimic=value), mimic(value):
                    layer, messages = self.read(raw)
                    # ``dissect_icmpv6_nd_opt`` reads an RDNSS option's addresses to its Length
                    self.assertEqual(any('Length disagrees' in message for message in messages), value != 'wireshark')
                    self.assertEqual(self.keys(layer), [25, 5])

    def test_scapy_reads_one_whose_length_runs_past_the_message(self) -> None:
        from pcapkit.const.icmpv6.nd_option import NDOption
        from pcapkit.utilities.exceptions import ProtocolError

        # Length 6 declares 48 octets, of which the message holds the 40 of two addresses
        raw = RA + rdnss(6, addresses(5))
        with mimic('scapy'):
            layer, messages = self.read(raw)
            self.assertEqual((messages, self.keys(layer)), ([], [25]))
            self.assertEqual(len(layer.info.options[NDOption.Recursive_DNS_Server_Option].addresses), 2)
            self.rebuilds(layer, raw)
        for value in OTHERS:
            with self.subTest(mimic=value), mimic(value), reported():
                with self.assertRaisesRegex(ProtocolError, 'Length runs past its area'):
                    self.read(raw)

    def test_scapy_refuses_a_next_option_of_length_0_on_its_own(self) -> None:
        """Eight zero octets past the addresses read as an option of Length 0, refused on their own.

        Scapy 2.8.0 reads them as ``ICMPv6NDOptUnknown``, which pcapkit does not follow, as
        RFC 4861 section 4.6 has a node silently discard an ND message holding an option of
        Length 0, as after any option Scapy frames by its fields. In a frame holding the
        message whole, the RDNSS option reads to its Length instead, silently (#3498).

        """
        from pcapkit.const.icmpv6.nd_option import NDOption
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        option = rdnss(4, addresses(4) + bytes(8))
        raw = RA + option
        with mimic('scapy'):
            with reported(), self.assertRaisesRegex(ProtocolError, 'Length declares no octet'):
                ICMPv6(io.BytesIO(raw), len(raw))
            layer, messages = self.read(raw, framed=True)
            self.assertEqual((messages, self.keys(layer)), ([], [25]))
            read = layer.info.options[NDOption.Recursive_DNS_Server_Option]
            self.assertEqual((read.length, len(read.addresses)), (32, 1))
            self.assertEqual(read['__declared__'].hex(), option.hex())
            self.rebuilds(layer, raw)

    def test_an_odd_length_is_the_control(self) -> None:
        for length in (3, 5):
            raw = RA + rdnss(length, addresses(length)) + SLLA + MTU
            for value in (*OTHERS, 'scapy'):
                with self.subTest(length=length, mimic=value), mimic(value):
                    layer, messages = self.read(raw)
                    self.assertEqual((messages, self.keys(layer)), ([], [25, 1, 5]))
                    self.rebuilds(layer, raw)


class MLDv2QueryTests(ReadTestCase):
    """An MLDv2 Query whose Number of Sources runs past the message, under each value."""

    def test_scapy_reads_the_whole_addresses_the_message_holds(self) -> None:
        for count, sources in SHORT:
            raw = query(count, sources)
            whole = min(count, len(sources) // 16)
            for framed in (False, True):
                with self.subTest(count=count, sources=sources.hex(), framed=framed), mimic('scapy'):
                    layer, messages = self.read(raw, framed=framed)
                    self.assertEqual(messages, [])
                    info = layer.info
                    self.assertIsNone(info.get('__short_read__'))
                    self.assertEqual(info.num_sources, count)
                    self.assertEqual(info.sources, tuple(ipaddress.IPv6Address(sources[16 * index:16 * index + 16])
                                                         for index in range(whole)))
                    self.assertEqual(info.data.hex(), sources[16 * whole:].hex())
                    self.rebuilds(layer, raw)

    def test_unset_and_dpkt_read_one_on_its_own_as_a_cut(self) -> None:
        for count, sources in SHORT:
            raw = query(count, sources)
            for value in CUT:
                with self.subTest(count=count, sources=sources.hex(), mimic=value), mimic(value):
                    layer, _ = self.read(raw)
                    self.assertIsNotNone(layer.info.get('__short_read__'))
                    self.assertEqual(len(layer.info.sources), min(count, -(-len(sources) // 16)))
                    self.assertEqual(layer.info.data, b'')

    def test_wireshark_refuses_a_count_past_the_message(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for count, sources in SHORT:
            raw = query(count, sources)
            with self.subTest(count=count, sources=sources.hex()), mimic('wireshark'):
                with reported(), self.assertRaisesRegex(ProtocolError, 'invalid num_sources'):
                    ICMPv6(io.BytesIO(raw), len(raw))
                # behind IPv6, a handled refusal: the octets kept, quietly
                frame = mld_ipv6(raw, len(raw))
                with reported() as messages:
                    layer = IPv6(io.BytesIO(frame), len(frame)).payload
                self.assertEqual(messages, [])
                self.assertNotIsInstance(layer, ICMPv6)
                self.assertEqual(bytes(layer).hex(), raw.hex())

    def test_wireshark_ends_where_the_first_source_not_held_does(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        # Number of Sources, the sources the message declares, the octets of them captured (-1 cuts
        # Number of Sources itself), and whether tshark 5.0.0 ends the frame "Malformed Packet"
        # rather than "Packet size limited"
        for count, sources, captured, malformed in (
                (2, SOURCE_1, -1, False), (2, b'', -1, False),
                (2, SOURCE_1, 8, False), (2, SOURCE_1, 16, True), (2, SOURCE_1 + SOURCE_2[:8], 20, True),
                (2, SOURCE_1 + SOURCE_2, 20, False), (3, SOURCE_1 + SOURCE_2, 24, False),
                (3, SOURCE_1 + SOURCE_2, 32, True), (2, SOURCE_1[:8], 4, True)):
            whole = query(count, sources)
            part = whole[:28 + captured]
            with self.subTest(count=count, sources=len(sources), captured=captured):
                with mimic(None):
                    unset, _ = self.read(part, framed=True, declared=len(whole))
                with mimic('wireshark'):
                    frame = mld_ipv6(part, len(whole))
                    with reported():
                        layer = IPv6(io.BytesIO(frame), len(frame)).payload
                    self.assertEqual(isinstance(layer, ICMPv6), not malformed)
                    if not malformed:
                        self.assertEqual(layer.info, unset.info)
                        self.rebuilds(layer, part)

    def test_wireshark_keeps_a_capture_cut(self) -> None:
        # ``scapy`` reads one as the octets captured (#3436)
        whole = query(2, SOURCE_1 + SOURCE_2)
        for cut in (36, 44, 48, 52):
            with mimic(None):
                unset, _ = self.read(whole[:cut], framed=True, declared=len(whole))
            with self.subTest(cut=cut), mimic('wireshark'):
                layer, _ = self.read(whole[:cut], framed=True, declared=len(whole))
                self.assertIsNotNone(layer.info.get('__short_read__'))
                self.assertEqual(layer.info, unset.info)
                self.rebuilds(layer, whole[:cut])

    def test_wireshark_refuses_such_a_construction(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        def make(**body: 'Any') -> bytes:
            return bytes(object.__new__(ICMPv6).make(type=130, checksum=b'\xab\xcd', body=dict(
                version=2, max_resp_code=0x8123, multicast_address='ff02::1:3', s_flag=True, qrv=2, qqic=125,
                **body)))

        with mimic('wireshark'):
            with reported(), self.assertRaisesRegex(ProtocolError, 'invalid num_sources'):
                make(num_sources=3, sources=[SOURCE_1, SOURCE_2], data=b'abcd')
            # sixteen octets of data hold the second source dissect_icmpv6 reads
            self.assertEqual(make(num_sources=2, sources=[SOURCE_1], data=SOURCE_2).hex(),
                             query(2, SOURCE_1 + SOURCE_2).hex())

    def test_a_whole_list_is_the_control(self) -> None:
        raw = query(2, SOURCE_1 + SOURCE_2) + b'XYZ'
        for value in (*OTHERS, 'scapy'):
            for framed in (False, True):
                with self.subTest(mimic=value, framed=framed), mimic(value):
                    layer, messages = self.read(raw, framed=framed)
                    self.assertEqual((messages, layer.info.data), ([], b'XYZ'))
                    self.assertEqual(len(layer.info.sources), 2)
                    self.rebuilds(layer, raw)

    def test_scapy_makes_then_parses(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        raw = query(3, SOURCE_1 + SOURCE_2 + b'abcd')
        with mimic('scapy'), reported() as messages:
            made = bytes(object.__new__(ICMPv6).make(type=130, checksum=b'\xab\xcd', body={
                'version': 2, 'max_resp_code': 0x8123, 'multicast_address': 'ff02::1:3', 's_flag': True,
                'qrv': 2, 'qqic': 125, 'num_sources': 3, 'sources': [SOURCE_1, SOURCE_2], 'data': b'abcd',
            }))
            self.assertEqual(made.hex(), raw.hex())
            layer, _ = self.read(made)
            self.assertEqual((layer.info.num_sources, len(layer.info.sources), layer.info.data), (3, 2, b'abcd'))
        self.assertEqual(messages, [])


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(ReadTestCase):
    """Scapy itself reads each case as the mimic does."""

    def setUp(self) -> None:
        from scapy import VERSION

        super().setUp()
        skip_unless_pinned(self, 'scapy', VERSION)

    def test_rdnss(self) -> None:
        from scapy.layers.inet6 import ICMPv6ND_RA
        from scapy.packet import NoPayload

        from pcapkit.const.icmpv6.nd_option import NDOption

        for length in (*range(2, 13), 254):
            for tail in (SLLA, UNASSIGNED, MTU):
                body = addresses(length) + (tail if length % 2 == 0 else b'')
                raw = RA + rdnss(length, body) + MTU
                with self.subTest(length=length, tail=tail.hex()), mimic('scapy'):
                    theirs = []  # type: list[Any]
                    layer = ICMPv6ND_RA(raw).payload
                    while not isinstance(layer, NoPayload):
                        theirs.append(layer)
                        layer = layer.payload
                    ours, messages = self.read(raw)
                    self.assertEqual(messages, [])
                    self.assertEqual([each.type for each in theirs],
                                     [int(key) for key, _ in ours.info.options.items(multi=True)])
                    self.assertEqual(theirs[0].dns, [str(each) for each in
                                                     ours.info.options[NDOption.Recursive_DNS_Server_Option].addresses])

    def test_rdnss_past_the_message(self) -> None:
        from scapy.layers.inet6 import ICMPv6ND_RA
        from scapy.packet import NoPayload

        from pcapkit.const.icmpv6.nd_option import NDOption

        raw = RA + rdnss(6, addresses(5))
        theirs = ICMPv6ND_RA(raw).payload
        self.assertIsInstance(theirs.payload, NoPayload)
        with mimic('scapy'):
            ours, _ = self.read(raw)
        self.assertEqual(theirs.dns, [str(each) for each in
                                      ours.info.options[NDOption.Recursive_DNS_Server_Option].addresses])

    def test_mldv2_query(self) -> None:
        from scapy.layers.inet6 import ICMPv6MLQuery2, IPv6
        from scapy.packet import Raw

        for count, sources in (*SHORT, (2, SOURCE_1 + SOURCE_2), (1, SOURCE_1 + SOURCE_2[:15])):
            raw = query(count, sources)
            with self.subTest(count=count, sources=sources.hex()), mimic('scapy'):
                theirs = IPv6(mld_ipv6(raw, len(raw))).payload
                self.assertIsInstance(theirs, ICMPv6MLQuery2)
                ours, _ = self.read(raw, framed=True)
                self.assertEqual((theirs.sources_number, theirs.sources),
                                 (ours.info.num_sources, [str(each) for each in ours.info.sources]))
                data = theirs[Raw].load if Raw in theirs else b''
                self.assertEqual(data.hex(), ours.info.data.hex())


if __name__ == '__main__':
    unittest.main()
