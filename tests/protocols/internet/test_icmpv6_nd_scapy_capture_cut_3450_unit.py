# -*- coding: utf-8 -*-
"""Under ``PCAPKIT_MIMIC=scapy``, an ND Address List or RDNSS option the capture cuts reads as Scapy 2.8.0 does.

GitHub issue #3450, after #3416, #3417 and #3436. Scapy 2.8.0's ``IPv6.extract_padding``
(``scapy/layers/inet6.py``) keeps the octets ``plen`` counts, up to those captured, so a capture
cut reads as the whole message: ``IP6ListField.getfield`` reads ``ICMPv6NDOptRDNSS``'s ``dns``
and ``ICMPv6NDOptSrcAddrList``'s and ``ICMPv6NDOptTgtAddrList``'s ``addrlist`` as the whole
addresses captured, and ``_ICMPv6NDGuessPayload`` reads the octets past them as the next option.
Under ``scapy``, an RDNSS (RFC 8106 section 5.1), Source Address List or Target Address List
option (RFC 3122 section 3.1) the capture cuts inside or past its list reads so, as the octets
captured read on their own, through ``_scapy_address_length``; it reads silently and the message
rebuilds byte-exactly, as does each frame built here. At an even Length, a cut past the whole
addresses reads the eight octets past them as one more option. Where pcapkit refuses the octets
past the whole addresses, zeros read as an option of Length 0 say, as RFC 4861 section 4.6 has
it, ``ICMPv6.unpack`` reads the message again with the list to its Length, as unset reads it; a
cut in the option's fixed fields, and every other value, keep the built-in short read. Addresses
whose halves read as known and unassigned Types, Length 0 and Lengths past the message read so,
as does a list behind an MTU option or a list of an odd or even Length, whose frame rebuilds from
its data as the parse read it, whatever was read before.
Where Scapy is installed, it reads each cut as the mimic does, on the release CI pins alone
(#3404), but for the octets it keeps as ``Raw``, which the mimic reads as options cut short, and
those the mimic reads with the list to its Length. Every octet string is built here.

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
from tests.protocols.internet.test_icmpv6_mldv2_scapy_capture_cut_3436_unit import CaptureCutTestCase
from tests.protocols.internet.test_icmpv6_scapy_address_lists_3407_unit import HAS_SCAPY, UNASSIGNED, ReadTestCase
from tests.protocols.internet.test_icmpv6_scapy_address_lists_3407_unit import address as zeroed
from tests.protocols.internet.test_icmpv6_scapy_address_lists_3407_unit import mimic, rdnss

if TYPE_CHECKING:
    from typing import Any, Iterable, Iterator

#: Test tier (#1958): one process variable's switch at two sites, and a sweep of every cut,
#: interpreter-independent pure Python.
__tier__ = 'LATEST'

#: The values other than ``scapy``.
OTHERS = (None, 'wireshark', 'dpkt')

#: The options holding a list of addresses: Source and Target Address List (RFC 3122
#: section 3.1) and RDNSS (RFC 8106 section 5.1).
LISTS = (9, 10, 25)

#: An Inverse Neighbor Discovery Solicitation (RFC 3122 section 2.1), ahead of its options.
SOLICITATION = bytes.fromhex('8d00' 'abcd' '00000000')

#: The messages each option is read in: a Router Advertisement, and for an Address List
#: option the Inverse Neighbor Discovery Solicitation RFC 3122 defines it for.
HEADS = {9: (RA, SOLICITATION), 10: (RA, SOLICITATION), 25: (RA,)}

#: Lengths odd and even, of no whole address to three.
LENGTHS = range(2, 8)

#: Real-looking addresses: public resolvers, link-local, unique-local and documentation ones.
#: Their halves read as options of known Types (PREF64, MTU, Source Link-Layer Address,
#: Prefix Information, DNSSL, Target Address List, RDNSS), of unassigned ones, of Length 0, and
#: of Lengths past the message.
REAL = (
    '2606:4700:4700::1111', '2001:4860:4860::8888', 'fe80::1', 'fe80::2', '2a00:1450:4001::200e', 'fd00::1',
    '501::1', '100::1', '301:abcd::1', '1f01::1', 'a02::1', '1902::1', '2001:db8::fe80:0:0:1',
    '64:ff9b::808:808', '2001:db8:0:0:501::1', '2001:db8:0:0:2601::1',
)

#: Pairs of addresses whose octets a cut leaves past the whole addresses captured read as a
#: PREF64 option (RFC 8781) of Length 6, which pcapkit cannot rebuild cut short, as an option of
#: Length 0, which RFC 4861 section 4.6 rules out, as ones of Types 254, RFC 4727's second
#: experiment, and 32, Proxy Signature (RFC 6496), and as MTU and RDNSS options.
PAIRS = (
    ('2606:4700:4700::1111', '2001:4860:4860::8888'), ('2a00:1450:4001::200e', 'fd00::1'),
    ('fe80::1', 'fe80::2'), ('2001:db8::c801:0:0:1', '2001:db8::c801:0:0:2'), ('501::1', '1902::1'),
)


def address(index: int) -> bytes:
    """The ``index``-th address of a list, ``2001:db8::c801:0:0:<index + 1>``.

    Its halves read as options of one unit, of types 32 and 200, which neither pcapkit nor
    Scapy 2.8.0 decodes, so the octets of one the capture cuts hold no option of Length 0.

    """
    return ipaddress.IPv6Address(f'2001:db8::c801:0:0:{index + 1:x}').packed


def option(kind: int, length: int, body: bytes) -> bytes:
    """An option of :data:`LISTS` declaring ``length``, then ``body``: an RDNSS's Lifetime is 600."""
    if kind == 25:
        return rdnss(length, body)
    # RFC 3122 section 3.1: six octets of Reserved ahead of the addresses
    return bytes([kind, length]) + bytes(6) + body


def whole(head: bytes, kind: int, length: int) -> bytes:
    """``head``, an option of ``kind`` declaring ``length`` and holding its addresses, then :data:`MTU`.

    An even Length holds :data:`UNASSIGNED` past the whole addresses, as the eight octets it
    leaves.

    """
    count = (length - 1) // 2
    body = b''.join(address(index) for index in range(count)) + (UNASSIGNED if length % 2 == 0 else b'')
    return head + option(kind, length, body) + MTU


def cuts() -> 'Iterator[tuple[bytes, int, int, int, int]]':
    """Each message of :data:`HEADS` and :data:`LENGTHS`, its head's length, kind, Length, and a cut.

    The cuts run from the list's first octet to the end of the option.

    """
    for kind in LISTS:
        for head in HEADS[kind]:
            for length in LENGTHS:
                raw = whole(head, kind, length)
                for cut in range(len(head) + 8, len(head) + 8 * length + 1):
                    yield raw, len(head), kind, length, cut


def types(octets: bytes) -> 'list[int]':
    """The types of the options ``octets`` holds, each framed by its Length, the last perhaps cut."""
    found, offset = [], 0
    while offset < len(octets):
        found.append(octets[offset])
        offset += (8 * octets[offset + 1] if offset + 1 < len(octets) else 0) or len(octets)
    return found


def keys(info: 'Any') -> 'list[int]':
    """The types of ``info``'s options, in order."""
    return [int(key) for key, _ in info.options.items(multi=True)]


def first(info: 'Any') -> 'Any':
    """``info``'s first option."""
    return next(value for _, value in info.options.items(multi=True))


def summary(info: 'Any') -> 'list[Any]':
    """``info``'s options: each its type, one holding a list paired with its addresses.

    One the capture cuts after its Type, read undecoded with a Length of 0, is ``None``: Scapy's
    ``_ICMPv6NDGuessPayload.guess_payload_class`` names no class for a lone octet.

    """
    from pcapkit.protocols.internet.icmpv6.data import UnknownOption

    options = []  # type: list[Any]
    for key, value in info.options.items(multi=True):
        if isinstance(value, UnknownOption) and value.length == 0:
            options.append(None)
            continue
        listed = [str(each) for each in value.addresses] if int(key) in LISTS else None
        options.append(int(key) if listed is None else (int(key), listed))
    return options


def real(length: int, first_address: str, second_address: str) -> bytes:
    """What an option of ``length`` holds past its fixed fields: the two addresses, to ``length - 1`` units."""
    both = ipaddress.IPv6Address(first_address).packed + ipaddress.IPv6Address(second_address).packed
    return both[:8 * (length - 1)]


def list_cuts(prefix: bytes, kind: int,
              pairs: 'Iterable[tuple[str, str]]') -> 'Iterator[tuple[bytes, int, dict[str, Any], int]]':
    """Each option of ``kind`` behind a Router Advertisement and ``prefix``, holding a pair of ``pairs``, and its cuts.

    Its Length is odd or even, of one address and a half to two, and the cuts run from the
    list's first octet to the end of the option, behind IPv6 declaring the whole message or 30
    octets more. Each is the octets captured, the Length, what tells the cut apart, and the
    octets IPv6 declares.

    """
    head = RA + prefix
    for first_address, second_address in pairs:
        for length in (3, 4, 5):
            raw = head + option(kind, length, real(length, first_address, second_address)) + MTU
            for cut in range(len(head) + 8, len(head) + 8 * length + 1):
                for declared in (len(raw), cut + 30):
                    where = {'first': first_address, 'second': second_address, 'cut': cut - len(head)}
                    yield raw[:cut], length, where, declared


def real_cuts(kind: int) -> 'Iterator[tuple[bytes, list[Any], int, dict[str, Any], int]]':
    """Each cut of :func:`list_cuts` of ``kind`` first after the head, holding a pair of :data:`REAL`.

    Each is as :func:`list_cuts` has it, with the options ahead of the list, none, as
    :func:`summary` has them.

    """
    for part, length, where, declared in list_cuts(b'', kind, zip(REAL, REAL[1:] + REAL[:1])):
        yield part, [], length, where, declared


def prefixes(kind: int) -> 'Iterator[tuple[bytes, list[Any]]]':
    """Options ahead of a list of ``kind``, and how ``scapy`` reads them, as :func:`summary` has them.

    An MTU option, then an option of ``kind`` of each Length 3, 4 and 6 holding its whole
    addresses, an even one :data:`MTU` past them, which ``scapy`` reads as the next option, as
    Scapy 2.8.0 does (#3416, #3417).

    """
    yield MTU, [5]
    for length in (3, 4, 6):
        count = (length - 1) // 2
        body = b''.join(address(index) for index in range(count)) + (MTU if length % 2 == 0 else b'')
        listed = [str(ipaddress.IPv6Address(address(index))) for index in range(count)]
        yield option(kind, length, body), [(kind, listed), *([5] if length % 2 == 0 else [])]


def prefixed_cuts(kind: int) -> 'Iterator[tuple[bytes, list[Any], int, dict[str, Any], int]]':
    """Each cut of :func:`list_cuts` of ``kind`` behind each of :func:`prefixes`, holding a pair of :data:`PAIRS`.

    Each is as :func:`list_cuts` has it, with how ``scapy`` reads the options ahead of the list.

    """
    for prefix, read in prefixes(kind):
        for part, length, where, declared in list_cuts(prefix, kind, PAIRS):
            yield part, read, length, {'prefix': prefix.hex(), **where}, declared


def to_its_length(raw: bytes, declared: int) -> 'Any':
    """``raw`` read under ``scapy`` behind IPv6 declaring ``declared`` octets, the list read to its Length.

    The list reads as unset reads it, as ``ICMPv6.unpack`` reads a message again where pcapkit
    refuses the octets past the whole addresses captured. ``None`` where that is refused too.

    """
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
    from pcapkit.protocols.internet.ipv6.protocol import IPv6
    from pcapkit.utilities.contextvars import scapy_reads_captured

    frame = mld_ipv6(raw, declared)
    token = scapy_reads_captured.set(False)
    try:
        with mimic('scapy'), reported():
            layer = IPv6(io.BytesIO(frame), len(frame)).payload
    finally:
        scapy_reads_captured.reset(token)
    return layer.info if isinstance(layer, ICMPv6) else None


class CutListTests(CaptureCutTestCase):
    """An RDNSS or Address List option the capture cuts inside or past its list."""

    def test_scapy_reads_the_whole_addresses_captured(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for raw, start, kind, length, cut in cuts():
            part = raw[:cut]
            # the whole addresses captured, up to those the Length declares, and the octets past them
            held = min((length - 1) // 2, (cut - start - 8) // 16)
            rest = part[start + 8 + 16 * held:]
            with mimic('scapy'), reported():
                alone = ICMPv6(io.BytesIO(part), len(part))
            for declared in (len(raw), cut + 30):
                with self.subTest(head=raw[0], kind=kind, length=length, cut=cut, declared=declared), mimic('scapy'):
                    info = self.cut(part, declared)
                    self.assertEqual(keys(info), [kind, *types(rest)])
                    # RFC 8106 section 5.1, RFC 3122 section 3.1: the Length as on the wire
                    self.assertEqual(first(info).length, 8 * length)
                    self.assertEqual(first(info).addresses,
                                     tuple(ipaddress.IPv6Address(address(index)) for index in range(held)))
                    # the end of the data read as the message's, as Scapy reads the octets captured
                    self.assertEqual(info.options, alone.info.options)

    def test_an_even_length_cut_past_its_whole_addresses_reads_one_more_option(self) -> None:
        for kind in LISTS:
            for length in (2, 4, 6):
                raw = whole(RA, kind, length)
                end = len(RA) + 8 + 16 * ((length - 1) // 2)
                for cut in range(end + 1, end + 8):
                    with self.subTest(kind=kind, length=length, cut=cut), mimic('scapy'):
                        info = self.cut(raw[:cut], len(raw))
                        # the eight octets the Length leaves, which the capture cuts
                        self.assertEqual(keys(info), [kind, UNASSIGNED[0]])
                        self.assertEqual(len(first(info).addresses), (length - 1) // 2)

    def test_a_list_cut_after_one_and_a_half_addresses(self) -> None:
        """A Length of 5 cut eight octets into ``2001:db8::2``, its second address."""
        for kind in LISTS:
            raw = RA + option(kind, 5, zeroed(0) + zeroed(1)) + MTU
            with self.subTest(kind=kind), mimic('scapy'):
                info = self.cut(raw[:len(RA) + 32], len(raw))
                # one address, then that address's first eight octets as an option of type 32, one unit
                self.assertEqual(keys(info), [kind, 32])
                self.assertEqual(first(info).addresses, (ipaddress.IPv6Address('2001:db8::1'),))
                self.assertEqual(info.options[32].data.hex(), zeroed(1)[2:8].hex())

    def test_zeros_past_the_whole_addresses_read_the_list_to_its_length(self) -> None:
        """Zeros the cut leaves past the whole addresses, which read as an option of Length 0.

        Scapy 2.8.0 reads them as ``ICMPv6NDOptUnknown``, which pcapkit does not follow, as RFC
        4861 section 4.6 has a node silently discard an ND message holding an option of Length
        0: on its own, where the end of the data is the message's, the message is refused; in a
        frame the capture cuts, it reads with the list to its Length, as unset reads it.

        """
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for kind in LISTS:
            raw = RA + option(kind, 5, zeroed(0) + zeroed(1)) + MTU
            # ten octets or more into ``2001:db8::2``, whose last eight are zeros but the final one
            for cut in range(len(RA) + 34, len(RA) + 40):
                part = raw[:cut]
                for declared in (len(raw), cut + 30):
                    with mimic(None):
                        unset = self.cut(part, declared)
                    with self.subTest(kind=kind, cut=cut, declared=declared), mimic('scapy'):
                        with reported(), self.assertRaisesRegex(ProtocolError, 'Length declares no octet'):
                            ICMPv6(io.BytesIO(part), len(part))
                        info = self.cut(part, declared)
                        self.assertEqual(info.options, unset.options)
                        self.assertEqual(len(first(info).addresses), 2)

    def test_a_cut_in_the_fixed_fields_is_the_short_read(self) -> None:
        """A cut after the Length, ahead of the list, which ``_scapy_address_length`` leaves no octet of.

        As under every value, the list holds the addresses the Length declares, as zeros, so a
        rebuild writes that Length back: Scapy 2.8.0 keeps an RDNSS option so cut as ``Raw``, and
        reads an Address List option's Reserved octets captured and no address. Behind IPv6
        declaring 30 octets more, where a Length of 5 runs past the message and unset refuses it,
        ``scapy`` reads it as the cut too. At an even Length, that rebuild writes an odd Length,
        so every value refuses the cut.

        """
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for kind in LISTS:
            for length in (3, 4, 5):
                raw = whole(RA, kind, length)
                for cut in range(len(RA) + 2, len(RA) + 8):
                    part = raw[:cut]
                    for declared in (len(raw), cut + 30):
                        frame = mld_ipv6(part, declared)
                        with mimic(None), reported():
                            unset = IPv6(io.BytesIO(frame), len(frame)).payload
                        with self.subTest(kind=kind, length=length, cut=cut, declared=declared), mimic('scapy'):
                            if length % 2 == 0:
                                with reported() as messages:
                                    layer = IPv6(io.BytesIO(frame), len(frame)).payload
                                self.assertEqual(messages, [])
                                self.assertNotIsInstance(layer, ICMPv6)
                                self.assertNotIsInstance(unset, ICMPv6)
                                continue
                            info = self.cut(part, declared)
                            self.assertIsNotNone(info.get('__short_read__'))
                            self.assertEqual((keys(info), first(info).length), ([kind], 8 * length))
                            self.assertEqual(first(info).addresses, (ipaddress.IPv6Address(0),) * ((length - 1) // 2))
                            if isinstance(unset, ICMPv6):
                                self.assertEqual(info.options, unset.info.options)
                            else:
                                self.assertGreater(len(RA) + 8 * length, declared)

    def test_resolver_link_local_and_unique_local_addresses(self) -> None:
        """An RDNSS option of a Length of 5 cut 2, 10, 18 and 26 octets into its list.

        The octets ``2606:4700:4700::1111`` leaves read as a PREF64 option (RFC 8781) of Length 6,
        which pcapkit cannot rebuild cut short; those ``2a00:1450:4001::200e`` and
        ``2001:4860:4860::8888`` leave, as an option of Length 0. Each reads with the list to its
        Length, as unset reads it. Those of ``fe80::1`` read as an option of Type 254, RFC 4727's
        second experiment, whose Length runs past the message, a cut, as Scapy 2.8.0 reads them.

        """
        expected = {
            ('2606:4700:4700::1111', '2001:4860:4860::8888'): (
                [(25, ['2606::', '::'])], [(25, ['2606:4700:4700::', '::'])],
                [(25, ['2606:4700:4700::1111']), 32], [(25, ['2606:4700:4700::1111', '2001:4860:4860::'])],
            ),
            ('fe80::1', 'fe80::2'): (
                [(25, []), 254], [(25, []), 254], [(25, ['fe80::1']), 254], [(25, ['fe80::1']), 254],
            ),
            ('2a00:1450:4001::200e', 'fd00::1'): (
                [(25, ['2a00::', '::'])], [(25, ['2a00:1450:4001::', '::'])],
                [(25, ['2a00:1450:4001::200e', 'fd00::'])], [(25, ['2a00:1450:4001::200e', 'fd00::'])],
            ),
        }
        for pair, readings in expected.items():
            raw = RA + rdnss(5, real(5, *pair)) + MTU
            for into, reading in zip((2, 10, 18, 26), readings):
                part = raw[:len(RA) + 8 + into]
                for declared in (len(raw), len(part) + 30):
                    with self.subTest(pair=pair, into=into, declared=declared), mimic('scapy'):
                        self.assertEqual(summary(self.cut(part, declared)), reading)

    def real_looking(self, cases: 'Iterator[tuple[bytes, list[Any], int, dict[str, Any], int]]') -> None:
        """Each cut of ``cases``: read as ICMPv6 wherever the list read to its Length is.

        Each the mimic reads, it reads silently, the options ahead of the list as in the message
        uncut, and rebuilds byte-exactly, the frame from its data too. One it refuses, the list
        read to its Length refuses too, at an even Length.

        """
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for part, read, length, where, declared in cases:
            with self.subTest(length=length, declared=declared, **where), mimic('scapy'):
                frame = mld_ipv6(part, declared)
                with reported() as messages:
                    layer = IPv6(io.BytesIO(frame), len(frame)).payload
                self.assertEqual(messages, [])
                if isinstance(layer, ICMPv6):
                    self.assertEqual(summary(self.cut(part, declared))[:len(read)], read)
                else:
                    self.assertIsNone(to_its_length(part, declared))
                    self.assertEqual(length % 2, 0)

    def test_real_looking_addresses_in_rdnss(self) -> None:
        self.real_looking(real_cuts(25))

    def test_real_looking_addresses_in_a_source_address_list(self) -> None:
        self.real_looking(real_cuts(9))

    def test_real_looking_addresses_in_a_target_address_list(self) -> None:
        self.real_looking(real_cuts(10))

    def test_an_rdnss_option_behind_another_option(self) -> None:
        self.real_looking(prefixed_cuts(25))

    def test_a_source_address_list_behind_another_option(self) -> None:
        self.real_looking(prefixed_cuts(9))

    def test_a_target_address_list_behind_another_option(self) -> None:
        self.real_looking(prefixed_cuts(10))

    def test_an_even_length_list_ahead_of_the_cut_one(self) -> None:
        """An RDNSS option of Length 4 ending in an MTU option, then one of Length 3 cut two octets into its list.

        The two octets, ``2606``, read as a PREF64 option of Length 6, which pcapkit cannot
        rebuild cut short, so the list reads to its Length; the frame rebuilds from its data
        as the parse read it, rather than as the octets captured read on their own.

        """
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        raw = RA + rdnss(4, real(3, '2606:4700:4700::1111', '::') + MTU) + rdnss(3, real(3, '2606::', '::'))
        part = raw[:len(RA) + 42]
        self.assertEqual(part.hex(), '8600abcd40c0070800007530000003e8'
                                     '1904000000000258' '26064700470000000000000000001111' '05010000000005dc'
                                     '1903000000000258' '2606')
        with mimic('scapy'):
            info = self.cut(part, len(part) + 30)
            self.assertEqual(summary(info), [(25, ['2606:4700:4700::1111']), 5, (25, ['2606::'])])
            frame = mld_ipv6(part, len(part) + 30)
            with reported():
                packet = IPv6(io.BytesIO(frame), len(frame))
                self.assertEqual(IPv6.from_data(packet.info).info, packet.info)
                self.assertEqual(IPv6.from_data(packet.info.to_dict()).info, packet.info)

    def test_a_reading_holds_whatever_was_read_before(self) -> None:
        """A cut reads and rebuilds under ``scapy`` as it does first, after a parse and a rebuild under every value.

        Whether an option list reads a message the capture cuts as Scapy 2.8.0 reads the octets
        captured holds for its own unpack alone.

        """
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        def reading(value: 'Any', frame: bytes) -> 'Any':
            with mimic(value), reported():
                packet = IPv6(io.BytesIO(frame), len(frame))
                return packet.info, IPv6.from_data(packet.info).info

        for prefix, _ in prefixes(25):
            for pair in PAIRS[:2]:
                raw = RA + prefix + rdnss(5, real(5, *pair)) + MTU
                part = raw[:len(RA) + len(prefix) + 10]
                frame = mld_ipv6(part, len(raw))
                first_reading = reading('scapy', frame)
                for value in (*OTHERS, 'scapy'):
                    with self.subTest(prefix=prefix.hex(), pair=pair, before=value):
                        reading(value, frame)
                        self.assertEqual(reading('scapy', frame), first_reading)
                        from pcapkit.protocols.internet.icmpv6.schema import _scapy_cut_list
                        self.assertIs(_scapy_cut_list.get(), False)

    def test_the_others_keep_the_short_read(self) -> None:
        for kind in LISTS:
            raw = whole(RA, kind, 5)
            for cut in range(len(RA) + 8, len(RA) + 40):
                part = raw[:cut]
                for value in OTHERS:
                    with self.subTest(kind=kind, cut=cut, mimic=value), mimic(value):
                        layer, messages = self.read(part, framed=True, declared=len(raw))
                        self.assertEqual(messages, [])
                        self.assertIsNotNone(layer.info.get('__short_read__'))
                        # RFC 8106 section 5.1, RFC 3122 section 3.1: (Length - 1) / 2 addresses,
                        # those the capture cuts as zeros
                        self.assertEqual((keys(layer.info), len(first(layer.info).addresses)), ([kind], 2))
                        self.rebuilds(layer, part)


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(ReadTestCase):
    """Scapy itself reads each cut as the mimic does."""

    def setUp(self) -> None:
        from scapy import VERSION

        super().setUp()
        skip_unless_pinned(self, 'scapy', VERSION)

    @staticmethod
    def theirs(raw: bytes, declared: int) -> 'list[Any]':
        """Scapy's options of ``raw`` behind IPv6 declaring ``declared`` octets, as :func:`summary` has pcapkit's.

        Each is its type, one holding a list paired with its addresses, and ``Raw`` is ``None``.
        The list is the option's own field: ``Packet.__getattr__`` looks up one a layer lacks
        in its payload.

        """
        from scapy.layers.inet6 import IPv6
        from scapy.packet import NoPayload, Raw

        layer = IPv6(mld_ipv6(raw, declared)).payload.payload
        options = []  # type: list[Any]
        while not isinstance(layer, NoPayload):
            listed = next((layer.getfieldval(name) for name in ('dns', 'addrlist') if name in layer.fieldtype), None)
            options.append(None if isinstance(layer, Raw) else layer.type if listed is None else (layer.type, listed))
            layer = layer.payload
        return options

    def ours(self, raw: bytes, declared: int) -> 'list[Any]':
        """The mimic's options of ``raw`` behind IPv6 declaring ``declared`` octets, as :func:`summary` has them."""
        with mimic('scapy'):
            layer, _ = self.read(raw, framed=True, declared=declared)
        return summary(layer.info)

    @staticmethod
    def agrees(ours: 'list[Any]', theirs: 'list[Any]') -> bool:
        """Whether ``ours`` is ``theirs``, but for the octets Scapy keeps as ``Raw`` last, read as options."""
        if theirs[-1:] != [None]:
            return ours == theirs
        return ours[:len(theirs) - 1] == theirs[:-1] and len(ours) >= len(theirs)

    def test_a_cut_list(self) -> None:
        for raw, _, kind, length, cut in cuts():
            for declared in (len(raw), cut + 30):
                with self.subTest(head=raw[0], kind=kind, length=length, cut=cut, declared=declared):
                    self.assertEqual(self.theirs(raw[:cut], declared), self.ours(raw[:cut], declared))

    def real_looking(self, cases: 'Iterator[tuple[bytes, list[Any], int, dict[str, Any], int]]') -> None:
        """Scapy reads each cut of ``cases`` as the mimic does, but for two departures.

        The octets Scapy keeps as ``Raw`` last, a lone one or those its class for their Type
        cannot read, the mimic reads as options cut short; and where it refuses the octets past
        the whole addresses, it reads the list to its Length, as :func:`to_its_length` does. A
        cut the mimic refuses is :meth:`CutListTests.real_looking`'s.

        """
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for part, _, length, where, declared in cases:
            with self.subTest(length=length, declared=declared, **where):
                frame = mld_ipv6(part, declared)
                with mimic('scapy'), reported():
                    layer = IPv6(io.BytesIO(frame), len(frame)).payload
                if not isinstance(layer, ICMPv6) or self.agrees(summary(layer.info), self.theirs(part, declared)):
                    continue
                listed = to_its_length(part, declared)
                self.assertIsNotNone(listed)
                self.assertEqual(layer.info.options, listed.options)

    def test_real_looking_addresses_in_rdnss(self) -> None:
        self.real_looking(real_cuts(25))

    def test_real_looking_addresses_in_a_source_address_list(self) -> None:
        self.real_looking(real_cuts(9))

    def test_real_looking_addresses_in_a_target_address_list(self) -> None:
        self.real_looking(real_cuts(10))

    def test_an_rdnss_option_behind_another_option(self) -> None:
        self.real_looking(prefixed_cuts(25))

    def test_a_source_address_list_behind_another_option(self) -> None:
        self.real_looking(prefixed_cuts(9))

    def test_a_target_address_list_behind_another_option(self) -> None:
        self.real_looking(prefixed_cuts(10))

    def test_the_departures(self) -> None:
        """Zeros the mimic refuses past the whole addresses, a lone octet there, and a cut ahead of the list.

        The first is what :meth:`CutListTests.test_zeros_past_the_whole_addresses_read_the_list_to_its_length`
        reads with the list to its Length; the last, what
        :meth:`CutListTests.test_a_cut_in_the_fixed_fields_is_the_short_read` reads as the short
        read.

        """
        from scapy.layers.inet6 import ICMPv6NDOptUnknown, IPv6
        from scapy.packet import Raw

        raw = RA + rdnss(5, zeroed(0) + zeroed(1)) + MTU
        self.assertEqual(self.theirs(raw[:len(RA) + 34], len(raw)), [(25, ['2001:db8::1']), 32, 0])
        tail = IPv6(mld_ipv6(raw[:len(RA) + 34], len(raw)))[ICMPv6NDOptUnknown].payload
        self.assertEqual((type(tail), tail.len), (ICMPv6NDOptUnknown, 0))
        self.assertEqual(self.ours(raw[:len(RA) + 34], len(raw)), [(25, ['2001:db8::1', '2001:db8::'])])
        # one octet past the whole addresses, which the mimic reads as an option cut after its Type
        self.assertEqual(self.theirs(raw[:len(RA) + 25], len(raw)), [(25, ['2001:db8::1']), None])
        self.assertIs(type(IPv6(mld_ipv6(raw[:len(RA) + 25], len(raw)))[Raw]), Raw)
        self.assertEqual(self.ours(raw[:len(RA) + 25], len(raw)), [(25, ['2001:db8::1']), None])
        for kind in LISTS:
            raw = whole(RA, kind, 5)
            # RDNSS keeps its fixed fields as ``Raw``, an Address List reads its Reserved captured and no address
            for cut in range(2, 8):
                with self.subTest(kind=kind, cut=cut):
                    self.assertEqual(self.theirs(raw[:len(RA) + cut], len(raw)), [None] if kind == 25 else [(kind, [])])
                    self.assertEqual(self.ours(raw[:len(RA) + cut], len(raw)), [(kind, ['::', '::'])])
            # a lone octet, the option's Type
            self.assertEqual(self.theirs(raw[:len(RA) + 1], len(raw)), [None])
            self.assertEqual(self.ours(raw[:len(RA) + 1], len(raw)), [None])


if __name__ == '__main__':
    unittest.main()
