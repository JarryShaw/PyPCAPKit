# -*- coding: utf-8 -*-
"""Under ``PCAPKIT_MIMIC=scapy``, an RDNSS or Address List option of even Length reads as Scapy 2.8.0 does.

GitHub issue #3498, after #3407, #3416 and #3450. An RDNSS (RFC 8106 section 5.1), Source
Address List or Target Address List option (RFC 3122 section 3.1) of an even Length leaves
eight octets past its whole addresses. Scapy 2.8.0's ``IP6ListField.getfield``
(``scapy/layers/inet6.py``) reads the whole addresses, and ``_ICMPv6NDGuessPayload`` reads the
eight octets as the next option, whatever its Length. Under ``scapy``, in a frame holding the
message whole, pcapkit reads them so too, the last running past the message read as cut there:
they read silently, but for a set Reserved in an RSA Signature, Timestamp or Proxy Signature
option, as unset since Scapy reads none of their fields (#3545), and the frame rebuilds
byte-exactly, from its data and from :obj:`dict`, as does the message on its own from its data.
Where pcapkit refuses one of those options ahead of the next such list, that list is read to its
Length instead, as unset reads it but silently:

* an option of Length 0, which RFC 4861 section 4.6 has a node discard a message for;
* an option cut short that does not rebuild as captured, as a PREF64 (RFC 8781 section 4) or
  Prefix Information option (RFC 4861 section 4.6.2), whose makers write the Length fixed;
* an option its reader refuses, as a DNSSL option of Length 1 (RFC 8106 section 5.2).

A refusal ahead of a later list reads the earlier list to its Length, whatever is refused past
the later one. Each list's options are read on from it once, each stream position at most once
however the lists' halves chain, so a message is read by options in proportion to its octets.
On its own, where the end of the data is a cut, and in a frame the capture cuts (#3450), such
a message is refused as before, as is every other value's reading. tshark 5.0.0 reads the
issue's frames "Malformed Packet", as ``wireshark`` refuses them. Where Scapy is installed, it
reads each case as the mimic does, on the release CI pins alone (#3404), but for the departures
above, the octets it keeps as ``Raw``, read as options cut short, and the options it frames by
their fixed fields that pcapkit reads by their Length. Every octet string is built here.

"""
from __future__ import annotations

import io
import ipaddress
import itertools
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import HAS_SCAPY, OTHERS, mimic, skip_unless_pinned
from tests.protocols._rebuild import reported
from tests.protocols.internet.test_icmpv6_dnssl_wireshark_name_3304_unit import MTU, RA
from tests.protocols.internet.test_icmpv6_mld_2812_unit import ipv6 as mld_ipv6
from tests.protocols.internet.test_icmpv6_mldv2_scapy_capture_cut_3436_unit import CaptureCutTestCase
from tests.protocols.internet.test_icmpv6_nd_scapy_capture_cut_3450_unit import (LISTS, SOLICITATION, first, keys,
                                                                                 option, types)
from tests.protocols.internet.test_icmpv6_scapy_address_lists_3407_unit import SLLA

if TYPE_CHECKING:
    from typing import Any, Callable, Iterator, Optional, Sequence

#: Test tier (#1958): one process variable's switch at two sites, and a sweep of every Type
#: octet, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: An Inverse Neighbor Discovery Advertisement (RFC 3122 section 2.2), ahead of its options.
ADVERTISEMENT = bytes.fromhex('8e00' 'abcd' '00000000')

#: The messages each option is read in: a Router Advertisement, and for an Address List option
#: the Inverse Neighbor Discovery messages RFC 3122 defines it for.
HEADS = {9: (RA, SOLICITATION, ADVERTISEMENT), 10: (RA, SOLICITATION, ADVERTISEMENT), 25: (RA,)}

#: The address ahead of the eight octets, a public resolver's.
RESOLVER = ipaddress.IPv6Address('2606:4700:4700::1111').packed

#: The Lengths of a half's option: none, one unit, two, and past the message.
UNITS = (0, 1, 2, 128)

#: The issue's halves: ``fe80::1``'s, read as Type 254, RFC 4727's second experiment, running
#: past the message, and ``2001:db8::``'s, as Type 32, Proxy Signature (RFC 6496), of one unit.
ISSUE = (bytes.fromhex('fe80000000000000'), bytes.fromhex('20010db800000000'))

#: Halves that pcapkit refuses as the next option, and what follows them: zeros and Type 254,
#: of Length 0; ``2606:4700:4700::``'s, a PREF64 option of Length 6 cut short; Prefix
#: Information options cut short, of Length 2, and of Length 1 with an MTU option inside its
#: fields (#3517); and a DNSSL option of Length 1.
REFUSED = (
    (bytes(8), b''), (bytes(8), MTU), (bytes.fromhex('fe00000000000000'), MTU),
    (bytes.fromhex('2606470047000000'), b''), (bytes.fromhex('0302000000000000'), b''),
    (bytes.fromhex('0301000000000000'), MTU), (bytes.fromhex('1f01000000000000'), MTU),
)

#: The Types Scapy 2.8.0 frames by its classes' fixed fields whatever their Length, where the
#: message holds them, which pcapkit reads by it: NBMA Shortcut Limit, IP Address/Prefix, New
#: Router Prefix Information, Link-layer Address and MAP options, which it decodes no field of,
#: and RA Flags Extension.
BY_FIELDS = (6, 17, 18, 19, 23, 26)

#: What :func:`chained`'s halves read on to: an option of Length 0 and a DNSSL option of
#: Length 1, which pcapkit refuses, and an MTU option, which it reads.
TAILS = {'zeros': bytes(8), 'dnssl': bytes.fromhex('1f01000000000258'), 'mtu': MTU}


def message(head: bytes, kind: int, length: int, half: bytes, tail: bytes = b'') -> bytes:
    """``head``, an option of ``kind`` of the even ``length``: its whole addresses and ``half``; then ``tail``."""
    count = (length - 1) // 2
    return head + option(kind, length, (RESOLVER * count) + half) + tail


def chained(kind: int, count: int, tail: bytes) -> bytes:
    """``count`` lists of ``kind`` of Length 2, each half an option of Type 200 reaching the next half.

    The last half's reaches the eight octets of ``tail``, the last of an option of Type 201 of
    Length 2 closing the message, so that every half's options read on to ``tail``.

    """
    half = bytes.fromhex('c802') + bytes(6)
    return RA + option(kind, 2, half) * count + bytes.fromhex('c902') + bytes(6) + tail


def halves() -> 'Iterator[tuple[bytes, int, int, bytes]]':
    """Eight octets past an option's whole addresses, of each Type octet and each of :data:`UNITS`.

    Each is the half, its Type, its Length, and what follows the list: nothing or an MTU option.

    """
    for code in range(256):
        for units in UNITS:
            for tail in (b'', MTU):
                yield bytes([code, units]) + bytes.fromhex('11' * 6), code, units, tail


class EvenLengthTestCase(CaptureCutTestCase):
    """Helpers: read a message held whole in a frame, and how unset reads it."""

    def whole(self, raw: bytes, expected: 'Sequence[str]' = ()) -> 'Any':
        """``raw`` read behind IPv6 declaring it whole, reporting ``expected``, rebuilt byte-exactly."""
        return self.cut(raw, len(raw), expected)

    @staticmethod
    def unset(raw: bytes) -> 'Any':
        """``raw`` read unset behind IPv6 declaring it whole."""
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        frame = mld_ipv6(raw, len(raw))
        with mimic(None), reported():
            return IPv6(io.BytesIO(frame), len(frame)).payload.info

    def assert_framed(self, info: 'Any', raw: bytes, start: int, kind: int, length: int) -> None:
        """``info``'s list of ``kind`` declaring ``length``, at ``start`` of ``raw``, reads by its whole addresses."""
        listed = first(info)
        # RFC 8106 section 5.1, RFC 3122 section 3.1: (Length - 1) / 2 whole addresses
        self.assertEqual((int(listed.type), listed.length), (kind, 8 * length))
        self.assertEqual(listed.addresses, (ipaddress.IPv6Address(RESOLVER),) * ((length - 1) // 2))
        # the octets its fields read, the eight past them read as the next option
        self.assertEqual(listed['__declared__'].hex(), raw[start:start + 8 * length - 8].hex())

    def assert_to_its_length(self, info: 'Any', raw: bytes) -> None:
        """``info`` reads as unset reads ``raw``: its list to its Length, the eight octets kept in it."""
        self.assertEqual(info.options, self.unset(raw).options)


class HalfAddressTests(EvenLengthTestCase):
    """The eight octets past an even Length's whole addresses, in a frame holding the message whole."""

    def test_the_issue_frames(self) -> None:
        """The issue's RDNSS options of Length 4, each read as Scapy 2.8.0 reads it."""
        for half, read in zip(ISSUE, ([25, 254], [25, 32])):
            raw = message(RA, 25, 4, half)
            with self.subTest(half=half.hex()), mimic('scapy'):
                info = self.whole(raw)
                self.assertEqual(keys(info), read)
                self.assert_framed(info, raw, len(RA), 25, 4)
        with mimic('scapy'):
            # Type 254's Length declares 1024 octets: the eight the message holds, cut there
            self.assertIsNotNone(self.whole(message(RA, 25, 4, ISSUE[0])).get('__short_read__'))

    def test_every_type_of_half(self) -> None:
        """Each of :func:`halves` past an option of Length 4 in a Router Advertisement.

        The message reads as ICMPv6, silently but for a set Reserved in a CGA, RSA Signature,
        Timestamp, Certificate or Proxy Signature option, a Pad Length running past a CGA or
        Trust Anchor option, and the rules of an Address Registration, 6LoWPAN Context, Capability
        Indication, Crypto-ID Parameters or NDP Signature option, and rebuilds byte-exactly. The
        list reads its whole addresses, the eight octets past them read as an option of their Type,
        or, where pcapkit refuses that, kept in the list read to its Length, as unset reads it.

        """
        # Scapy reads these options as ICMPv6NDOptUnknown, none of their fields, so the half's
        # Reserved warns as unset where the option is read (#3545): a Timestamp at Length 1 or 2, an
        # RSA or Proxy Signature at Length 128, one short of its fields read as unknown, as Scapy reads it,
        # and a CGA or Certificate at any Length, its fields all but the Reserved running to its end. A CGA
        # or Trust Anchor option's Pad Length of 17 runs past the 4 or 12 octets after it at Length 1 or 2.
        reserved = {code: f'ICMPv6: [OptNo {code}] invalid reserved: reserved bits 0x{"11" * size}, not 0'
                    for code, size in ((11, 1), (12, 2), (13, 6), (16, 1), (32, 2))}
        # So too a 6LoWPAN Context option's Context Length of 17 past a Length of 1, Reserved, and Context Prefix
        # past those 17 bits, a Capability Indication option's unassigned bits, of the octets held, and an
        # Address Registration option's Length of 1 or 128, whose ROVR is not of 64 to 256 bits.
        context = 'ICMPv6: [OptNo 34] invalid '
        for kind in LISTS:
            for half, code, units, tail in halves():
                raw = message(RA, kind, 4, half, tail)
                with self.subTest(kind=kind, code=code, units=units, tail=tail.hex()), mimic('scapy'):
                    read = units in (1, 2) if code == 13 else units > 0 if code in (11, 16) else units == 128
                    texts = [f'ICMPv6: [OptNo {code}] invalid pad length: 17 octet(s), past the {8 * units - 4} '
                             'after it'] if code in (11, 15) and units in (1, 2) else []
                    texts += [reserved[code]] if code in reserved and read else []
                    if code == 34 and units in (1, 2):
                        texts += [f'{context}Context Length: 17, past the 0 bits of its Context Prefix',
                                  f'{context}length: 1, not 2 or 3'] if units == 1 else []
                        texts += [f'{context}reserved2: reserved bits 0x1111, not 0']
                        texts += [f'{context}prefix: reserved bits 0x5dc{"0" * 16}, not 0'] \
                            if units == 2 and tail else []
                    if code == 33 and units in (1, 128):
                        texts += [f'ICMPv6: [OptNo 33] invalid length: {units}, not 2 to 5']
                    if code == 36 and units:
                        held = '1111111105010000000005dc' if units > 1 and tail else '11111111'
                        texts += [f'ICMPv6: [OptNo 36] invalid bits: unassigned bits 0x{held}, not 0']
                    # A Crypto-ID Parameters or NDP Signature option's length of 273 runs past its octets, or
                    # leaves 8 or more of Padding at Length 128, and its Reserved1 and Reserved2 are set.
                    if code in (39, 40) and units:
                        name, after = ('public key', 8 * units - 7) if code == 39 else ('signature', 8 * units - 8)
                        texts += [f'ICMPv6: [OptNo {code}] invalid length: 128, not {code - 4}'] if units == 128 \
                            else [f'ICMPv6: [OptNo {code}] invalid {name} length: 273 octet(s), past the {after} '
                                  'after it']
                        texts += [f'ICMPv6: [OptNo {code}] invalid reserved1: reserved bits 0x2, not 0']
                        texts += [f'ICMPv6: [OptNo {code}] invalid reserved2: reserved bits 0x11111111, not 0'] \
                            if code == 40 else []
                    info = self.whole(raw, [f'{each}: {text}' for each in ('logged', 'warned') for text in texts])
                    if keys(info)[1:2] == [code]:
                        self.assert_framed(info, raw, len(RA), kind, 4)
                    else:
                        self.assertEqual(keys(info), [kind, *types(tail)])
                        self.assert_to_its_length(info, raw)

    def test_each_message_and_length(self) -> None:
        """Lengths 2, 4 and 6, in each message of :data:`HEADS`, with options after the list or none."""
        for kind in LISTS:
            for head in HEADS[kind]:
                for length in (2, 4, 6):
                    for half in (*ISSUE, SLLA, MTU, bytes(8)):
                        for tail in (b'', MTU, SLLA + MTU):
                            raw = message(head, kind, length, half, tail)
                            with self.subTest(head=head[0], kind=kind, length=length, half=half.hex(),
                                              tail=tail.hex()), mimic('scapy'):
                                info = self.whole(raw)
                                if half[1]:
                                    self.assert_framed(info, raw, len(head), kind, length)
                                    self.assertEqual(keys(info)[1], half[0])
                                else:
                                    self.assertEqual(keys(info), [kind, *types(tail)])

    def test_refused_options_read_the_list_to_its_length(self) -> None:
        """Each of :data:`REFUSED`: read with the list to its Length, silently, where unset warns."""
        for kind in LISTS:
            for half, tail in REFUSED:
                raw = message(RA, kind, 4, half, tail)
                with self.subTest(kind=kind, half=half.hex(), tail=tail.hex()), mimic('scapy'):
                    info = self.whole(raw)
                    self.assertEqual(keys(info), [kind, *types(tail)])
                    self.assertEqual(first(info)['__declared__'].hex(), raw[len(RA):len(RA) + 32].hex())
                    self.assert_to_its_length(info, raw)
                with self.subTest(kind=kind, half=half.hex(), tail=tail.hex(), mimic=None), mimic(None):
                    messages = self.read(raw, framed=True)[1]
                    self.assertTrue(any('Length disagrees' in each for each in messages))

    def test_each_list_reads_to_its_length_alone(self) -> None:
        """Two lists of Length 4, the eight octets past one refused: that one alone reads to its Length."""
        for kind in LISTS:
            for halves_, read in (
                ((SLLA, bytes(8)), [kind, 1, kind, 5]),
                ((bytes(8), SLLA), [kind, kind, 1, 5]),
                ((bytes(8), bytes(8)), [kind, kind, 5]),
                ((bytes.fromhex('fe00000000000000'), MTU), [kind, kind, 5, 5]),
            ):
                raw = (RA + option(kind, 4, RESOLVER + halves_[0]) + option(kind, 4, RESOLVER + halves_[1]) + MTU)
                with self.subTest(kind=kind, halves=[each.hex() for each in halves_]), mimic('scapy'):
                    info = self.whole(raw)
                    self.assertEqual(keys(info), read)
                    framed = [value['__declared__'].hex() for key, value in info.options.items(multi=True)
                              if int(key) == kind]
                    # the one read by its whole addresses keeps the octets up to them, the other its Length
                    self.assertEqual(framed, [raw[16:48 - 8 * bool(halves_[0][1])].hex(),
                                              raw[48:80 - 8 * bool(halves_[1][1])].hex()])

    def test_a_refusal_ahead_of_a_later_list_reads_its_own_list_to_its_length(self) -> None:
        """A DNSSL option of Length 1 past one list's addresses and zeros past a later one's.

        The DNSSL option, refused ahead of the later list, reads the first list to its Length,
        and the zeros the later one; Scapy reads a DNSSL, the later list, and an option of
        Length 0.

        """
        dnssl = TAILS['dnssl']
        for kind in LISTS:
            for length in (2, 4):
                for between, tail in itertools.product((b'', MTU), repeat=2):
                    raw = (RA + option(kind, length, RESOLVER * ((length - 1) // 2) + dnssl) + between
                           + option(kind, length, RESOLVER * ((length - 1) // 2) + bytes(8)) + tail)
                    with self.subTest(kind=kind, length=length, between=between.hex(), tail=tail.hex()), \
                            mimic('scapy'):
                        info = self.whole(raw)
                        self.assertEqual(keys(info), [kind, *types(between), kind, *types(tail)])
                        self.assert_to_its_length(info, raw)

    def test_the_prefix_information_cut_reads_silently(self) -> None:
        """A Prefix Information option of Length 1, cut at its Length by the message, reads with no warning."""
        raw = message(RA, 25, 4, bytes.fromhex('0301000000000000'))
        with mimic('scapy'):
            info = self.whole(raw)
        self.assertEqual(keys(info), [25, 3])
        self.assertEqual(info.options[3].length, 8)

    def test_on_its_own_and_the_capture_cut_are_refused(self) -> None:
        """Each of :data:`REFUSED` on its own, and in a frame the capture cuts inside the MTU option after it."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for kind in LISTS:
            for half, tail in REFUSED:
                raw = message(RA, kind, 4, half, tail)
                with self.subTest(kind=kind, half=half.hex(), tail=tail.hex()), mimic('scapy'):
                    with reported(), self.assertRaises(ProtocolError):
                        ICMPv6(io.BytesIO(raw), len(raw))
                    if not tail:
                        continue
                    frame = mld_ipv6(raw[:-4], len(raw))
                    with reported() as messages:
                        self.assertNotIsInstance(IPv6(io.BytesIO(frame), len(frame)).payload, ICMPv6)
                    self.assertEqual(messages, [])

    def test_the_other_values_are_as_before(self) -> None:
        """Unset and ``dpkt`` read the list by its Length and warn; ``wireshark`` refuses the issue's frames."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for kind in LISTS:
            for half in (*ISSUE, bytes(8)):
                for tail in (b'', MTU):
                    raw = message(RA, kind, 4, half, tail)
                    for value in OTHERS:
                        with self.subTest(kind=kind, half=half.hex(), tail=tail.hex(), mimic=value), mimic(value):
                            frame = mld_ipv6(raw, len(raw))
                            with reported() as messages:
                                layer = IPv6(io.BytesIO(frame), len(frame)).payload
                            if value == 'wireshark' and not tail:
                                # ``dissect_icmpv6_nd_opt`` reads sixteen octets from the last eight
                                self.assertNotIsInstance(layer, ICMPv6)
                                continue
                            self.assertEqual(keys(layer.info), [kind, *types(tail)])
                            self.assertEqual(any('Length disagrees' in each for each in messages),
                                             value != 'wireshark')


class CostTests(EvenLengthTestCase):
    """The options a message is read by grow with its octets alone, however its lists chain."""

    @staticmethod
    def unpacks(raw: bytes) -> int:
        """How many ND options are unpacked reading ``raw`` behind IPv6 under ``scapy``."""
        from pcapkit.protocols.internet.icmpv6.schema import NDOption
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        original = NDOption.__dict__['pre_unpack'].__func__
        counted = []  # type: list[type]

        def pre_unpack(cls: type, packet: 'dict[str, Any]') -> None:
            counted.append(cls)
            original(cls, packet)

        frame = mld_ipv6(raw, len(raw))
        with mock.patch.object(NDOption, 'pre_unpack', classmethod(pre_unpack)), mimic('scapy'), reported():
            IPv6(io.BytesIO(frame), len(frame))
        return len(counted)

    def assert_linear(self, build: 'Callable[[int], bytes]', read: 'Callable[[int], list[int]]') -> None:
        """Each message ``build`` makes reads as ``read`` has it, its octets each begin few options read."""
        for count in (8, 32, 128):
            raw = build(count)
            with self.subTest(count=count):
                # once in the message, once read on past a list, once read again to a Length
                self.assertLessEqual(self.unpacks(raw), 3 * len(raw) // 8)
                if count == 8:
                    with mimic('scapy'):
                        self.assertEqual(keys(self.whole(raw)), read(count))

    def test_the_review_chain(self) -> None:
        """RDNSS options of Length 4, each one address and eight zero octets: each reads to its Length."""
        self.assert_linear(lambda count: RA + message(b'', 25, 4, bytes(8)) * count, lambda count: [25] * count)

    def test_halves_chaining_into_one_refusal(self) -> None:
        """:func:`chained`'s halves each reading on to one refusal: each list reads to its Length."""
        for kind in LISTS:
            for tail in ('zeros', 'dnssl'):
                with self.subTest(kind=kind, tail=tail):
                    self.assert_linear(lambda count, kind=kind, tail=tail: chained(kind, count, TAILS[tail]),
                                       lambda count, kind=kind: [kind] * count + [201])

    def test_halves_chaining_into_an_option_read(self) -> None:
        """:func:`chained`'s halves reading on to an MTU option: the first list by its whole addresses."""
        for kind in LISTS:
            with self.subTest(kind=kind):
                self.assert_linear(lambda count, kind=kind: chained(kind, count, MTU),
                                   lambda count, kind=kind: [kind] + [200] * count + [5])

    def test_a_later_half_reading_on_into_an_earlier_halfs_options(self) -> None:
        """Two lists of Length 2, the second's half reading on into the options the first's reads.

        The first half is an option of Length 4 reaching past both lists an option of Type 202 and
        then eight zero octets, kept in an option of Type 201 closing the message; the second, one
        of Length 2 reaching that of Type 202 too. Each list reads to its Length.

        """
        closing = bytes.fromhex('c903') + bytes(6) + bytes.fromhex('ca01') + bytes(6) + bytes(8)
        for kind in LISTS:
            raw = (RA + option(kind, 2, bytes.fromhex('c804') + bytes(6))
                   + option(kind, 2, bytes.fromhex('c802') + bytes(6)) + closing)
            with self.subTest(kind=kind), mimic('scapy'):
                info = self.whole(raw)
                self.assertEqual(keys(info), [kind, kind, 201])
                self.assert_to_its_length(info, raw)


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(EvenLengthTestCase):
    """Scapy itself reads each half as the mimic does, but for the departures the docstring lists."""

    def setUp(self) -> None:
        from scapy import VERSION

        super().setUp()
        skip_unless_pinned(self, 'scapy', VERSION)

    @staticmethod
    def theirs(raw: bytes) -> 'list[Any]':
        """``raw`` read by Scapy behind IPv6, its options in order."""
        from scapy.layers.inet6 import IPv6
        from scapy.packet import NoPayload

        layer = IPv6(mld_ipv6(raw, len(raw))).payload.payload
        options = []
        while not isinstance(layer, NoPayload):
            options.append(layer)
            layer = layer.payload
        return options

    def departs(self, theirs: 'list[Any]', info: 'Any', raw: bytes) -> 'Optional[str]':
        """Which departure ``info`` reads ``raw`` by where it differs from ``theirs``, if any."""
        from scapy.packet import Raw

        ours = keys(info)
        read = [None if isinstance(each, Raw) else each.type for each in theirs]
        if read == ours:
            return None
        if info.options == self.unset(raw).options:
            # an option of Length 0, one cut short that does not rebuild as captured, one its reader refuses
            return 'to its length'
        for index, each in enumerate(theirs):
            if not isinstance(each, Raw) and each.type in BY_FIELDS:
                # Scapy reads it by its fields, pcapkit by its Length
                self.assertEqual(ours[:index + 1], read[:index + 1])
                return 'by fields'
        # the octets Scapy keeps as ``Raw``, read as options by their Length, the first or last cut short
        self.assertIsInstance(theirs[-1], Raw)
        self.assertEqual(ours, [*read[:-1], *types(theirs[-1].load)])
        return 'raw'

    def test_every_type_of_half(self) -> None:
        from scapy.layers.inet6 import ICMPv6NDOptRDNSS, ICMPv6NDOptSrcAddrList, ICMPv6NDOptTgtAddrList

        classes = {9: ICMPv6NDOptSrcAddrList, 10: ICMPv6NDOptTgtAddrList, 25: ICMPv6NDOptRDNSS}
        for kind in LISTS:
            for half, code, units, tail in halves():
                raw = message(RA, kind, 4, half, tail)
                with self.subTest(kind=kind, code=code, units=units, tail=tail.hex()), mimic('scapy'):
                    theirs = self.theirs(raw)
                    info = self.read(raw, framed=True)[0].info
                    self.assertIs(type(theirs[0]), classes[kind])
                    listed = theirs[0].dns if kind == 25 else theirs[0].addrlist
                    self.assertEqual(listed, [str(each) for each in first(info).addresses])
                    departure = self.departs(theirs, info, raw)
                    if departure == 'to its length':
                        # Length 0, Prefix Information, Timestamp, Route Information, DNSSL, 6LoWPAN Context,
                        # Authoritative Border Router and PREF64 options
                        self.assertTrue(units == 0 or code in (3, 13, 24, 31, 34, 35, 38), (code, units))

    def test_the_issue_frames(self) -> None:
        from scapy.layers.inet6 import ICMPv6NDOptRDNSS, ICMPv6NDOptUnknown

        for half in ISSUE:
            raw = message(RA, 25, 4, half)
            with self.subTest(half=half.hex()), mimic('scapy'):
                theirs = self.theirs(raw)
                self.assertEqual([type(each) for each in theirs], [ICMPv6NDOptRDNSS, ICMPv6NDOptUnknown])
                self.assertEqual([each.type for each in theirs], keys(self.whole(raw)))


if __name__ == '__main__':
    unittest.main()
