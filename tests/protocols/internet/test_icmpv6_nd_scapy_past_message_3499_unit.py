# -*- coding: utf-8 -*-
"""Under ``PCAPKIT_MIMIC=scapy``, an address list running past its message reads as Scapy 2.8.0 does.

GitHub issue #3499, after #3450 and #3498. Unset, an RDNSS (RFC 8106 section 5.1), Source
Address List or Target Address List option (RFC 3122 section 3.1) whose Length runs past the
message its IPv6 frame declares whole is refused, as the Length overruns the message. Scapy
2.8.0's ``IPv6`` hands ``ICMPv6`` the octets its Payload Length declares, as it does those
captured of a message the capture cuts, so it reads the two alike: ``IP6ListField.getfield``
(``scapy/layers/inet6.py``) reads the whole addresses the message holds, and
``_ICMPv6NDGuessPayload`` the octets past them as the next options. Under ``scapy``, pcapkit
reads such a frame as it reads the same octets the capture cuts at the message's end (#3450),
silently, the frame rebuilt byte-exactly from its data and from :obj:`dict`, and records the
capture cut's short read where the message ends inside an option, but none where it ends with
one, as its frame declares no octet it lacks (#3417). Where pcapkit refuses the octets past the
whole addresses, or the message ends inside the list's fixed fields, the list is read to its
Length, cut at the message's end; where that is refused too, at an even Length, so is the frame,
as is the capture cut. On its own and under every other value, such a message reads as before,
and where the capture cuts it, as held whole, whatever the frame declares past the capture
(#3527). tshark 5.0.0 reads the issue's frames "Malformed Packet", as ``wireshark`` refuses
them. Where Scapy is installed, it reads each case as the mimic does, on the release CI pins
alone (#3404), but where pcapkit reads the list to its Length or refuses the frame, for the
octets Scapy keeps as ``Raw``, read as options cut short, and for the Types Scapy frames by their
fields, read by their Length (#3498). Every octet string is built here.

"""
from __future__ import annotations

import io
import ipaddress
import unittest
from typing import TYPE_CHECKING

from tests._support import skip_unless_pinned
from tests.protocols._rebuild import reported
from tests.protocols.internet import test_icmpv6_nd_scapy_even_length_3498_unit as even_length
from tests.protocols.internet.test_icmpv6_dnssl_wireshark_name_3304_unit import MTU, RA
from tests.protocols.internet.test_icmpv6_mld_2812_unit import ipv6 as mld_ipv6
from tests.protocols.internet.test_icmpv6_nd_scapy_capture_cut_3450_unit import (LISTS, PAIRS, SOLICITATION, first,
                                                                                 keys, option, types)
from tests.protocols.internet.test_icmpv6_nd_scapy_even_length_3498_unit import (ADVERTISEMENT, HEADS, OTHERS,
                                                                                 EvenLengthTestCase)
from tests.protocols.internet.test_icmpv6_scapy_address_lists_3407_unit import HAS_SCAPY, mimic

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): one process variable's switch at one site, and a sweep of cuts,
#: interpreter-independent pure Python.
__tier__ = 'LATEST'

#: The issue's Router Advertisement, ahead of its RDNSS option.
ISSUE_RA = bytes.fromhex('8600' '0000' '40' '00' '0708' '00000000' '00000000')

#: The issue's RDNSS option of Length 5: Lifetime 600, then two public resolvers.
ISSUE_RDNSS = (bytes.fromhex('1905' '0000' '00000258') + ipaddress.IPv6Address('2606:4700:4700::1111').packed
               + ipaddress.IPv6Address('2001:4860:4860::8888').packed)

#: The octets of :data:`ISSUE_RDNSS` the issue's messages hold, the addresses each reads, and
#: its options: the fields cut, or the octets past them a PREF64 option (RFC 8781) cut short,
#: which pcapkit cannot rebuild, so the list is read to its Length; and one whole address, the
#: two octets past it read as an option of Type 32 cut short, as Scapy reads them.
ISSUE = (
    (2, ('::', '::'), [25]),
    (10, ('2606::', '::'), [25]),
    (18, ('2606:4700:4700::', '::'), [25]),
    (26, ('2606:4700:4700::1111',), [25, 32]),
)

#: Octets past a list's whole addresses that pcapkit refuses as the next option: an option of
#: Length 0, which RFC 4861 section 4.6 has a node discard a message for; a PREF64 option (RFC
#: 8781 section 4) of Length 6 and a Prefix Information option (RFC 4861 section 4.6.2) of
#: Length 2 cut short, whose makers write the Length those sections fix; and a DNSSL option of
#: Length 1, under the minimum of RFC 8106 section 5.2.
REFUSED = (bytes(8), bytes.fromhex('2606470047000000'), bytes.fromhex('0302400000000000'),
           bytes.fromhex('1f01000000000258'))

#: The address ahead of the octets past the whole addresses.
RESOLVER = ipaddress.IPv6Address('2606:4700:4700::1111').packed

#: Lengths odd and even, of no whole address to three.
LENGTHS = range(2, 8)

#: What a list follows, and the options ahead of it: a Router Advertisement, alone or with an
#: MTU option, and for an Address List option an Inverse Neighbor Discovery Solicitation or
#: Advertisement (RFC 3122 sections 2.1 and 2.2).
AHEAD = {
    9: ((RA, []), (RA + MTU, [5]), (SOLICITATION, [])),
    10: ((RA, []), (RA + MTU, [5]), (ADVERTISEMENT, [])),
    25: ((RA, []), (RA + MTU, [5])),
}

#: Pairs of :data:`PAIRS` whose octets past the whole addresses read as options of Types 38
#: (PREF64), 32 and 0, of Types 254 and 0, and of Types 5 (MTU), 0 and 25 (RDNSS).
SWEPT = PAIRS[::2]

#: The review's tails past two whole addresses of an RDNSS option of Length 7 or 9: an option
#: of Type 1 or 2 (Source or Target Link-Layer Address) of Length 0, alone or with three octets.
REVIEW = tuple(bytes.fromhex(each) for each in ('0100', '0100111111', '0200', '0200111111'))

#: The Type octets of :func:`fragments`: those of 0 to 10, the lists' and DNSSL's, Proxy
#: Signature's (RFC 6496), PREF64's and 254, RFC 4727's second experiment.
FRAGMENT_TYPES = (*range(11), 25, 31, 32, 38, 254)


def body(length: int, pair: 'tuple[str, str]') -> bytes:
    """What an option of ``length`` holds past its fixed fields: ``pair`` repeated, to ``length - 1`` units."""
    both = b''.join(ipaddress.IPv6Address(each).packed for each in pair)
    return (both * 2)[:8 * (length - 1)]


def ends() -> 'Iterator[tuple[bytes, int, int, int, list[int]]]':
    """Each message ending inside a list of :data:`LISTS`: its kind, Length, octets held, and the options ahead.

    The list follows each head of :data:`AHEAD` and holds each pair of :data:`SWEPT`; the
    message ends from its third octet to its last but one.

    """
    for kind in LISTS:
        for head, ahead in AHEAD[kind]:
            for length in LENGTHS:
                for pair in SWEPT:
                    whole = option(kind, length, body(length, pair))
                    for held in range(2, 8 * length):
                        yield head + whole[:held], kind, length, held, ahead


def fragments() -> 'Iterator[tuple[bytes, int, int, int, list[int]]]':
    """Each message ending in a fragment past a list's whole addresses, as :func:`ends` yields them.

    A list of :data:`LISTS` of Length 4 or 5 follows each head of :data:`AHEAD` and holds
    none to all of its whole addresses, then a fragment: a Type of :data:`FRAGMENT_TYPES`,
    a Length of 0 to 2 and 0, 3, 6 or 13 more octets, so long as the list's Length runs
    past the message.

    """
    for kind in LISTS:
        for head, ahead in AHEAD[kind]:
            for length in (4, 5):
                for count in range((length - 1) // 2 + 1):
                    for code in FRAGMENT_TYPES:
                        for units in range(3):
                            for extra in (0, 3, 6, 13):
                                tail = bytes([code, units]) + bytes.fromhex('11') * extra
                                held = 8 + 16 * count + len(tail)
                                if held < 8 * length:
                                    raw = head + option(kind, length, RESOLVER * count + tail)
                                    yield raw, kind, length, held, ahead


class PastTheMessageTestCase(EvenLengthTestCase):
    """Helpers: read a message, and the same octets the capture cuts."""

    def cut_at_the_end(self, raw: bytes, length: int, held: int) -> 'Any':
        """``raw`` behind IPv6 declaring the list ending it whole, the capture cutting it after ``held`` octets."""
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        frame = mld_ipv6(raw, len(raw) - held + 8 * length)
        with reported() as messages:
            layer = IPv6(io.BytesIO(frame), len(frame)).payload
        self.assertEqual(messages, [])
        return layer

    def assert_as_the_capture_cut(self, raw: bytes, length: int, held: int) -> None:
        """``raw``, ending ``held`` octets into a list of ``length``, read as :meth:`cut_at_the_end` reads it.

        Or refused as it is, at an even Length alone. The message records the capture cut's
        short read where it ends inside an option, as it does inside the fields or one to seven
        octets past them and the whole addresses, and none where it ends with them, as #3417
        reads it, its frame declaring no octet it lacks.

        """
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        cut = self.cut_at_the_end(raw, length, held)
        if not isinstance(cut, ICMPv6):
            self.assert_refused(raw)
            # at an even Length alone: a cut ahead of the last whole address, or inside the eight past it
            self.assertEqual(length % 2, 0)
            return
        info = self.whole(raw)
        self.assertEqual(info.options, cut.info.options)
        recorded, rest = cut.info.get('__short_read__'), (held - 8) % 16
        self.assertIsNotNone(recorded)
        if held < 8 or 0 < rest < 8:
            self.assertEqual(info.get('__short_read__'), recorded)
        elif not rest:
            self.assertIsNone(info.get('__short_read__'))
        else:
            self.assertIn(info.get('__short_read__'), (None, recorded))

    def assert_refused(self, raw: bytes, declared: 'Optional[int]' = None) -> None:
        """``raw`` behind IPv6 declaring ``declared`` octets is kept as its octets, a handled refusal, quietly."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        frame = mld_ipv6(raw, len(raw) if declared is None else declared)
        with reported() as messages:
            layer = IPv6(io.BytesIO(frame), len(frame)).payload
        self.assertEqual(messages, [])
        self.assertNotIsInstance(layer, ICMPv6)
        self.assertEqual(bytes(layer).hex(), raw.hex())


class PastTheMessageTests(PastTheMessageTestCase):
    """A list whose Length runs past a message its frame holds whole."""

    def test_the_issue_frames(self) -> None:
        """The issue's four messages, each read silently and rebuilt byte-exactly."""
        for held, addresses, read in ISSUE:
            raw = ISSUE_RA + ISSUE_RDNSS[:held]
            with self.subTest(held=held), mimic('scapy'):
                info = self.whole(raw)
                self.assertEqual(keys(info), read)
                self.assertEqual(first(info).length, 40)
                self.assertEqual(first(info).addresses, tuple(map(ipaddress.IPv6Address, addresses)))
                # the end of the message is read as a cut
                self.assertIsNotNone(info.get('__short_read__'))

    def test_as_the_capture_cut_reads_it(self) -> None:
        """Each of :func:`ends`: read as the same octets are where the capture cuts them, or refused as they are."""
        for raw, _, length, held, _ in ends():
            with self.subTest(raw=raw.hex()), mimic('scapy'):
                self.assert_as_the_capture_cut(raw, length, held)

    def test_a_fragment_past_the_whole_addresses(self) -> None:
        """Each of :func:`fragments`, read as the capture cut reads it."""
        for raw, _, length, held, _ in fragments():
            with self.subTest(raw=raw.hex()), mimic('scapy'):
                self.assert_as_the_capture_cut(raw, length, held)

    def test_the_review_frames(self) -> None:
        """Each of :data:`REVIEW` past two whole addresses: the option the capture cut reads, of Length 0."""
        for length in (7, 9):
            for tail in REVIEW:
                raw = ISSUE_RA + option(25, length, ISSUE_RDNSS[8:] + tail)
                with self.subTest(length=length, tail=tail.hex()), mimic('scapy'):
                    self.assert_as_the_capture_cut(raw, length, 40 + len(tail))
                    info = self.whole(raw)
                    self.assertEqual(keys(info), [25, tail[0]])
                    self.assertEqual(first(info).addresses, tuple(ipaddress.IPv6Address(ISSUE_RDNSS[at:at + 16])
                                                                  for at in (8, 24)))
                    self.assertEqual(info.options[tail[0]].length, 0)

    def test_the_cut_it_records(self) -> None:
        """An Address List option of Length 2 in an Inverse Neighbor Discovery Solicitation, cut at each octet.

        Past its fields lie the eight octets of an option of Type 1 of Length 0. Ending with the
        fields, the message records no cut, as its frame declares no octet it lacks and it ends
        inside no option, as #3417 reads an RDNSS option ending so; the capture cut there records
        its own. Ending past them, the message records the cut the capture cut records.

        """
        for kind in (9, 10):
            whole = option(kind, 2, bytes.fromhex('0100') + bytes.fromhex('11') * 6)
            for held in range(8, 16):
                raw = SOLICITATION + whole[:held]
                with self.subTest(kind=kind, held=held), mimic('scapy'):
                    self.assert_as_the_capture_cut(raw, 2, held)
                    info = self.whole(raw)
                    self.assertEqual(keys(info), [kind, *([1] if held > 8 else [])])
                    self.assertEqual(info.get('__short_read__'), ('data', held + 4) if held > 8 else None)
                    cut = self.cut_at_the_end(raw, 2, held)
                    self.assertEqual(cut.info.get('__short_read__'), ('data', held + 4))

    def test_the_list_read_to_its_length(self) -> None:
        """Each of :data:`REFUSED` past one whole address of a Length of 5, the message ending there.

        The list is read to its Length, the address its eight octets begin read with zeros for
        the eight cut, where Scapy reads them as the next option or keeps them as ``Raw``.

        """
        for kind in LISTS:
            for head in HEADS[kind]:
                for octets in REFUSED:
                    raw = head + option(kind, 5, RESOLVER + octets)
                    with self.subTest(kind=kind, head=head[0], octets=octets.hex()), mimic('scapy'):
                        info = self.whole(raw)
                        self.assertEqual(keys(info), [kind])
                        self.assertEqual(first(info).length, 40)
                        self.assertEqual(first(info).addresses, (ipaddress.IPv6Address(RESOLVER),
                                                                 ipaddress.IPv6Address(octets + bytes(8))))

    def test_a_cut_in_the_fixed_fields(self) -> None:
        """A message ending inside a list's fixed fields: read to an odd Length, refused at an even one."""
        for kind in LISTS:
            for length in LENGTHS:
                for held in range(2, 8):
                    raw = RA + option(kind, length, RESOLVER * 3)[:held]
                    with self.subTest(kind=kind, length=length, held=held), mimic('scapy'):
                        if length % 2 == 0:
                            # its rebuild writes an odd Length, as where the capture cuts it
                            self.assert_refused(raw)
                            continue
                        info = self.whole(raw)
                        self.assertEqual(keys(info), [kind])
                        self.assertEqual(first(info).addresses, (ipaddress.IPv6Address(0),) * ((length - 1) // 2))

    def test_options_after_the_whole_addresses(self) -> None:
        """Octets past the whole addresses that pcapkit reads as options: read so, the last cut short."""
        for kind in LISTS:
            for after in (MTU, MTU + MTU[:4], MTU[:2]):
                raw = RA + option(kind, 7, RESOLVER + after)
                with self.subTest(kind=kind, after=after.hex()), mimic('scapy'):
                    info = self.whole(raw)
                    self.assertEqual(keys(info), [kind, *types(after)])
                    self.assertEqual(first(info).addresses, (ipaddress.IPv6Address(RESOLVER),))
                    self.assertEqual(first(info).length, 56)

    def test_the_other_values_refuse_it(self) -> None:
        """Unset, ``wireshark`` and ``dpkt`` refuse the issue's frames quietly, as before.

        tshark 5.0.0 ends each frame "Malformed Packet", as ``dissect_icmpv6_nd_opt``
        (``epan/dissectors/packet-icmpv6.c``) reads the fields and addresses to the Length.

        """
        for held, _, _ in ISSUE:
            raw = ISSUE_RA + ISSUE_RDNSS[:held]
            for value in OTHERS:
                with self.subTest(held=held, mimic=value), mimic(value):
                    self.assert_refused(raw)

    def test_on_its_own_as_before(self) -> None:
        """The issue's messages on their own, where the end of the data is a cut: as before."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for held, addresses, read in ISSUE:
            raw = ISSUE_RA + ISSUE_RDNSS[:held]
            with self.subTest(held=held), mimic('scapy'):
                if held in (10, 18):
                    # the PREF64 option Scapy's reading leaves cut short, which pcapkit cannot rebuild
                    with reported(), self.assertRaisesRegex(ProtocolError, 'does not rebuild as captured'):
                        ICMPv6(io.BytesIO(raw), len(raw))
                    continue
                layer, messages = self.read(raw)
                self.assertEqual(messages, [])
                self.assertEqual((keys(layer.info), first(layer.info).addresses),
                                 (read, tuple(map(ipaddress.IPv6Address, addresses))))

    def test_a_capture_cut(self) -> None:
        """A capture cut inside a list whose Length runs past the message its frame declares.

        It reads as the octets captured do held whole. Where pcapkit refuses the octets past the
        whole addresses captured, the list is read to its Length, cut at the capture, though
        unset refuses a Length overrunning the message (#3527).

        """
        for held, addresses, read in ISSUE:
            for end in (30, 36):
                raw = ISSUE_RA + ISSUE_RDNSS[:held]
                with self.subTest(held=held, end=end), mimic('scapy'):
                    info = self.cut(raw, len(ISSUE_RA) + end)
                    self.assertEqual(keys(info), read)
                    self.assertEqual(first(info).addresses, tuple(map(ipaddress.IPv6Address, addresses)))
                    self.assertEqual(info.options, self.whole(raw).options)


class CostTests(PastTheMessageTestCase):
    """The options a message is read by grow with its octets alone."""

    def test_lists_ahead_of_one_past_the_message(self) -> None:
        """Lists of Length 4, each one address and eight zero octets, then one of Length 5 past the message."""
        for kind in LISTS:
            for count in (8, 32, 128):
                raw = RA + option(kind, 4, RESOLVER + bytes(8)) * count + option(kind, 5, RESOLVER + bytes(8))
                with self.subTest(kind=kind, count=count):
                    # once in the message, once read on past a list, once read again to a Length
                    self.assertLessEqual(even_length.CostTests.unpacks(raw), 3 * len(raw) // 8)
                    if count == 8:
                        with mimic('scapy'):
                            self.assertEqual(keys(self.whole(raw)), [kind] * (count + 1))


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class ScapyAgreementTestCase(PastTheMessageTestCase):
    """Helpers: read a message by Scapy itself, and check the mimic reads it alike, on the pinned release alone."""

    def setUp(self) -> None:
        from scapy import VERSION

        super().setUp()
        skip_unless_pinned(self, 'scapy', VERSION)

    @staticmethod
    def theirs(raw: bytes, declared: 'Optional[int]' = None) -> 'list[Any]':
        """``raw`` read by Scapy behind IPv6 declaring ``declared`` octets, or it whole.

        Returns its layers past the message's fixed part.

        """
        from scapy.layers.inet6 import IPv6
        from scapy.packet import NoPayload

        frame = mld_ipv6(raw, len(raw) if declared is None else declared)
        packet = IPv6(frame)
        if bytes(packet) != frame:
            raise AssertionError(f'Scapy does not rebuild {frame.hex()}')
        layer = packet.payload.payload
        layers = []
        while not isinstance(layer, NoPayload):
            layers.append(layer)
            layer = layer.payload
        return layers

    def assert_as_scapy(self, raw: bytes, kind: int, length: int, held: int, ahead: 'list[int]',
                        declared: 'Optional[int]' = None) -> None:
        """``raw``, as :func:`ends` yields it, reads as Scapy reads it, but for the departures the docstring lists.

        Behind IPv6 declaring ``declared`` octets, or it whole.

        """
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from scapy.packet import Raw

        theirs = self.theirs(raw, declared)
        read = [None if isinstance(each, Raw) else int(each.type) for each in theirs]
        frame = mld_ipv6(raw, len(raw) if declared is None else declared)
        with reported():
            layer = IPv6(io.BytesIO(frame), len(frame)).payload
        if not isinstance(layer, ICMPv6):
            # an even Length, refused as where the capture cuts it
            self.assertEqual(length % 2, 0)
            return
        ours = keys(layer.info)
        listed = [value for key, value in layer.info.options.items(multi=True)][len(ahead)]
        if ours == read:
            scapy = theirs[len(ahead)]
            addresses = [str(each) for each in listed.addresses]
            if held < 8:
                # a cut in its fixed fields: Scapy reads no address, pcapkit the zeros its Length declares
                self.assertEqual(addresses, ['::'] * ((length - 1) // 2))
                addresses = []
            self.assertEqual(scapy.dns if kind == 25 else scapy.addrlist, addresses)
        elif ours == [*ahead, kind]:
            # read to its Length: its fields cut, or the octets past its whole addresses refused
            self.assertEqual(len(listed.addresses), (length - 1) // 2)
        else:
            framed = [at for at, each in enumerate(read) if each in even_length.BY_FIELDS]
            if framed:
                # Scapy reads it by its fields, pcapkit by its Length
                self.assertEqual(ours[:framed[0] + 1], read[:framed[0] + 1])
                return
            # the octets Scapy keeps as ``Raw``, read as options by their Length, the last cut short
            self.assertIsInstance(theirs[-1], Raw)
            self.assertEqual(ours, [*read[:-1], *types(theirs[-1].load)])


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(ScapyAgreementTestCase):
    """Scapy itself reads each message as the mimic does, but for the departures the docstring lists."""

    def test_the_issue_frames(self) -> None:
        from scapy.layers.inet6 import ICMPv6NDOptRDNSS, ICMPv6NDOptUnknown
        from scapy.packet import Raw

        for (held, _, _), read in zip(ISSUE, ([Raw], [ICMPv6NDOptRDNSS, Raw], [ICMPv6NDOptRDNSS, Raw],
                                              [ICMPv6NDOptRDNSS, ICMPv6NDOptUnknown])):
            with self.subTest(held=held):
                self.assertEqual([type(each) for each in self.theirs(ISSUE_RA + ISSUE_RDNSS[:held])], read)

    def test_every_end(self) -> None:
        """Each of :func:`ends` reads as Scapy reads it, but for the departures the docstring lists."""
        for raw, kind, length, held, ahead in ends():
            with self.subTest(raw=raw.hex()), mimic('scapy'):
                self.assert_as_scapy(raw, kind, length, held, ahead)

    def test_every_fragment(self) -> None:
        """Each of :func:`fragments` and the review's frames read as Scapy reads them, but for those departures."""
        review = ((ISSUE_RA + option(25, length, ISSUE_RDNSS[8:] + tail), 25, length, 40 + len(tail), [])
                  for length in (7, 9) for tail in REVIEW)
        for raw, kind, length, held, ahead in (*fragments(), *review):
            with self.subTest(raw=raw.hex()), mimic('scapy'):
                self.assert_as_scapy(raw, kind, length, held, ahead)


if __name__ == '__main__':
    unittest.main()
