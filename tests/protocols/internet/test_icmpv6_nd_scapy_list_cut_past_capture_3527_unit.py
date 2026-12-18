# -*- coding: utf-8 -*-
"""Under ``scapy``, an address list the capture cuts reads alike whatever its frame declares past it.

GitHub issue #3527, found in #3521's round-2 cross-review, after #3450 and #3499. Scapy 2.8.0's
``IPv6.extract_padding`` gives ``ICMPv6`` the octets a frame's capture holds as the whole message,
so an RDNSS (RFC 8106 section 5.1), Source or Target Address List option (RFC 3122 sections 3.1
and 3.2) the capture cuts reads alike whatever the IPv6 Payload Length declares past the capture:
the issue's Router Solicitation, then a Source Address List option of Length 3 with 10 of its
octets held, reads as ``ICMPv6ND_RS / ICMPv6NDOptSrcAddrList / Raw(2)`` declared 18, 19 or 23
octets. Where pcapkit refuses the octets past the whole addresses captured, ``ICMPv6.unpack``
reads the message again with the list to its Length (#3450), and that read refused a list whose
Length runs past the message its frame declares, as unset does, so the frame read as ``Raw``
declared 19 or 23 but as ``ICMPv6`` held whole or declared 32. Under ``scapy``, that list is read
to its Length, cut at the capture, at every length the frame declares, silently, each frame
rebuilt byte-exactly from its data and from :obj:`dict`, its options as the octets captured read
held whole (#3499). That reaches odd Lengths alone, as an even Length's frames read alike already.
The other values read as before. Where Scapy is installed, it reads each frame alike at every
length declared, and as ``scapy`` does but for the departures #3499 states, on the release CI pins
alone (#3404). Every octet string but the issue's is built here.

"""
from __future__ import annotations

import io
import ipaddress
import unittest
from typing import TYPE_CHECKING

from tests._support import HAS_SCAPY, OTHERS, mimic
from tests.protocols._rebuild import reported
from tests.protocols.internet import test_icmpv6_nd_scapy_past_message_3499_unit as past_message
from tests.protocols.internet.test_icmpv6_dnssl_wireshark_name_3304_unit import RA
from tests.protocols.internet.test_icmpv6_mld_2812_unit import ipv6 as mld_ipv6
from tests.protocols.internet.test_icmpv6_nd_scapy_capture_cut_3450_unit import (LISTS, PAIRS, SOLICITATION, first,
                                                                                 keys, option)
from tests.protocols.internet.test_icmpv6_nd_scapy_even_length_3498_unit import ADVERTISEMENT

if TYPE_CHECKING:
    from typing import Any, Iterator

#: Test tier (#1958): one process variable's switch at one site, and a sweep of cuts,
#: interpreter-independent pure Python.
__tier__ = 'LATEST'

#: The issue's message: a Router Solicitation (RFC 4861 section 4.1), then a Source Address List
#: option of Length 3, its Reserved octets and two octets of its address held.
ISSUE = bytes.fromhex('8500abcd00000000' '0903' '010203040506' '0708')

#: The lengths the issue's frame declares the message: held whole, cut past the capture, and its
#: list's Length fitting.
ISSUE_DECLARED = (18, 19, 23, 31, 32)

#: A Router Solicitation, ahead of its options.
ROUTER_SOLICITATION = bytes.fromhex('8500abcd00000000')

#: What a list follows: a Router Solicitation, as in the issue, and the message RFC 3122 sections
#: 2.1 and 2.2 define an Address List option for, or a Router Advertisement for an RDNSS option.
AHEAD = {9: (ROUTER_SOLICITATION, SOLICITATION), 10: (ROUTER_SOLICITATION, ADVERTISEMENT),
         25: (ROUTER_SOLICITATION, RA)}

#: What the lists hold past their fixed fields, repeated: the issue's address, whose two octets
#: past each whole address read as an Advertisement Interval option (RFC 6275 section 7.3) of
#: Length 8, which pcapkit refuses cut short as it does not rebuild as captured; and two public
#: resolvers, the octets past the first read as a PREF64 option (RFC 8781) of Length 6, refused
#: so too, and past the second as an option of Type 32.
BODIES = (bytes.fromhex('0708010203040506'),
          b''.join(ipaddress.IPv6Address(each).packed for each in PAIRS[0]))

#: Odd Lengths, of no whole address to three.
ODD = (1, 3, 5, 7)

#: Even Lengths, of no whole address to three.
EVEN = (2, 4, 6)

#: Odd Lengths up to the largest, each read at a few cuts.
LONG = (9, 15, 31, 63, 127, 255)


def filled(kind: int, length: int, body: bytes) -> bytes:
    """An option of ``kind`` declaring ``length``, ``body`` repeated past its fixed fields to that Length."""
    return option(kind, length, (body * length)[:8 * length - 8])


def lists(lengths: 'tuple[int, ...]') -> 'Iterator[tuple[bytes, int, int, int]]':
    """Each message ending inside a list of ``lengths``: its octets, the list's kind and Length, and its octets held.

    Each list follows each head of :data:`AHEAD`, holds each of :data:`BODIES`, and is held from
    its Length to its last octet but one; one cut ahead of its Length reads as an option of
    Length 0 under every value.

    """
    for kind in LISTS:
        for head in AHEAD[kind]:
            for length in lengths:
                for body in BODIES:
                    whole = filled(kind, length, body)
                    for held in range(2, 8 * length):
                        yield head + whole[:held], kind, length, held


def long_lists() -> 'Iterator[tuple[bytes, int, int, int]]':
    """Each message ending inside a list of :data:`LONG`, as :func:`lists` yields it.

    It follows a Router Solicitation, holds the first of :data:`BODIES`, and ends inside its
    fixed fields, two octets past a whole address, or with its last octet but one.

    """
    for kind in LISTS:
        for length in LONG:
            whole = filled(kind, length, BODIES[0])
            for held in (5, 10, 8 * length // 2 + 2, 8 * length - 1):
                yield ROUTER_SOLICITATION + whole[:held], kind, length, held


def excesses(length: int, held: int) -> 'tuple[int, ...]':
    """The octets a frame declares past the capture, short of the end of a list of ``length``, ``held`` of it held."""
    past = 8 * length - held
    return tuple(sorted(extra for extra in {1, past // 2, past - 1} if 0 < extra < past))


def layers(read: 'list[Any]') -> 'list[tuple[type, bytes]]':
    """The class and octets of each layer of ``read``, as Scapy read them."""
    return [(type(each), bytes(each)) for each in read]


class ListCutTestCase(past_message.PastTheMessageTestCase):
    """Helpers: read a message the capture cuts inside its list, wherever its frame declares it ends."""

    @staticmethod
    def payload(raw: bytes, declared: int) -> 'Any':
        """``raw`` behind IPv6 declaring ``declared`` octets, read with its reports dropped."""
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        frame = mld_ipv6(raw, declared)
        with reported():
            return IPv6(io.BytesIO(frame), len(frame)).payload

    def assert_alike(self, raw: bytes, length: int, held: int) -> None:
        """``raw`` reads at each of :func:`excesses` as where its frame declares the list whole, and as held whole."""
        reference = self.cut_at_the_end(raw, length, held).info
        for extra in excesses(length, held):
            with self.subTest(extra=extra):
                info = self.cut(raw, len(raw) + extra)
                self.assertEqual(info.options, reference.options)
                self.assertEqual(info.get('__short_read__'), reference.get('__short_read__'))
        self.assertEqual(self.whole(raw).options, reference.options)


class ScapyTests(ListCutTestCase):
    """Under ``scapy``, each cut reads alike whatever its frame declares past the capture."""

    def test_the_issue_frame(self) -> None:
        """The issue's message declared 18 to 32 octets: the list read to its Length, cut at the capture."""
        for declared in ISSUE_DECLARED:
            with self.subTest(declared=declared), mimic('scapy'):
                info = self.cut(ISSUE, declared)
                self.assertEqual(keys(info), [9])
                listed = first(info)
                # RFC 3122 section 3.1: one address of 16 octets, two of them held
                self.assertEqual((listed.length, listed.reserved), (24, bytes.fromhex('010203040506')))
                self.assertEqual(listed.addresses, (ipaddress.IPv6Address('708::'),))
                # the 14 octets of the message's body held
                self.assertEqual(info.get('__short_read__'), ('data', 14))

    def test_every_cut_of_an_odd_length(self) -> None:
        """Each of :func:`lists` of :data:`ODD`, at each of :func:`excesses`."""
        for raw, _, length, held in lists(ODD):
            with self.subTest(raw=raw.hex()), mimic('scapy'):
                self.assert_alike(raw, length, held)

    def test_longer_lists(self) -> None:
        """Each of :func:`long_lists`, up to the largest Length."""
        for raw, _, length, held in long_lists():
            with self.subTest(raw=raw.hex()), mimic('scapy'):
                self.assert_alike(raw, length, held)

    def test_an_even_length_as_before(self) -> None:
        """Each of :func:`lists` of :data:`EVEN` reads alike at each of :func:`excesses`, or is refused at each.

        As before: an even Length's frames read alike already.

        """
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for raw, _, length, held in lists(EVEN):
            with self.subTest(raw=raw.hex()), mimic('scapy'):
                reference = self.payload(raw, len(raw) + 8 * length - held)
                for extra in excesses(length, held):
                    if isinstance(reference, ICMPv6):
                        self.assertEqual(self.cut(raw, len(raw) + extra).options, reference.info.options)
                    else:
                        self.assert_refused(raw, len(raw) + extra)


class TheOtherValuesTests(ListCutTestCase):
    """Under the other values, a list whose Length runs past the message its frame declares is refused, as before."""

    def test_the_issue_frame(self) -> None:
        # the issue's Reserved octets are set, which unset and dpkt warn of (#3808)
        text = 'ICMPv6: [OptNo 9] invalid reserved: reserved bits 0x10203040506, not 0'
        for declared in ISSUE_DECLARED:
            for value in OTHERS:
                with self.subTest(declared=declared, mimic=value), mimic(value):
                    if declared < 32:
                        # the Length overruns the message, which tshark 5.0.0 ends "Malformed Packet"
                        self.assert_refused(ISSUE, declared)
                    elif value == 'wireshark':
                        self.assertEqual(keys(self.cut(ISSUE, declared)), [9])
                    else:
                        layer, messages = self.read(ISSUE, framed=True, declared=declared)
                        self.assertEqual((keys(layer.info), messages), ([9], [f'logged: {text}', f'warned: {text}']))

    def test_every_cut(self) -> None:
        for raw, _, length, held in lists(ODD + EVEN):
            for value in OTHERS:
                for extra in excesses(length, held):
                    with self.subTest(raw=raw.hex(), mimic=value, extra=extra), mimic(value):
                        self.assert_refused(raw, len(raw) + extra)


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(past_message.ScapyAgreementTestCase):
    """Scapy itself reads each cut alike at every length declared, as the mimic does but for #3499's departures."""

    def test_the_issue_frame(self) -> None:
        from scapy.layers.inet6 import ICMPv6NDOptSrcAddrList
        from scapy.packet import Raw

        for declared in ISSUE_DECLARED:
            with self.subTest(declared=declared):
                layers = self.theirs(ISSUE, declared)
                self.assertEqual([type(each) for each in layers], [ICMPv6NDOptSrcAddrList, Raw])
                # no whole address held: the two octets of the address the capture ends inside
                self.assertEqual((layers[0].addrlist, bytes(layers[1].load)), ([], bytes.fromhex('0708')))

    def test_every_cut(self) -> None:
        """Each of :func:`lists` and :func:`long_lists` at each of :func:`excesses`.

        Scapy reads it alike, and as ``scapy`` reads it, but for the departures #3499 states.

        """
        for raw, kind, length, held in (*lists(ODD + EVEN), *long_lists()):
            whole = layers(self.theirs(raw))
            for extra in excesses(length, held):
                with self.subTest(raw=raw.hex(), extra=extra), mimic('scapy'):
                    self.assertEqual(layers(self.theirs(raw, len(raw) + extra)), whole)
                    self.assert_as_scapy(raw, kind, length, held, [], len(raw) + extra)


if __name__ == '__main__':
    unittest.main()
