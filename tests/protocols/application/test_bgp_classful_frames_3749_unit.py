# -*- coding: utf-8 -*-
"""BGP-2 and BGP-3 messages opening a TCP segment the capture cuts inside its frame (#3749, #3842).

Each message is cut at every octet past its header, under every ``PCAPKIT_MIMIC`` value, and
rebuilds as captured: it reads short, or is kept ``Raw`` with the refusal BGP-4 gives, or
warns as the header the capture holds says. The cases and the assertions are
:mod:`tests.protocols.application.test_bgp_classful_3749_unit`'s, whose chain tests keep a
frame cut of each message on every leg.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from tests._support import collect_protocol_warnings, mimic
from tests.protocols.application.test_bgp_classful_3749_unit import (FLAGGED, MIMICS, NEXT_HOP, NOTIFICATION,
                                                                     OPENERS, ORIGIN, UPDATE, ZERO_MARKER, ZEROS,
                                                                     ClassfulTestCase, attr, frame, port_179_to,
                                                                     short, update)

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): every-octet cut sweeps under every mimic, interpreter-independent pure Python.
__tier__ = 'LATEST'


class ClassfulFrameTests(ClassfulTestCase):
    """A message opening a TCP segment the capture cuts inside its frame (#3842)."""

    def parse(self, raw: bytes, keep: int) -> 'tuple[Any, list[str]]':
        """``raw`` to TCP port 179, its frame cut ``keep`` octets past its header, and its parse's
        warnings, which each rebuild repeats."""
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        packet = frame(raw)
        cut = packet[:len(packet) - len(raw) + 19 + keep]
        with port_179_to(self.version):
            with collect_protocol_warnings() as parsed:
                ipv4 = IPv4(cut, len(cut))
            with collect_protocol_warnings() as again:
                rebuilt = [IPv4.from_data(data).data for data in (ipv4.info, ipv4.info.to_dict())]
        self.assertEqual((rebuilt, again), ([cut] * 2, parsed * 2))
        return ipv4, parsed

    def assertRaw(self, raw: bytes, keep: int, error: str) -> None:  # pylint: disable=invalid-name
        """Check the TCP payload of ``raw`` cut ``keep`` octets past its header is kept ``Raw``, with ``error``."""
        ipv4, parsed = self.parse(raw, keep)
        self.assertEqual((str(ipv4.protochain), str(ipv4.payload.payload.info.error), parsed),
                         ('IPv4:TCP:Raw', f'BGP-{self.version}: {error}', []))

    def test_a_capture_cut_reads_short(self) -> None:
        opener, _ = OPENERS[self.version]
        for raw, keep, value in ((raw, keep, value) for raw in (opener(), UPDATE, NOTIFICATION)
                                 for keep in range(len(raw) - 19) for value in MIMICS):
            with self.subTest(type=raw[18], keep=keep, mimic=value), mimic(value):
                ipv4, parsed = self.parse(raw, keep)
                bgp = ipv4.payload.payload
                self.assertEqual((str(ipv4.protochain), parsed), (f'IPv4:TCP:BGP-{self.version}', []))
                self.assertEqual((bgp.info['__short_read__'], bgp.info.message),
                                 (('message', keep), raw[19:19 + keep] + bytes(len(raw) - 19 - keep)))

    def test_a_length_short_of_the_fixed_fields(self) -> None:
        """Is refused, cut or whole, as BGP-4 refuses it: only the octets past a cut are the short read's."""
        opener, fixed = OPENERS[self.version]
        for raw in (*short(opener(), fixed), *short(UPDATE, 2), *short(NOTIFICATION, 2)):
            for keep, value in ((keep, value) for keep in range(len(raw) - 18) for value in MIMICS):
                with self.subTest(type=raw[18], length=len(raw), keep=keep, mimic=value), mimic(value):
                    self.assertRaw(raw, keep, f'[Type {raw[18]}] invalid length: {len(raw)}')

    def test_a_cut_open_of_a_marker_not_all_ones(self) -> None:
        """Warns, cut or whole, as the header the capture holds carries its Marker and Type;
        Wireshark and Scapy find no message there."""
        raw = OPENERS[self.version][0](marker=ZEROS)
        alias = f'BGP-{self.version}'
        for keep, value in ((keep, value) for keep in range(len(raw) - 18) for value in MIMICS):
            with self.subTest(keep=keep, mimic=value), mimic(value):
                if value in ('wireshark', 'scapy'):
                    self.assertRaw(raw, keep, f'[Type 1] {ZERO_MARKER}')
                    continue
                ipv4, parsed = self.parse(raw, keep)
                self.assertEqual((str(ipv4.protochain), parsed),
                                 (f'IPv4:TCP:{alias}', [f'{alias}: [Type 1] {ZERO_MARKER}']))

    def test_an_update_below_37_octets(self) -> None:
        """Warns, cut or whole, as its Length is in the header the capture holds; no engine checks it, but
        Wireshark flags a whole one's path attributes (#4214)."""
        raw, alias = update(ORIGIN + attr(0x40, 2, b'') + NEXT_HOP, b''), f'BGP-{self.version}'
        for keep, value in ((keep, value) for keep in range(len(raw) - 18) for value in MIMICS):
            with self.subTest(keep=keep, mimic=value), mimic(value):
                ipv4, parsed = self.parse(raw, keep)
                warned = [] if value in ('wireshark', 'scapy') else [f'{alias}: [Type 2] invalid length: 35']
                if value == 'wireshark' and keep == len(raw) - 19:
                    # NOTE: Whole, as Wireshark flags the path attributes it reads as withdrawn routes (#4214).
                    warned = [f'{alias}: {FLAGGED}']
                self.assertEqual((str(ipv4.protochain), parsed), (f'IPv4:TCP:{alias}', warned))

    def test_a_cut_open_of_another_version(self) -> None:
        """Is refused as a whole one is, once the capture holds its Version (#3234)."""
        for version in sorted({1, 2, 3, 4} - {self.version}):
            raw = OPENERS[self.version][0](version=version)
            for keep, value in ((keep, value) for keep in range(1, len(raw) - 18) for value in MIMICS):
                with self.subTest(version=version, keep=keep, mimic=value), mimic(value):
                    self.assertRaw(raw, keep, f'[Type 1] unsupported version: {version}')


class BGPv3FrameTests(ClassfulFrameTests):
    """The frames on BGP-3."""

    version = 3
