# -*- coding: utf-8 -*-
"""The IPv4 trailer, declared on :class:`~pcapkit.corekit.fields.extent.Extent` (#4323).

Octets past the Total Length warn, unless they are the Ethernet pad
(:ieee:`802.3-2022` §3.2.7), which the carrier places; the trailer is rebuilt as
captured either way. A Total Length below the header leaves the rest to the
trailer, except under Scapy, which gives it to the payload (#3361).

Every case builds its own octets in memory and reads no capture.

"""

import unittest
import warnings

from tests._support import VALUES, mimic

#: Test tier (#1958): parses octets built in memory, read alike by every interpreter.
__tier__ = 'LATEST'

#: A UDP datagram of 12 octets, for the IPv4 packets below to carry.
UDP = b'\0\x35\0\x35\0\x0c\0\0abcd'


def ipv4(total: 'int | None' = None, trailer: bytes = b'') -> bytes:
    total = 20 + len(UDP) if total is None else total
    return b'\x45\0' + total.to_bytes(2, 'big') + b'\0\1\0\0\x40\x11\0\0\x0a\0\0\1\x0a\0\0\2' + UDP + trailer


def eth(body: bytes) -> bytes:
    return b'\2' * 6 + b'\4' * 6 + b'\x08\x00' + body


class TestIPv4Trailer(unittest.TestCase):
    """The warning, its absence on the Ethernet pad, and the rebuild."""

    def parse(self, klass: 'type', octets: bytes) -> 'tuple[object, list[str]]':
        # NOTE: The category is imported here, not at the top: a module that purges
        # ``pcapkit`` earlier in a plain unittest run leaves an import-time class stale.
        from pcapkit.utilities.warnings import TrailerWarning

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            parsed = klass(octets)
            rebuilt = bytes(klass.from_data(parsed.info))  # type: ignore[attr-defined]
        self.assertEqual(rebuilt, octets)
        return parsed, [str(item.message) for item in caught if issubclass(item.category, TrailerWarning)]

    def warned(self, count: int) -> str:
        noun, verb, pronoun = ('octet', 'is', 'it') if count == 1 else ('octets', 'are', 'them')
        return (f'IPv4: {count} {noun} past the Total Length {verb} kept as a trailer, '
                f'though no specification places {pronoun} there')

    def test_extent(self) -> None:
        from pcapkit.corekit.fields.extent import Covers
        from pcapkit.corekit.schema.extent import extent_of
        from pcapkit.protocols.internet.ipv4.schema import IPv4

        extent = extent_of(IPv4)
        assert extent is not None
        self.assertEqual((extent.field, extent.covers, extent.minimum, extent.trailing, extent.origin),
                         ('length', Covers.PACKET, 20, (), 0))

    def test_unplaced_octets_warn(self) -> None:
        from pcapkit.protocols.internet.ipv4 import IPv4

        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                parsed, messages = self.parse(IPv4, ipv4(trailer=b'\xaa\xbb'))
                self.assertEqual(parsed.info.trailer, b'\xaa\xbb')  # type: ignore[attr-defined]
                # NOTE: Once from the parse and once from the rebuild's own.
                self.assertEqual(messages, [self.warned(2)] * 2)

    def test_on_its_own_a_zero_pad_warns(self) -> None:
        from pcapkit.protocols.internet.ipv4 import IPv4

        _, messages = self.parse(IPv4, ipv4(trailer=b'\0' * 6))
        self.assertEqual(messages, [self.warned(6)] * 2)

    def test_the_ethernet_pad_is_quiet(self) -> None:
        from pcapkit.protocols.link.ethernet import Ethernet

        parsed, messages = self.parse(Ethernet, eth(ipv4(trailer=b'\0' * 14)))
        self.assertEqual(parsed.info.ipv4.trailer, b'\0' * 14)  # type: ignore[attr-defined]
        self.assertEqual(messages, [])

    def test_octets_past_the_pad_warn(self) -> None:
        from pcapkit.protocols.link.ethernet import Ethernet

        _, messages = self.parse(Ethernet, eth(ipv4(trailer=b'\0' * 40)))
        self.assertEqual(messages, [self.warned(26)] * 2)
        _, messages = self.parse(Ethernet, eth(ipv4(trailer=b'\0' * 13 + b'\1')))
        self.assertEqual(messages, [self.warned(14)] * 2)

    def test_rebuilt_alone_as_parsed(self) -> None:
        from pcapkit.protocols.internet.ipv4 import IPv4
        from pcapkit.protocols.link.ethernet import Ethernet
        from pcapkit.utilities.warnings import TrailerWarning

        # NOTE: Rebuilt alone, the pad its parse recorded stays quiet, and the rest warns again.
        for trailer, count in ((b'\0' * 14, None), (b'\0' * 40, 26), (b'\0' * 13 + b'\1', 14)):
            with warnings.catch_warnings():
                warnings.simplefilter('ignore', TrailerWarning)
                layer = Ethernet(eth(ipv4(trailer=trailer)))['IPv4']
            for data in (layer.info, layer.info.to_dict()):
                with self.subTest(trailer=trailer.hex(), data=type(data).__name__):
                    with warnings.catch_warnings(record=True) as caught:
                        warnings.simplefilter('always')
                        rebuilt = IPv4.from_data(data)
                    self.assertEqual((rebuilt.data, rebuilt.info), (ipv4(trailer=trailer), layer.info))
                    self.assertEqual([str(item.message) for item in caught
                                      if issubclass(item.category, TrailerWarning)],
                                     [] if count is None else [self.warned(count)])

    def test_tso_leaves_no_trailer(self) -> None:
        from pcapkit.protocols.internet.ipv4 import IPv4

        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                parsed, messages = self.parse(IPv4, ipv4(total=0, trailer=b'\1\2'))
                self.assertNotIn('trailer', parsed.info)  # type: ignore[attr-defined]
                self.assertEqual(messages, [])

    def test_a_total_length_of_the_header(self) -> None:
        from pcapkit.protocols.internet.ipv4 import IPv4

        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                parsed, messages = self.parse(IPv4, ipv4(total=20))
                self.assertEqual(parsed.info.trailer, UDP)  # type: ignore[attr-defined]
                self.assertEqual(messages, [self.warned(len(UDP))] * 2)

    def test_a_total_length_below_the_header(self) -> None:
        from pcapkit.protocols.internet.ipv4 import IPv4

        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                parsed, messages = self.parse(IPv4, ipv4(total=10))
                # NOTE: The #3361 anomaly covers this trailer, silently under dpkt and Scapy, so it does not warn too.
                self.assertEqual(messages, [])
                if value == 'scapy':
                    self.assertNotIn('trailer', parsed.info)  # type: ignore[attr-defined]
                else:
                    self.assertEqual(parsed.info.trailer, UDP)  # type: ignore[attr-defined]


if __name__ == '__main__':
    unittest.main()
