# -*- coding: utf-8 -*-
"""The IPv6 trailer, declared on :class:`~pcapkit.corekit.fields.extent.Extent` (#4323).

The Payload Length counts from the end of the fixed header (RFC 8200 section 3), and
a jumbogram's Jumbo Payload Length in its place (RFC 2675 section 2). Octets past
either warn, unless they are the Ethernet pad (:ieee:`802.3-2022` §3.2.7), which the
carrier places; the trailer is rebuilt as captured either way.

Every case builds its own octets in memory and reads no capture.

"""

import unittest
import warnings

from tests._support import VALUES, mimic

#: Test tier (#1958): parses octets built in memory, read alike by every interpreter.
__tier__ = 'LATEST'

#: A UDP datagram of 12 octets, for the IPv6 packets below to carry.
UDP = b'\0\x35\0\x35\0\x0c\0\0abcd'
#: A Hop-by-Hop Options header, No Next Header after it, holding a Jumbo Payload option
#: of 16 octets (RFC 2675 section 2), then the 8 octets it leaves.
JUMBO = bytes([59, 0, 0xC2, 4]) + (16).to_bytes(4, 'big') + b'x' * 8
#: The same header, its Jumbo Payload option of 0 octets (RFC 2675 section 3's error).
EMPTY = bytes([59, 0, 0xC2, 4]) + bytes(4)


def ipv6(body: bytes = UDP, plen: 'int | None' = None, nxt: int = 17, trailer: bytes = b'') -> bytes:
    plen = len(body) if plen is None else plen
    return (b'\x60\0\0\0' + plen.to_bytes(2, 'big') + bytes([nxt, 64]) + b'\xfe\x80' + bytes(13) + b'\1'
            + b'\xfe\x80' + bytes(13) + b'\2' + body + trailer)


def eth(body: bytes) -> bytes:
    return b'\2' * 6 + b'\4' * 6 + b'\x86\xdd' + body


class TestIPv6Trailer(unittest.TestCase):
    """The warning, its absence on the Ethernet pad, the jumbogram, and the rebuild."""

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

    def warned(self, count: int, length: str = 'Payload Length') -> 'list[str]':
        noun, verb, pronoun = ('octet', 'is', 'it') if count == 1 else ('octets', 'are', 'them')
        # NOTE: Once from the parse and once from the rebuild's own.
        return [f'IPv6: {count} {noun} past the {length} {verb} kept as a trailer, '
                f'though no specification places {pronoun} there'] * 2

    def test_extent(self) -> None:
        from pcapkit.corekit.fields.extent import Covers
        from pcapkit.corekit.schema.extent import extent_of
        from pcapkit.protocols.internet.ipv6.schema import IPv6

        extent = extent_of(IPv6)
        assert extent is not None
        self.assertEqual((extent.field, extent.covers, extent.minimum, extent.trailing, extent.origin),
                         ('length', Covers.REST, 0, (), 40))

    def test_no_trailer_is_quiet(self) -> None:
        from pcapkit.protocols.internet.ipv6 import IPv6

        parsed, messages = self.parse(IPv6, ipv6())
        self.assertNotIn('trailer', parsed.info)  # type: ignore[attr-defined]
        self.assertEqual(messages, [])

    def test_unplaced_octets_warn(self) -> None:
        from pcapkit.protocols.internet.ipv6 import IPv6

        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                parsed, messages = self.parse(IPv6, ipv6(trailer=b'\xaa\xbb'))
                self.assertEqual(parsed.info.trailer, b'\xaa\xbb')  # type: ignore[attr-defined]
                self.assertEqual(messages, self.warned(2))

    def test_on_its_own_a_zero_pad_warns(self) -> None:
        from pcapkit.protocols.internet.ipv6 import IPv6

        _, messages = self.parse(IPv6, ipv6(b'ab', nxt=253, trailer=bytes(4)))
        self.assertEqual(messages, self.warned(4))

    def test_the_ethernet_pad_is_quiet(self) -> None:
        from pcapkit.protocols.link.ethernet import Ethernet

        # 40 octets of header and 2 of payload, padded to 46.
        parsed, messages = self.parse(Ethernet, eth(ipv6(b'ab', nxt=253, trailer=bytes(4))))
        self.assertEqual(parsed.info.ipv6.trailer, bytes(4))  # type: ignore[attr-defined]
        self.assertEqual(messages, [])

    def test_octets_past_the_pad_warn(self) -> None:
        from pcapkit.protocols.link.ethernet import Ethernet

        # NOTE: The packet already passes 46 octets, so none of the zeros is pad; the window counts from
        # the end of the fixed header, not the packet's start.
        _, messages = self.parse(Ethernet, eth(ipv6(trailer=bytes(40))))
        self.assertEqual(messages, self.warned(40))
        _, messages = self.parse(Ethernet, eth(ipv6(b'ab', nxt=253, trailer=bytes(3) + b'\1')))
        self.assertEqual(messages, self.warned(4))

    def test_a_jumbogram_names_its_jumbo_payload_length(self) -> None:
        from pcapkit.protocols.internet.ipv6 import IPv6
        from pcapkit.protocols.link.ethernet import Ethernet

        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                parsed, messages = self.parse(IPv6, ipv6(JUMBO, plen=0, nxt=0, trailer=b'\1\2\3'))
                self.assertEqual(parsed.info.trailer, b'\1\2\3')  # type: ignore[attr-defined]
                self.assertEqual(messages, self.warned(3, 'Jumbo Payload Length'))
        # NOTE: Its zeros past the 46 octets pass the pad, counted from the Jumbo Payload Length.
        _, messages = self.parse(Ethernet, eth(ipv6(JUMBO, plen=0, nxt=0, trailer=bytes(3))))
        self.assertEqual(messages, self.warned(3, 'Jumbo Payload Length'))
        parsed, messages = self.parse(IPv6, ipv6(JUMBO, plen=0, nxt=0))
        self.assertNotIn('trailer', parsed.info)  # type: ignore[attr-defined]
        self.assertEqual(messages, [])
        # NOTE: An option of 0 still governs the extent, so it is named though both lengths are 0.
        parsed, messages = self.parse(IPv6, ipv6(EMPTY, plen=0, nxt=0))
        self.assertEqual(parsed.info.trailer, EMPTY)  # type: ignore[attr-defined]
        self.assertEqual(messages, self.warned(8, 'Jumbo Payload Length'))


if __name__ == '__main__':
    unittest.main()
