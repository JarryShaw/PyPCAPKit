# -*- coding: utf-8 -*-
"""An RPL Source Route header and an MPL seed directly behind IPv4 (#3967).

RFC 6554, section 3, elides each RPL address's prefix as shared "with the IPv6 Destination
Address of the packet carrying the SRH", and RFC 7731, section 6.1, has an ``S`` of 0 make
the seed "the IPv6 Source Address". Behind IPv4 there is neither, so the addresses are the
octets the header carries and it reads on into UDP, and the seed is ``None``, under each
``PCAPKIT_MIMIC`` value. Neither RFC speaks of an IPv4 carrier, so each is warned of on a
parse and a rebuild, unless the value is ``wireshark``: tshark 5.0.1 keeps
the RPL routing data as ``Data (20 bytes)``, reads the UDP behind it, sets no MPL seed, and
flags neither. Behind IPv6 the prefix and the seed still come from the IPv6 addresses.
IPv4 also warns of the Hop-by-Hop Options header behind it under every value, as
RFC 8200 section 4.1 allows one only right after an IPv6 header (#3975).

"""
from __future__ import annotations

import ipaddress
import unittest

from tests._support import VALUES, collect_protocol_warnings, mimic
from tests.foundation import _roundtrip as wire

#: Test tier (#1958): two readers under a process variable, pure Python.
__tier__ = 'LATEST'

#: UDP 1234 to 9, Length 16, ``payload!``, as the issue gives it.
UDP = bytes.fromhex('04d20009001000007061796c6f616421')
#: An RPL Source Route header, Segments Left 2, CmprI and CmprE 8, two 8-octet addresses.
RPL = bytes.fromhex('11020302880000000102030405060708090a0b0c0d0e0f10')
#: An RPL Source Route header, Segments Left 1, CmprI and CmprE 0, one whole address.
WHOLE = bytes.fromhex('1102030100000000') + wire.IPV6_A
#: A Hop-by-Hop or Destination Options header: an MPL option of ``S`` 0, sequence 5, and PadN.
MPL = bytes.fromhex('11006d0200050100')

#: The issue's frames, IPv4 192.0.2.1 to 198.51.100.2.
FRAMES = {
    'IPv6-Route': bytes.fromhex('4500003c12340000402b7c2cc0000201c6336402') + RPL + UDP,
    'HOPOPT': bytes.fromhex('4500002c1234000040007c67c0000201c6336402') + MPL + UDP,
    'IPv6-Opts': wire.ipv4(MPL + UDP, proto=60),
}
#: What each frame warns of where it warns.
WARNED = {
    'IPv6-Route': ['IPv6-Route: [TypeNo 3] behind IPv4, with no IPv6 Destination Address for the '
                   'prefix CmprI or CmprE elides'],
    'HOPOPT': ['HOPOPT: [OptNo 109] S 0 behind IPv4, with no IPv6 Source Address for the seed'],
    'IPv6-Opts': ['IPv6-Opts: [OptNo 109] S 0 behind IPv4, with no IPv6 Source Address for the seed'],
}


#: What IPv4 warns of, under every value, for the Hop-by-Hop Options header behind it (#3975).
MISPLACED = ['IPv4: Hop-by-Hop Options header follows IPv4, where RFC 8200 allows one only immediately after an '
             'IPv6 header']


def expected(name: str, value: 'str | None') -> 'list[str]':
    """What a parse or a rebuild of ``name`` warns of under ``value``."""
    return ([] if value == 'wireshark' else WARNED[name]) + (MISPLACED if name == 'HOPOPT' else [])


class OverIPv4Tests(unittest.TestCase):
    """Each header directly behind IPv4, which hands it an IPv4 source and destination."""

    def parse(self, name: str, value: 'str | None') -> 'object':
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        frame = FRAMES[name]
        with mimic(value):
            with collect_protocol_warnings() as parsed:
                proto = IPv4(frame, len(frame))
            self.assertEqual(str(proto.protochain), f'IPv4:{name}:UDP:Raw')
            udp = proto['UDP']
            self.assertEqual((udp.info.srcport, udp.info.dstport, udp.info.len, udp.payload.data),
                             (1234, 9, 16, b'payload!'))
            with collect_protocol_warnings() as rebuilt:
                self.assertEqual(IPv4.from_data(proto.info).data.hex(), frame.hex())
            self.assertEqual(proto.payload.__class__.from_data(proto.payload.info).data.hex(), frame[20:].hex())
        self.assertEqual(parsed, expected(name, value))
        self.assertEqual(rebuilt, expected(name, value))
        return proto

    def test_rpl_addresses_are_the_octets_carried(self) -> None:
        for value in VALUES:
            with self.subTest(mimic=value):
                proto = self.parse('IPv6-Route', value)
                route = proto.info.ipv6_route  # type: ignore[attr-defined]
                self.assertEqual((route.cmpr_i, route.cmpr_e, route.pad, route.seg_left), (8, 8, 0, 2))
                self.assertEqual(route.ip, (bytes(range(1, 9)), bytes(range(9, 17))))

    def test_mpl_seed_is_none(self) -> None:
        from pcapkit.const.ipv6.seed_id import SeedID

        for name in ('HOPOPT', 'IPv6-Opts'):
            for value in VALUES:
                with self.subTest(header=name, mimic=value):
                    proto = self.parse(name, value)
                    option = list(proto.payload.info.options.values())[0]  # type: ignore[attr-defined]
                    self.assertEqual((option.seed_type, option.seq, option.seed_id),
                                     (SeedID.IPV6_SOURCE_ADDRESS, 5, None))

    def test_rpl_eliding_nothing_is_not_warned_of(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        frame = wire.ipv4(WHOLE + UDP, proto=43)
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value), collect_protocol_warnings() as messages:
                route = IPv4(frame, len(frame)).info.ipv6_route
                self.assertEqual(route.ip, (ipaddress.IPv6Address(wire.IPV6_A),))
            self.assertEqual(messages, [])


class WithoutIPv4Tests(unittest.TestCase):
    """The same headers with no carrier, or behind IPv6, are not warned of."""

    def test_on_its_own(self) -> None:
        from pcapkit.protocols.internet.hopopt.protocol import HOPOPT
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        for value in VALUES[:2]:
            with self.subTest(mimic=value), mimic(value), collect_protocol_warnings() as messages:
                self.assertEqual(IPv6_Route(RPL + UDP).info.ip, (bytes(range(1, 9)), bytes(range(9, 17))))
                self.assertIsNone(list(HOPOPT(MPL + UDP).info.options.values())[0].seed_id)
            self.assertEqual(messages, [])

    def test_the_prefix_and_seed_are_the_ipv6_addresses(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for value in VALUES[:2]:
            with self.subTest(mimic=value), mimic(value), collect_protocol_warnings() as messages:
                route = IPv6(wire.ipv6(RPL + UDP, nxt=43)).info.route
                self.assertEqual(route.ip, (ipaddress.IPv6Address(wire.IPV6_B[:8] + bytes(range(1, 9))),
                                            ipaddress.IPv6Address(wire.IPV6_B[:8] + bytes(range(9, 17)))))
                for nxt, key in ((0, 'hopopt'), (60, 'opts')):
                    info = IPv6(wire.ipv6(MPL + UDP, nxt=nxt)).info[key]
                    self.assertEqual(list(info.options.values())[0].seed_id, ipaddress.IPv6Address(wire.IPV6_A))
            self.assertEqual(messages, [])


if __name__ == '__main__':
    unittest.main()
