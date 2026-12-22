# -*- coding: utf-8 -*-
"""ICMPv6 behind IPv4 verifies and computes no checksum.

GitHub issue #4160: RFC 4443 section 2.3 defines ICMPv6's checksum over the IPv6
pseudo-header alone, so behind IPv4, directly or past an Authentication Header, a
parse records ``NO_PSEUDO_HEADER`` and a construction computes none, as the Mobility
Header does (RFC 6275 section 6.1.1). ``PCAPKIT_MIMIC=wireshark`` sums the IPv4
addresses as ``dissect_icmpv6`` does; DPKT and Scapy compute none there. Behind IPv6
and its extension headers nothing changes.

"""
from __future__ import annotations

import itertools
import unittest
import warnings
from unittest import mock

from tests.protocols.internet.test_icmpv6_checksum_declared_3945_unit import (DST4, DST6, ECHO,
                                                                              HOME, SRC4, SRC6, ah,
                                                                              ipv4, ipv6, pseudo4,
                                                                              pseudo6, summed)

#: Test tier (#1958): hand-built parse and make cases, no capture.
__tier__ = 'ALL'

MIMICS = (None, 'wireshark', 'dpkt', 'scapy')
#: A Type 2 Routing header to HOME, whose payload is ICMPv6 (RFC 6275 section 6.4).
ROUTE = bytes([58, 2, 2, 1]) + bytes(4) + HOME.packed


class NoPseudoHeaderTests(unittest.TestCase):
    """Each carrier on a parse, a rebuild and a construction, under every value."""

    def setUp(self) -> None:
        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.protocols.internet.ah.protocol import AH
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.utilities import config
        from pcapkit.utilities.warnings import ChecksumWarning

        self.Status, self.config, self.ICMPv6, self.ChecksumWarning = ChecksumStatus, config, ICMPv6, ChecksumWarning

        def ah4(echo: object) -> object:
            return IPv4.from_fields(src=SRC4, dst=DST4, protocol=51, payload=AH.from_fields(
                next=58, spi=0x1234, seq=1, icv=bytes(12), payload=echo))

        def route6(echo: object) -> object:
            return IPv6.from_fields(src=SRC6, dst=DST6, next=43, payload=IPv6_Route.from_fields(
                next=58, type=2, seg_left=1, data=bytes(4) + HOME.packed, payload=echo))

        #: Each carrier: its class, octets around a message, the pseudo-header, the
        #: offset of the message, whether it is IPv4, and its builder.
        self.carriers = {
            'ipv4': (IPv4, lambda m: ipv4(58, m), pseudo4(len(ECHO)), 20, True,
                     lambda echo: IPv4.from_fields(src=SRC4, dst=DST4, protocol=58, payload=echo)),
            'ipv4-ah': (IPv4, lambda m: ipv4(51, ah(m)), pseudo4(len(ECHO)), 44, True, ah4),
            'ipv6': (IPv6, lambda m: ipv6(58, m), pseudo6(DST6, len(ECHO)), 40, False,
                     lambda echo: IPv6.from_fields(src=SRC6, dst=DST6, next=58, payload=echo)),
            'ipv6-route': (IPv6, lambda m: ipv6(43, ROUTE + m), pseudo6(HOME, len(ECHO)), 64, False, route6),
        }

    def messages(self, prefix: bytes) -> 'dict[str, bytes]':
        """A good, a bad and a zero checksum, the good one summed behind ``prefix``."""
        good = summed(prefix)
        return {'good': good, 'bad': good[:2] + bytes(octet ^ 0x5A for octet in good[2:4]) + good[4:],
                'zero': ECHO}

    def test_parse_and_rebuild(self) -> None:
        for mimic, (name, (klass, wrap, prefix, _, over_ipv4, _)) in itertools.product(MIMICS,
                                                                                    self.carriers.items()):
            good = summed(prefix)[2:4]
            for kind, message in self.messages(prefix).items():
                octets = wrap(message)
                for verify in (True, False):
                    with self.subTest(mimic=mimic, carrier=name, kind=kind, verify=verify), \
                            mock.patch.object(self.config, 'MIMIC', mimic), \
                            mock.patch.object(self.config, 'CHECKSUM_VERIFY', verify), \
                            warnings.catch_warnings(record=True) as caught:
                        warnings.simplefilter('always')
                        top = klass(octets)
                        layer = top
                        while not isinstance(layer, self.ICMPv6):
                            layer = layer.payload
                        caught = [str(item.message) for item in caught
                                  if issubclass(item.category, self.ChecksumWarning)]
                        if not verify:
                            expected = (None, [])
                        elif over_ipv4 and mimic != 'wireshark':
                            expected = (self.Status.NO_PSEUDO_HEADER, [])
                        elif kind == 'good':
                            expected = (self.Status.VALID, [])
                        else:
                            expected = (self.Status.INVALID, [
                                f'ICMPv6: checksum {int.from_bytes(message[2:4], "big"):#06x} is wrong; '
                                f'{int.from_bytes(good, "big"):#06x} expected'])
                        self.assertEqual((layer.info.get('checksum_status'), caught), expected)
                        for compute in (True, False):
                            with mock.patch.object(self.config, 'CHECKSUM_COMPUTE', compute):
                                self.assertEqual(klass.from_data(top.info).data, octets)

    def test_construction(self) -> None:
        for mimic, (name, (_, _, prefix, start, over_ipv4, outer)) in itertools.product(MIMICS,
                                                                                      self.carriers.items()):
            messages = self.messages(prefix)
            for given, compute in itertools.product((None, *messages), (True, False)):
                checksum = None if given is None else messages[given][2:4]
                with self.subTest(mimic=mimic, carrier=name, given=given, compute=compute), \
                        mock.patch.object(self.config, 'MIMIC', mimic), \
                        mock.patch.object(self.config, 'CHECKSUM_COMPUTE', compute):
                    built = outer(self.ICMPv6.from_fields(type=128, body=ECHO[4:], checksum=checksum)).data
                    if checksum is None:
                        computed = compute and (not over_ipv4 or mimic == 'wireshark')
                        checksum = messages['good' if computed else 'zero'][2:4]
                    self.assertEqual(built[start:], ECHO[:2] + checksum + ECHO[4:])

    def test_wireshark_verifies_over_the_ipv4_pseudo_header(self) -> None:
        for name in ('ipv4', 'ipv4-ah'):
            klass, wrap, prefix = self.carriers[name][:3]
            good, bad, _ = self.messages(prefix).values()
            warning = (f'ICMPv6: checksum {int.from_bytes(bad[2:4], "big"):#06x} is wrong; '
                       f'{int.from_bytes(good[2:4], "big"):#06x} expected')
            for mimic, message, expected in ((None, good, (self.Status.NO_PSEUDO_HEADER, [])),
                                             ('wireshark', good, (self.Status.VALID, [])),
                                             ('wireshark', bad, (self.Status.INVALID, [warning]))):
                with self.subTest(carrier=name, mimic=mimic, message=message.hex()), \
                        mock.patch.object(self.config, 'MIMIC', mimic), \
                        mock.patch.object(self.config, 'CHECKSUM_VERIFY', True), \
                        warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    layer = klass(wrap(message)).payload
                    while not isinstance(layer, self.ICMPv6):
                        layer = layer.payload
                    self.assertEqual((layer.info.checksum_status, [
                        str(item.message) for item in caught if issubclass(item.category, self.ChecksumWarning)]),
                        expected)

    def test_wireshark_computes_over_the_ipv4_pseudo_header(self) -> None:
        for name in ('ipv4', 'ipv4-ah'):
            _, _, prefix, start, _, outer = self.carriers[name]
            for mimic, expected in ((None, ECHO), ('wireshark', summed(prefix))):
                with self.subTest(carrier=name, mimic=mimic), mock.patch.object(self.config, 'MIMIC', mimic), \
                        mock.patch.object(self.config, 'CHECKSUM_COMPUTE', True):
                    built = outer(self.ICMPv6.from_fields(type=128, body=ECHO[4:])).data
                    self.assertEqual(built[start:], expected)


if __name__ == '__main__':
    unittest.main()
