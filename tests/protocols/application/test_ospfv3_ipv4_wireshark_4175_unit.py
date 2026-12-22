# -*- coding: utf-8 -*-
"""OSPFv3 behind IPv4 follows tshark's IPv4-address sum under ``PCAPKIT_MIMIC=wireshark``.

GitHub issue #4175: RFC 5340 appendix A.3.1 defines OSPFv3's checksum over the IPv6
pseudo-header alone, so behind IPv4 a parse records ``NO_PSEUDO_HEADER`` and a
construction computes none. ``dissect_ospf`` puts the IPv4 addresses, the Packet
Length and 89 in an IPv6-style pseudo-header instead, which ``wireshark`` follows, as
ICMPv6 does (#4160); DPKT and Scapy verify none.

"""
from __future__ import annotations

import ipaddress
import itertools
import struct
import unittest
import warnings
from unittest import mock

#: Test tier (#1958): hand-built parse and make cases, no capture.
__tier__ = 'ALL'

MIMICS = (None, 'wireshark', 'dpkt', 'scapy')
SRC4, DST4 = '192.0.2.1', '224.0.0.5'


def tshark_sum(packet: bytes, length: int) -> bytes:
    """``dissect_ospf``'s checksum of ``packet`` to ``length`` behind IPv4: the addresses, then two words."""
    data = (ipaddress.IPv4Address(SRC4).packed + ipaddress.IPv4Address(DST4).packed
            + struct.pack('!II', length, 89) + packet[:12] + bytes(2) + packet[14:length])
    data += bytes(len(data) % 2)
    total = sum(struct.unpack(f'!{len(data) // 2}H', data))
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return struct.pack('!H', ~total & 0xFFFF)


class OSPFv3OverIPv4Tests(unittest.TestCase):
    """A parse, a rebuild and a construction behind IPv4, under every value."""

    def setUp(self) -> None:
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.protocols.application.ospfv3.protocol import OSPFv3
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.utilities import config
        from pcapkit.utilities.warnings import ChecksumWarning

        self.Status, self.config, self.OSPFv3, self.IPv4, self.ChecksumWarning = (
            ChecksumStatus, config, OSPFv3, IPv4, ChecksumWarning)
        self.proto = TransType.OSPFIGP

    def build(self, **fields: object) -> bytes:
        """An IPv4 packet carrying OSPFv3, its fields as ``fields`` give them."""
        layer = self.OSPFv3(router_id='192.0.2.1', area_id='0.0.0.1', payload=bytes(range(20)), **fields)
        return self.IPv4(src=SRC4, dst=DST4, protocol=self.proto, payload=layer).data

    def parse(self, octets: bytes, mimic: object, verify: bool) -> 'tuple[object, object, list[str]]':
        """``octets`` parsed: the layer, OSPFv3's status, and the checksum warnings."""
        with mock.patch.object(self.config, 'MIMIC', mimic), mock.patch.object(self.config, 'CHECKSUM_VERIFY', verify), \
                warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            top = self.IPv4(octets)
        self.assertIsInstance(top.payload, self.OSPFv3)
        return top, top.payload.info.get('checksum_status'), [
            str(item.message) for item in caught if issubclass(item.category, self.ChecksumWarning)]

    def test_parse_and_rebuild(self) -> None:
        with mock.patch.object(self.config, 'CHECKSUM_COMPUTE', False):
            bare = self.build()
        good = bare[:32] + tshark_sum(bare[20:], 36) + bare[34:]
        for mimic, verify, (kind, octets) in itertools.product(MIMICS, (True, False), (
                ('good', good), ('bad', good[:32] + bytes(o ^ 0x5A for o in good[32:34]) + good[34:]),
                ('zero', bare))):
            with self.subTest(mimic=mimic, verify=verify, kind=kind):
                top, status, caught = self.parse(octets, mimic, verify)
                if not verify:
                    expected = (None, [])
                elif mimic != 'wireshark':
                    expected = (self.Status.NO_PSEUDO_HEADER, [])
                elif kind == 'good':
                    expected = (self.Status.VALID, [])
                else:
                    # NOTE: A zero is verified too, a departure the ospfv3.rst wireshark row records.
                    expected = (self.Status.INVALID, [f'OSPFv3: checksum {int.from_bytes(octets[32:34], "big"):#06x} '
                                                      f'is wrong; {int.from_bytes(good[32:34], "big"):#06x} expected'])
                self.assertEqual((status, caught), expected)
                with mock.patch.object(self.config, 'MIMIC', mimic), warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    self.assertEqual(self.IPv4.from_data(top.info).data, octets)

    def test_construction(self) -> None:
        for mimic, compute, given in itertools.product(MIMICS, (True, False), (None, b'\x12\x34', bytes(2))):
            with self.subTest(mimic=mimic, compute=compute, given=given), \
                    mock.patch.object(self.config, 'MIMIC', mimic), \
                    mock.patch.object(self.config, 'CHECKSUM_COMPUTE', compute):
                data = self.build(checksum=given)
                if given is None:
                    given = tshark_sum(data[20:], 36) if compute and mimic == 'wireshark' else bytes(2)
                self.assertEqual(data[32:34], given)

    def test_wireshark_covers_the_packet_length(self) -> None:
        # NOTE: dissect_ospf covers a trailer too; the RFC covers what the Packet Length counts.
        with mock.patch.object(self.config, 'MIMIC', 'wireshark'):
            data = self.build(trailer=b'\xde\xad\xbe')
            self.assertEqual(data[32:34], tshark_sum(data[20:], 36))
            self.assertEqual(self.parse(data, 'wireshark', True)[1:], (self.Status.VALID, []))


if __name__ == '__main__':
    unittest.main()
