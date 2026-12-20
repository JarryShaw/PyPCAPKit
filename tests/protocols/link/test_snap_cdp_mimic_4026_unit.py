# -*- coding: utf-8 -*-
"""CDP follows DPKT and Scapy but on PPP, and SNAP reads OUI 00-00-F8 as tshark does (#4026).

DPKT 1.9.8's ``CDP`` and Scapy 2.8.0's ``CDPv2_HDR`` read CDP under SNAP alone, as
neither binds PPP's 0x0207, and build it whatever carries it. So under ``dpkt`` and
``scapy`` a packet read under SNAP or alone takes any version silently and verifies its
checksum as the engine computes it, Scapy padding an odd count as
``_CDPChecksum._check_len`` does; one PPP carries is read as unset; and a construction,
knowing no carrier, is built as the engine builds it. A checksum given, zeros too, is
kept, though DPKT computes zeros again, so that a rebuild gives the parsed octets back.
Under ``wireshark``, a PID under Cisco's OUI 00-00-F8 is an EtherType, as tshark 5.0.1's
``dissect_snap`` reads it. Every frame built here rebuilds byte for byte.

"""

from __future__ import annotations

import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import collect_protocol_warnings, mimic

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: A Software Version TLV of one octet, so that a packet holding it is an odd count.
TLV = b'\x00\x05\x00\x05'

#: The checksum of version 1, TTL 180 and ``TLV`` then each last octet, as Scapy 2.8.0's
#: ``CDPv2_HDR`` and DPKT 1.9.8's ``CDP`` build it, measured, and as tshark 5.0.1's
#: ``dissect_cdp`` verifies it.
BUILT = {
    0x05: {'scapy': 'fe3c', 'dpkt': 'f941', 'wireshark': 'fe3c'},
    0x7F: {'scapy': 'fdc2', 'dpkt': '7f41', 'wireshark': 'fdc2'},
    0x80: {'scapy': 'fdc1', 'dpkt': '7e41', 'wireshark': 'fec1'},
    0x81: {'scapy': 'fec0', 'dpkt': '7d41', 'wireshark': 'fec0'},
}

#: An IPv4 header of 20 octets, no payload.
IPV4 = bytes.fromhex('4500001400000000400600000a0000010a000002')


def packet(version: 'int', last: 'int', checksum: 'str') -> 'bytes':
    """A CDP packet of ``version``, TTL 180 and ``TLV`` ending ``last``, its checksum the hex ``checksum``."""
    return bytes((version, 180)) + bytes.fromhex(checksum) + TLV + bytes((last,))


def snap_frame(oui: 'int', pid: 'int', payload: 'bytes') -> 'bytes':
    """An Ethernet 802.3 frame of a UI LLC PDU to the SNAP LSAP, the SNAP header ``oui`` and ``pid``."""
    llc_snap = b'\xaa\xaa\x03' + oui.to_bytes(3, 'big') + pid.to_bytes(2, 'big')
    return (bytes.fromhex('01000ccccccc' '00000c123456')
            + (len(llc_snap) + len(payload)).to_bytes(2, 'big') + llc_snap + payload)


def ppp_frame(payload: 'bytes') -> 'bytes':
    """A PPP frame with its Address and Control fields, protocol 0x0207."""
    return b'\xff\x03\x02\x07' + payload


def verifying() -> 'mock._patch':
    """Turn ``PCAPKIT_CHECKSUM_VERIFY`` on."""
    from pcapkit.utilities import config
    return mock.patch.object(config, 'CHECKSUM_VERIFY', True)


def rebuilds(case: 'unittest.TestCase', layer: 'Any', data: 'bytes') -> 'None':
    """Each layer from ``layer`` down rebuilds its own octets, and its parsed values."""
    offset = 0
    while type(layer).__name__ not in ('NoPayload', 'Raw'):
        with case.subTest(layer=type(layer).__name__), warnings.catch_warnings():
            warnings.simplefilter('ignore')
            rebuilt = type(layer).from_data(layer.info)
            case.assertEqual(rebuilt.data, data[offset:])
            case.assertEqual(rebuilt.info, layer.info)
        offset += layer.length
        layer = layer.payload


class CDPMimicTests(unittest.TestCase):
    """CDP under ``dpkt`` and ``scapy``: the engine's class, but on PPP."""

    def test_a_construction_computes_the_checksum_as_each_engine_builds_it(self) -> 'None':
        """An odd count is padded as the engine pads it, the carrier unknown; unset, as RFC 1071 and DPKT do."""
        from pcapkit.protocols.application.cdp import CDP

        for last, sums in BUILT.items():
            for value, expected in (*sums.items(), (None, sums['dpkt'])):
                with self.subTest(last=hex(last), mimic=value), mimic(value):
                    built = CDP.from_fields(version=1, ttl=180, tlvs=[(5, bytes((last,)))])
                    self.assertEqual(bytes(built), packet(1, last, expected))
                    self.assertEqual(CDP(bytes(built)).info, built.info)
        # NOTE: An even count no engine pads: f8c0 from both, measured with TLV 5 of 0x05 0x80.
        for value in (None, 'wireshark', 'dpkt', 'scapy'):
            with self.subTest(octets=10, mimic=value), mimic(value):
                built = CDP.from_fields(version=1, ttl=180, tlvs=[(5, b'\x05\x80')])
                self.assertEqual(bytes(built), b'\x01\xb4\xf8\xc0\x00\x05\x00\x06\x05\x80')

    def test_a_packet_read_alone_reads_silently(self) -> 'None':
        """A packet read alone takes any version silently, and verifies its checksum as the engine builds it."""
        from pcapkit.corekit.checksum import ChecksumStatus
        from pcapkit.protocols.application.cdp import CDP

        for value in ('dpkt', 'scapy'):
            octets = packet(2, 0x80, {'dpkt': '7d41', 'scapy': 'fcc1'}[value])
            with self.subTest(mimic=value), mimic(value), verifying():
                with collect_protocol_warnings() as caught:
                    info = CDP(octets).info
                self.assertEqual(caught, [])
                self.assertEqual(info.version, 2)
                self.assertIs(info.checksum_status, ChecksumStatus.VALID)
                self.assertEqual(bytes(CDP.from_data(info)), octets)

    def test_under_snap_any_version_reads_and_builds_silently(self) -> 'None':
        """Under SNAP, version 2 reads silently and its engine-built checksum verifies; built, it carries the same."""
        from pcapkit.corekit.checksum import ChecksumStatus
        from pcapkit.protocols.application.cdp import CDP
        from pcapkit.protocols.link.ethernet import Ethernet
        from pcapkit.protocols.link.snap import SNAP

        for value in ('dpkt', 'scapy'):
            with self.subTest(mimic=value), mimic(value), verifying():
                with collect_protocol_warnings() as caught:
                    cdp = CDP.from_fields(version=2, ttl=180, tlvs=[(5, b'\x80')])
                    snap = SNAP.from_fields(oui=0x00000C, pid=0x2000, payload=cdp)
                self.assertEqual(caught, [])
                self.assertEqual(bytes(cdp), packet(2, 0x80, {'dpkt': '7d41', 'scapy': 'fcc1'}[value]))
                self.assertEqual(snap.data, b'\x00\x00\x0c\x20\x00' + bytes(cdp))
                data = snap_frame(0x00000C, 0x2000, bytes(cdp))
                with collect_protocol_warnings() as caught:
                    frame = Ethernet(data, len(data))
                self.assertEqual(caught, [])
                self.assertEqual(str(frame.protochain), 'Ethernet:LLC:SNAP:CDP')
                self.assertIs(frame.payload.payload.payload.info.checksum_status, ChecksumStatus.VALID)
                rebuilds(self, frame, data)

    def test_a_packet_ppp_carries_reads_as_unset(self) -> 'None':
        """On PPP, where neither engine reads CDP, version 2 warns and the checksum verifies as RFC 1071's."""
        from pcapkit.corekit.checksum import ChecksumStatus
        from pcapkit.protocols.application.cdp import CDP
        from pcapkit.protocols.link.ppp import PPP

        rfc_1071, scapy = packet(2, 0x80, '7d41'), packet(2, 0x80, 'fcc1')
        for value in ('dpkt', 'scapy'):
            with self.subTest(mimic=value), mimic(value), verifying():
                with collect_protocol_warnings() as caught:
                    status = PPP(ppp_frame(rfc_1071)).payload.info.checksum_status
                self.assertEqual(caught, ['CDP: version 2 is not 1'])
                self.assertIs(status, ChecksumStatus.VALID)
                with collect_protocol_warnings() as caught:
                    status = PPP(ppp_frame(scapy)).payload.info.checksum_status
                self.assertEqual(caught, ['CDP: version 2 is not 1', 'CDP: checksum 0xfcc1 is wrong; 0x7d41 expected'])
                self.assertIs(status, ChecksumStatus.INVALID)
            with self.subTest(mimic=value, rebuild=True), mimic(value), collect_protocol_warnings():
                for octets in (rfc_1071, scapy):
                    rebuilds(self, PPP(ppp_frame(octets)), ppp_frame(octets))
        # NOTE: Rebuilt alone, a packet knows no carrier, so Scapy's padding verifies its checksum.
        with self.subTest(mimic='scapy', alone=True), mimic('scapy'), verifying(), collect_protocol_warnings():
            for octets, status in ((rfc_1071, ChecksumStatus.INVALID), (scapy, ChecksumStatus.VALID)):
                rebuilt = CDP.from_data(PPP(ppp_frame(octets)).payload.info)
                self.assertEqual((rebuilt.data, rebuilt.info.checksum_status), (octets, status))

    def test_wireshark_reads_a_packet_ppp_carries_as_tshark_does(self) -> 'None':
        """Under ``wireshark``, version 2 on PPP reads silently, an odd count padded as Cisco pads it."""
        from pcapkit.corekit.checksum import ChecksumStatus
        from pcapkit.protocols.link.ppp import PPP

        # NOTE: tshark 5.0.1 verifies both, and RFC 1071 has 7e41 and 7d41.
        for last, checksum in ((0x7F, 'fcc2'), (0x80, 'fdc1')):
            data = ppp_frame(packet(2, last, checksum))
            with self.subTest(last=hex(last)), mimic('wireshark'), verifying():
                with collect_protocol_warnings() as caught:
                    frame = PPP(data)
                self.assertEqual(caught, [])
                self.assertIs(frame.payload.info.checksum_status, ChecksumStatus.VALID)
                rebuilds(self, frame, data)

    def test_an_engine_built_packet_ppp_reads_back_is_flagged_and_rebuilds_byte_exact(self) -> 'None':
        """Built carrier-blind, as the engines build it, a packet PPP carries is flagged as unset flags it."""
        from pcapkit.protocols.application.cdp import CDP
        from pcapkit.protocols.link.ppp import PPP

        for value in ('dpkt', 'scapy'):
            flagged = ['CDP: version 2 is not 1']
            if value == 'scapy':
                flagged.append('CDP: checksum 0xfcc1 is wrong; 0x7d41 expected')
            with self.subTest(mimic=value), mimic(value), verifying():
                with collect_protocol_warnings() as caught:
                    cdp = CDP.from_fields(version=2, ttl=180, tlvs=[(5, b'\x80')])
                self.assertEqual(caught, [])
                with collect_protocol_warnings() as caught:
                    built = PPP.from_fields(protocol=0x0207, payload=cdp)
                self.assertEqual(caught, flagged)
                data = bytes(built)
                self.assertEqual(data, ppp_frame(bytes(cdp)))
                with collect_protocol_warnings() as caught:
                    parsed = PPP(data)
                self.assertEqual(caught, flagged)
                with collect_protocol_warnings() as caught:
                    rebuilt = PPP.from_data(parsed.info)
                self.assertEqual(caught, flagged)
                self.assertEqual((rebuilt.data, rebuilt.info), (data, parsed.info))
            with self.subTest(mimic=value, rebuild=True), mimic(value), collect_protocol_warnings():
                rebuilds(self, PPP(data), data)

    def test_a_given_checksum_is_kept_zeros_too(self) -> 'None':
        """A checksum given is built as given, zeros too, and a parsed zero one rebuilds, though DPKT computes it."""
        from pcapkit.protocols.application.cdp import CDP
        from pcapkit.protocols.link.ethernet import Ethernet

        zeros = packet(1, 0x05, '0000')
        data = snap_frame(0x00000C, 0x2000, zeros)
        for value in (None, 'wireshark', 'dpkt', 'scapy'):
            with self.subTest(mimic=value), mimic(value):
                self.assertEqual(bytes(CDP.from_fields(version=1, ttl=180, checksum=b'\x00\x00',
                                                       tlvs=[(5, b'\x05')])), zeros)
                rebuilds(self, Ethernet(data, len(data)), data)


class SNAPMimicTests(unittest.TestCase):
    """SNAP under ``wireshark``: Cisco's OUI 00-00-F8 carries an EtherType."""

    def test_wireshark_reads_a_pid_under_00_00_f8_as_an_ethertype(self) -> 'None':
        """As under 00-00-00; the other values read Raw, as SNAP.__pid__ holds no entry under it."""
        from pcapkit.const.reg.ethertype import EtherType
        from pcapkit.protocols.link.ethernet import Ethernet
        from pcapkit.protocols.link.snap import SNAP

        data = snap_frame(0x0000F8, 0x0800, IPV4)
        for value, chain in (('wireshark', 'IPv4'), (None, 'Raw'), ('dpkt', 'Raw'), ('scapy', 'Raw')):
            with self.subTest(mimic=value), mimic(value):
                frame = Ethernet(data, len(data))
                self.assertEqual(str(frame.protochain), f'Ethernet:LLC:SNAP:{chain}')
                pid = frame.payload.payload.info.pid
                self.assertEqual((pid, isinstance(pid, EtherType)), (0x0800, value == 'wireshark'))
                made = SNAP.from_fields(oui=0x0000F8, pid=0x0800, payload=IPV4)
                self.assertEqual((made.data, str(made.protochain)), (data[17:], f'SNAP:{chain}'))
                rebuilds(self, frame, data)

    def test_under_wireshark_00_00_f8_takes_no_pid_entry(self) -> 'None':
        """An entry registered under 00-00-F8 is read unset alone; under ``wireshark`` the PID is an EtherType."""
        from pcapkit.foundation.registry import register_snap_pid
        from pcapkit.protocols.application.cdp import CDP
        from pcapkit.protocols.internet.ipv4 import IPv4
        from pcapkit.protocols.link.snap import SNAP

        with mock.patch.dict(SNAP.__pid__), warnings.catch_warnings():
            warnings.simplefilter('ignore')
            register_snap_pid(0x0800, CDP, oui=0x0000F8)
            for value, klass in (('wireshark', IPv4), (None, CDP)):
                with self.subTest(mimic=value), mimic(value):
                    self.assertIs(type(SNAP(b'\x00\x00\xf8\x08\x00' + IPV4).payload), klass)


if __name__ == '__main__':
    unittest.main()
