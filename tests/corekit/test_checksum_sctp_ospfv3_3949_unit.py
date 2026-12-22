# -*- coding: utf-8 -*-
"""SCTP's and OSPFv3's checksums, declared as ``__checksum__``.

GitHub issues #3949 and #3950 (item 4 of #3945) have SCTP verify and compute its
CRC32c (RFC 9260 section 6.8) and OSPFv3 its checksum over the IPv6
pseudo-header (RFC 5340 Appendix A.3.1), each under ``CHECKSUM_VERIFY`` and
``CHECKSUM_COMPUTE`` alike. The expected checksums come from a CRC and a sum
written out here, not from :mod:`pcapkit.corekit.checksum`. Each packet built,
corrupted or cut is parsed back and rebuilt to its own octets.

This module is unit-tier and reads no capture.

"""
from __future__ import annotations

import importlib
import ipaddress
import itertools
import struct
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from pcapkit.const.reg.transtype import TransType
from pcapkit.corekit.checksum.crc import verify_sctp
from pcapkit.corekit.checksum.internet import ChecksumStatus
from pcapkit.protocols.application.ospfv3.protocol import OSPFv3
from pcapkit.protocols.internet.ipv4.protocol import IPv4
from pcapkit.protocols.internet.ipv6.protocol import IPv6
from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo
from pcapkit.protocols.transport.sctp.protocol import SCTP
from pcapkit.utilities import config
from pcapkit.utilities.contextvars import frame_length, rebuilding
from pcapkit.utilities.warnings import ChecksumWarning

if TYPE_CHECKING:
    from typing import Any, Callable

SRC, DST = 'fe80::1', 'ff02::5'

#: A COOKIE ACK chunk and a DATA chunk carrying five octets (RFC 9260 sections 3.3.1, 3.3.12).
CHUNKS = [(11, {}), (0, {'data': b'abcde', 'ppid': 0})]


def crc32c(data: bytes) -> int:
    """The CRC32c of ``data``, bit by bit, reflected (RFC 9260 Appendix A)."""
    crc = 0xFFFFFFFF
    for octet in data:
        crc ^= octet
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF


def sctp_field(packet: bytes) -> bytes:
    """The Checksum of ``packet``, its field zeroed, least significant octet first."""
    return struct.pack('<I', crc32c(packet[:8] + bytes(4) + packet[12:]))


def ospfv3_field(packet: bytes, length: int) -> bytes:
    """The checksum of ``packet`` to ``length``, behind the IPv6 pseudo-header (RFC 8200 section 8.1)."""
    data = (ipaddress.IPv6Address(SRC).packed + ipaddress.IPv6Address(DST).packed
            + struct.pack('!I3xB', length, 89) + packet[:12] + bytes(2) + packet[14:length])
    data += bytes(len(data) % 2)
    total = sum(struct.unpack(f'!{len(data) // 2}H', data))
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return struct.pack('!H', ~total & 0xFFFF)


def parse(klass: type, data: bytes, *args: Any) -> tuple[Any, list[str]]:
    """``data`` parsed as ``klass``, under ``CHECKSUM_VERIFY``, with the checksum warnings."""
    with warnings.catch_warnings(record=True) as records, mock.patch.object(config, 'CHECKSUM_VERIFY', True):
        warnings.simplefilter('always')
        layer = klass(data, *args)
    return layer, [str(item.message) for item in records if issubclass(item.category, ChecksumWarning)]


def corrupt(data: bytes, offset: int, size: int) -> bytes:
    """``data`` with the ``size`` octets at ``offset`` flipped."""
    return data[:offset] + bytes(octet ^ 0x5A for octet in data[offset:offset + size]) + data[offset + size:]


class TestSCTP(unittest.TestCase):
    """SCTP verifies and computes its CRC32c under the two flags (#3949)."""

    def build(self, **kwargs: Any) -> bytes:
        return SCTP(srcport=5000, dstport=5001, vtag=0x11223344, chunks=CHUNKS, **kwargs).data

    def assert_rebuilds(self, klass: type, data: bytes, *args: Any) -> Any:
        layer, _ = parse(klass, data, *args)
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            self.assertEqual(klass.from_data(layer.info).data, data)
        return layer

    def test_computed_as_the_rfc_has_it(self) -> None:
        raw = self.build()
        self.assertEqual(raw[8:12], sctp_field(raw))
        self.assertEqual(crc32c(b'123456789'), 0xE3069283)

    def test_computed_over_the_trailer(self) -> None:
        raw = self.build(trailer=b'xyz')
        self.assertEqual(raw[8:12], sctp_field(raw))

    def test_compute_off_leaves_zeros_and_a_given_one_is_kept(self) -> None:
        with mock.patch.object(config, 'CHECKSUM_COMPUTE', False):
            self.assertEqual(self.build()[8:12], bytes(4))
        self.assertEqual(self.build(chksum=b'\x01\x02\x03\x04')[8:12], b'\x01\x02\x03\x04')
        self.assertEqual(self.build(chksum=bytes(4))[8:12], bytes(4))

    def test_valid(self) -> None:
        raw = self.build()
        layer, messages = parse(SCTP, raw)
        self.assertIs(layer.info.checksum_status, ChecksumStatus.VALID)
        self.assertEqual(messages, [])
        self.assert_rebuilds(SCTP, raw)

    def test_wrong_and_zero_warn(self) -> None:
        raw = self.build()
        for field in (corrupt(raw, 8, 4)[8:12], bytes(4)):
            with self.subTest(field=field.hex()):
                data = raw[:8] + field + raw[12:]
                layer, messages = parse(SCTP, data)
                self.assertIs(layer.info.checksum_status, ChecksumStatus.INVALID)
                self.assertEqual(messages, [f'SCTP: checksum {field.hex()} is wrong; {raw[8:12].hex()} expected'])
                self.assert_rebuilds(SCTP, data)

    def test_verify_off_records_nothing(self) -> None:
        with warnings.catch_warnings(record=True) as records:
            warnings.simplefilter('always')
            layer = SCTP(corrupt(self.build(), 8, 4))
        self.assertNotIn('checksum_status', layer.info)
        self.assertFalse([item for item in records if issubclass(item.category, ChecksumWarning)])

    def test_cut_at_every_octet_is_truncated(self) -> None:
        raw = self.build()
        for cut in range(len(raw)):
            with self.subTest(cut=cut):
                layer = self.assert_rebuilds(SCTP, raw[:cut], len(raw))
                self.assertIs(layer.info.checksum_status, ChecksumStatus.TRUNCATED)

    def test_ipv4_gives_the_length(self) -> None:
        packet = IPv4(src='192.0.2.1', dst='192.0.2.2', protocol=TransType.SCTP,
                      payload=SCTP(srcport=5000, dstport=5001, chunks=CHUNKS)).data
        for cut in range(20, len(packet) + 1):
            with self.subTest(cut=cut):
                layer = self.assert_rebuilds(IPv4, packet[:cut])
                # NOTE: A common header cut is no SCTP layer, as #3890 left it.
                if cut >= 32:
                    expected = ChecksumStatus.VALID if cut == len(packet) else ChecksumStatus.TRUNCATED
                    self.assertIs(layer.payload.info.checksum_status, expected)

    def test_a_cut_frame_covers_what_it_cut(self) -> None:
        # NOTE: Where no layer declares the packet's length, as behind an IPv4 Total Length
        # of 0, the octets the capture cut off its frame are the packet's too (#2689).
        raw = self.build()
        for cut in (0, 1, 4):
            with self.subTest(cut=cut):
                token = frame_length.set((len(raw), len(raw) + cut))
                try:
                    layer, messages = parse(SCTP, raw)
                finally:
                    frame_length.reset(token)
                status = ChecksumStatus.TRUNCATED if cut else ChecksumStatus.VALID
                self.assertEqual((layer.info.checksum_status, messages), (status, []))

    def test_verify_sctp_covers_what_a_frame_cut_off(self) -> None:
        # NOTE: Called directly, as a parse in a cut frame reads the cut its header records
        # before it verifies: the octets the capture cut off are covered too (#2689).
        raw = self.build()
        for cut, kwargs in itertools.product((0, 1, 4, 20), ({}, {'length': len(raw)})):
            with self.subTest(cut=cut, **kwargs):
                token = frame_length.set((len(raw), len(raw) + cut))
                try:
                    with warnings.catch_warnings(record=True) as records:
                        warnings.simplefilter('always')
                        status = verify_sctp('SCTP', raw, raw[8:12], **kwargs)
                finally:
                    frame_length.reset(token)
                self.assertEqual((status, records), (ChecksumStatus.TRUNCATED if cut else ChecksumStatus.VALID, []))

    def test_an_ip_fragment_is_not_verified(self) -> None:
        # NOTE: The checksum covers the whole packet, of which a first fragment holds a
        # part, so it reads as ICMP's does there (#2470); the packet whole is the control.
        sctp = SCTP(srcport=5000, dstport=5001, chunks=CHUNKS).data
        for label, payload, mf, status in (('first fragment', sctp[:24], True, ChecksumStatus.NO_PSEUDO_HEADER),
                                           ('whole', sctp, False, ChecksumStatus.VALID)):
            with self.subTest(packet=label):
                packet = IPv4(src='192.0.2.1', dst='192.0.2.2', protocol=TransType.SCTP, mf=mf,
                              payload=payload).data
                layer, messages = parse(IPv4, packet)
                self.assertEqual((layer.payload.info.checksum_status, messages), (status, []))
                with warnings.catch_warnings(record=True) as records, \
                        mock.patch.object(config, 'CHECKSUM_VERIFY', True):
                    warnings.simplefilter('always')
                    rebuilt = IPv4.from_data(layer.info)
                self.assertEqual((rebuilt.data, rebuilt.payload.info.checksum_status), (packet, status))
                self.assertFalse([item for item in records if issubclass(item.category, ChecksumWarning)])

    def test_short_of_the_common_header_is_truncated(self) -> None:
        raw = self.build()
        self.assertIs(verify_sctp('SCTP', raw[:11], raw[8:11], length=8), ChecksumStatus.TRUNCATED)

    def test_a_rebuild_warns_once(self) -> None:
        packet = IPv4(src='192.0.2.1', dst='192.0.2.2', protocol=TransType.SCTP,
                      payload=SCTP(srcport=5000, dstport=5001, chunks=CHUNKS)).data
        layer, messages = parse(IPv4, corrupt(packet, 28, 4))
        self.assertEqual(len(messages), 1)
        with warnings.catch_warnings(record=True) as records, mock.patch.object(config, 'CHECKSUM_VERIFY', True):
            warnings.simplefilter('always')
            IPv4.from_data(layer.info)
        self.assertEqual(len([item for item in records if issubclass(item.category, ChecksumWarning)]), 1)

    def test_rebuilding_does_not_warn(self) -> None:
        raw = self.build()
        token = rebuilding.set(True)
        try:
            with warnings.catch_warnings(record=True) as records:
                warnings.simplefilter('always')
                self.assertIs(verify_sctp('SCTP', raw, bytes(4)), ChecksumStatus.INVALID)
        finally:
            rebuilding.reset(token)
        self.assertEqual(records, [])

    def test_removed_names_are_gone(self) -> None:
        for name in ('checksum_valid', 'validate_checksum', 'calculate_checksum', 'crc32c'):
            with self.subTest(name=name):
                self.assertFalse(hasattr(SCTP, name))
        with self.assertRaises(ImportError):
            importlib.import_module('pcapkit.protocols.transport.sctp.const')


class TestOSPFv3(unittest.TestCase):
    """OSPFv3 verifies and computes its checksum over the IPv6 pseudo-header (#3950)."""

    def build(self, *, carrier: Callable[..., Any] = IPv6, **kwargs: Any) -> bytes:
        layer = OSPFv3(router_id='192.0.2.1', area_id='0.0.0.1', payload=bytes(range(20)), **kwargs)
        if carrier is IPv4:
            return IPv4(src='192.0.2.1', dst='224.0.0.5', protocol=TransType.OSPFIGP, payload=layer).data
        return IPv6(src=SRC, dst=DST, next=TransType.OSPFIGP, payload=layer).data

    def assert_rebuilds(self, klass: type, data: bytes) -> Any:
        layer, _ = parse(klass, data)
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            self.assertEqual(klass.from_data(layer.info).data, data)
        return layer

    def test_computed_as_the_rfc_has_it(self) -> None:
        packet = self.build()[40:]
        self.assertEqual(packet[12:14], ospfv3_field(packet, 36))

    def test_trailer_is_not_covered(self) -> None:
        packet = self.build(trailer=b'\xde\xad\xbe')[40:]
        self.assertEqual(packet[12:14], ospfv3_field(packet, 36))
        layer = self.assert_rebuilds(IPv6, self.build(trailer=b'\xde\xad\xbe'))
        self.assertIs(layer.payload.info.checksum_status, ChecksumStatus.VALID)

    def test_packet_length_is_what_is_covered(self) -> None:
        for length, expected in ((24, ChecksumStatus.VALID), (40, ChecksumStatus.TRUNCATED),
                                 (0, ChecksumStatus.VALID)):
            with self.subTest(length=length):
                data = self.build(packet_length=length)
                self.assertEqual(data[52:54], ospfv3_field(data[40:], max(length, 16)))
                layer = self.assert_rebuilds(IPv6, data)
                self.assertIs(layer.payload.info.checksum_status, expected)

    def test_made_over_a_pseudo_header_given(self) -> None:
        pseudo = IP_Pseudo.from_fields(src=SRC, dst=DST, protocol=TransType.OSPFIGP, upper_length=0)
        packet = OSPFv3(router_id='192.0.2.1', area_id='0.0.0.1', payload=bytes(range(20)), pseudo=pseudo).data
        self.assertEqual(packet[12:14], ospfv3_field(packet, 36))

    def test_compute_off_leaves_zeros_and_a_given_one_is_kept(self) -> None:
        with mock.patch.object(config, 'CHECKSUM_COMPUTE', False):
            self.assertEqual(self.build()[52:54], bytes(2))
        self.assertEqual(self.build(checksum=b'\x12\x34')[52:54], b'\x12\x34')
        self.assertEqual(self.build(checksum=bytes(2))[52:54], bytes(2))

    def test_valid(self) -> None:
        layer = self.assert_rebuilds(IPv6, self.build())
        self.assertIsInstance(layer.payload, OSPFv3)
        self.assertIs(layer.payload.info.checksum_status, ChecksumStatus.VALID)

    def test_wrong_and_zero_warn(self) -> None:
        data = self.build()
        for field in (corrupt(data, 52, 2)[52:54], bytes(2)):
            with self.subTest(field=field.hex()):
                wrong = data[:52] + field + data[54:]
                layer, messages = parse(IPv6, wrong)
                self.assertIs(layer.payload.info.checksum_status, ChecksumStatus.INVALID)
                self.assertEqual(messages, [f'OSPFv3: checksum {int.from_bytes(field, "big"):#06x} is wrong; '
                                            f'{int.from_bytes(data[52:54], "big"):#06x} expected'])
                self.assert_rebuilds(IPv6, wrong)

    def test_verify_off_and_bare_record_nothing(self) -> None:
        data = self.build()
        self.assertNotIn('checksum_status', IPv6(corrupt(data, 52, 2)).payload.info)
        layer, messages = parse(OSPFv3, data[40:])
        self.assertNotIn('checksum_status', layer.info)
        self.assertEqual(messages, [])

    def test_cut_at_every_octet_is_truncated(self) -> None:
        data = self.build()
        for cut in range(40, len(data)):
            with self.subTest(cut=cut):
                layer = self.assert_rebuilds(IPv6, data[:cut])
                self.assertIs(layer.payload.info.get('checksum_status', ChecksumStatus.TRUNCATED),
                              ChecksumStatus.TRUNCATED)

    def test_ipv4_gives_no_pseudo_header(self) -> None:
        # NOTE: Under wireshark, dissect_ospf's IPv4-address sum is followed instead (#4175).
        for mimic in (None, 'dpkt', 'scapy'):
            with self.subTest(mimic=mimic), mock.patch.object(config, 'MIMIC', mimic):
                data = self.build(carrier=IPv4)
                self.assertEqual(data[32:34], bytes(2))
                layer = self.assert_rebuilds(IPv4, data)
                self.assertIs(layer.payload.info.checksum_status, ChecksumStatus.NO_PSEUDO_HEADER)


if __name__ == '__main__':
    unittest.main()
