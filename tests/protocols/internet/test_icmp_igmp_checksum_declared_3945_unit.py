# -*- coding: utf-8 -*-
"""ICMPv4, the ICMP Extension Structure and IGMP check their checksums through ``__checksum__``.

GitHub issue #3945 (item 4) moves the four sites onto
:class:`~pcapkit.corekit.checksum.spec.Checksum`, with no change in behaviour. Each
checksum covers its message or structure alone, with no pseudo-header: ICMPv4's
(:rfc:`792`), the extension's (:rfc:`4884#section-7`), and every IGMP version's
(:rfc:`2236#section-2.3`, :rfc:`3376#section-4.1.2`). This module pins the
declarations under each flag, over a cut, an IP fragment, an FMIPv4 message and the
extension's zero checksum.

"""
from __future__ import annotations

import contextlib
import dataclasses
import io
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import collect_warnings, mimic
from tests.foundation import _roundtrip as wire

if TYPE_CHECKING:
    from typing import Any, Iterator

#: Test tier (#1958): hand-built parse and make cases, no capture.
__tier__ = 'ALL'

GROUP = bytes([224, 1, 1, 1])
SOURCE = bytes([10, 0, 0, 1])
#: An IPv4 header and the first eight octets of its payload, zero-padded to the 128
#: octets an extension follows (RFC 4884 section 4.1).
QUOTED = bytes.fromhex('4500001c00010000401100000a0000010a000002' '3039003500080000')
#: An MPLS Label Stack Object of one entry: label 16, S set, TTL 1 (RFC 4950 section 5).
MPLS = bytes.fromhex('0008' '0101' '00010101')


def fix(message: bytes, offset: int = 2) -> bytes:
    """``message`` with the checksum at ``offset`` computed over it."""
    zeroed = message[:offset] + bytes(2) + message[offset + 2:]
    return zeroed[:offset] + wire.checksum(zeroed).to_bytes(2, 'big') + zeroed[offset + 2:]


def spoil(message: bytes, offset: int = 2) -> bytes:
    """``message`` with the checksum at ``offset`` wrong."""
    return message[:offset] + bytes(octet ^ 0x5A for octet in message[offset:offset + 2]) + message[offset + 2:]


def ipv4(payload: bytes, protocol: int, *, fragment: bool = False) -> bytes:
    """An IPv4 packet carrying ``payload``, as the first fragment of its datagram where ``fragment``."""
    header = (bytes.fromhex('4500') + (20 + len(payload)).to_bytes(2, 'big') + bytes.fromhex('0001')
              + (b'\x20\x00' if fragment else bytes(2)) + bytes([64, protocol]) + bytes(2) + SOURCE
              + bytes([10, 0, 0, 2]))
    return fix(header, 10) + payload


#: An Echo Request, a Time Exceeded carrying an extension, and an FMIPv4 HI message whose
#: Reserved bits are set (RFC 4988 section 5.5), its checksum over them as 0.
ECHO = fix(bytes.fromhex('0800' '0000' '1234' '0001') + b'abcdefgh')
EXTENSION = fix(bytes.fromhex('2000' '0000') + MPLS)
TIME_EXCEEDED = fix(bytes.fromhex('0b00' '0000' '00200000') + QUOTED + bytes(100) + EXTENSION)
HI = bytes.fromhex('2900' '0000' '08' '95' '0001' '1401020a0b0c0d0e' '150101000a000001')
HI = HI[:2] + wire.checksum(HI[:5] + b'\x80' + HI[6:]).to_bytes(2, 'big') + HI[4:]

#: An IGMPv1 Report, an IGMPv2 Report, an IGMPv3 Query of one source and an IGMPv3
#: Report of one record of one source.
IGMP_MESSAGES = {
    'IGMPv1': fix(bytes.fromhex('12000000') + GROUP),
    'IGMPv2': fix(bytes.fromhex('16000000') + GROUP),
    'IGMPv3 Query': fix(bytes.fromhex('11640000') + GROUP + bytes.fromhex('027d0001') + SOURCE),
    'IGMPv3 Report': fix(bytes.fromhex('22000000' '00000001' '01000001') + GROUP + SOURCE),
}


class DeclaredChecksumTests(unittest.TestCase):
    """Each declaration is what ``read()`` and ``make()`` read, under each flag."""

    def setUp(self) -> None:
        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.corekit.checksum.spec import INTERNET, MESSAGE, Checksum
        from pcapkit.protocols.internet.icmp import protocol as icmp
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.igmp.protocol import IGMP
        from pcapkit.protocols.internet.igmpv1.protocol import IGMPv1
        from pcapkit.protocols.internet.igmpv2.protocol import IGMPv2
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.utilities import config

        self.Status, self.Checksum, self.INTERNET, self.MESSAGE = ChecksumStatus, Checksum, INTERNET, MESSAGE
        self.icmp, self.ICMPv4, self.ICMPv6, self.IPv4, self.config = icmp, ICMPv4, ICMPv6, IPv4, config
        self.IGMP, self.IGMPv1, self.IGMPv2, self.IGMPv3 = IGMP, IGMPv1, IGMPv2, IGMPv3

    @contextlib.contextmanager
    def flags(self, verify: bool = True, compute: bool = True) -> Iterator[None]:
        with mock.patch.object(self.config, 'CHECKSUM_VERIFY', verify), \
                mock.patch.object(self.config, 'CHECKSUM_COMPUTE', compute):
            yield

    def parse(self, klass: type, octets: bytes) -> Any:
        return klass(io.BytesIO(octets), len(octets))

    def test_each_declares_its_checksum(self) -> None:
        for owner, spec, algorithm in ((self.ICMPv4, vars(self.ICMPv4).get('__checksum__'), self.MESSAGE),
                                       (self.IGMP, vars(self.IGMP).get('__checksum__'), self.MESSAGE),
                                       (self.icmp, self.icmp._EXTENSION_CHECKSUM, self.INTERNET)):
            with self.subTest(owner.__name__):
                self.assertIsInstance(spec, self.Checksum)
                self.assertEqual((spec.field, spec.algorithm, spec.pseudo, spec.absent, spec.offload),
                                 ('checksum', algorithm, False, False, ()))
        for klass in (self.IGMPv1, self.IGMPv2, self.IGMPv3):
            self.assertIs(klass.__checksum__, self.IGMP.__checksum__)

    def test_read_and_make_read_the_declaration(self) -> None:
        # NOTE: A declaration whose hooks give no verdict and compute nothing shows where it is read.
        def stub(spec: Any) -> Any:
            return dataclasses.replace(spec, read=lambda *args: self.Status.NOT_COMPUTED, make=lambda *args: None)

        cases = (
            (self.ICMPv4, ECHO, lambda: self.ICMPv4.from_fields(type=8, body={'id': 1, 'seq': 1}).data),
            (self.IGMP, IGMP_MESSAGES['IGMPv2'],
             lambda: self.IGMP.from_fields(version=2, type=0x11, max_resp_time=100, group='224.1.1.1').data),
            (self.IGMP, IGMP_MESSAGES['IGMPv3 Report'],
             lambda: self.IGMP.from_fields(version=3, type=0x22, records=[]).data),
        )
        for owner, octets, make in cases:
            with self.subTest(octets.hex()):
                with mock.patch.object(owner, '__checksum__', stub(owner.__checksum__)), self.flags():
                    status = self.parse(owner, octets).info.get('checksum_status')
                    built = make()
                self.assertIs(status, self.Status.NOT_COMPUTED)
                self.assertEqual(built[2:4], bytes(2))
        with mock.patch.object(self.icmp, '_EXTENSION_CHECKSUM', stub(self.icmp._EXTENSION_CHECKSUM)), self.flags():
            info = self.parse(self.ICMPv4, TIME_EXCEEDED).info
            built = self.ICMPv4.from_fields(type=11, code=0, body={'data': QUOTED, 'extension': {
                'objects': [{'class_num': 1, 'entries': [{'label': 16, 's': True, 'ttl': 1}]}]}}).data
        self.assertIs(info.extension.get('checksum_status'), self.Status.NOT_COMPUTED)
        self.assertEqual(built[-12:], bytes.fromhex('2000' '0000') + MPLS)

    def test_each_flag(self) -> None:
        cases = [('ICMPv4', self.ICMPv4, ECHO), *(
            (name, self.IGMP, octets) for name, octets in IGMP_MESSAGES.items())]
        for name, klass, octets in cases:
            for verify in (False, True):
                with self.subTest(name, verify=verify), self.flags(verify=verify):
                    with collect_warnings() as good:
                        info = self.parse(klass, octets).info
                    with collect_warnings() as caught:
                        wrong = self.parse(klass, spoil(octets)).info
                    alias = 'IGMP' if name.startswith('IGMPv3') else name
                    self.assertEqual(good, [])
                    if verify:
                        self.assertIs(info.get('checksum_status'), self.Status.VALID)
                        self.assertIs(wrong.get('checksum_status'), self.Status.INVALID)
                        self.assertEqual(len(caught), 1)
                        self.assertTrue(caught[0].startswith(f'{alias}v' if alias == 'IGMP' else f'{alias}: '),
                                        caught)
                    else:
                        self.assertNotIn('checksum_status', info)
                        self.assertEqual(caught, [])
            for compute in (False, True):
                with self.subTest(name, compute=compute), self.flags(compute=compute):
                    info = self.parse(klass, octets).info
                    made = type(self.parse(klass, octets)).from_data(info, checksum=None).data
                    given = type(self.parse(klass, octets)).from_data(info, checksum=b'\x12\x34').data
                self.assertEqual(made, octets if compute else octets[:2] + bytes(2) + octets[4:])
                self.assertEqual(given, octets[:2] + b'\x12\x34' + octets[4:])

    def test_the_extension_under_each_flag(self) -> None:
        objects = [{'class_num': 1, 'entries': [{'label': 16, 's': True, 'ttl': 1}]}]
        for verify in (False, True):
            with self.subTest(verify=verify), self.flags(verify=verify):
                with collect_warnings() as caught:
                    infos = [self.parse(self.ICMPv4, packet).info.extension for packet in (
                        TIME_EXCEEDED, fix(TIME_EXCEEDED[:-12] + spoil(EXTENSION)),
                        fix(TIME_EXCEEDED[:-12] + EXTENSION[:2] + bytes(2) + EXTENSION[4:]))]
                if verify:
                    self.assertEqual([info.get('checksum_status') for info in infos],
                                     [self.Status.VALID, self.Status.INVALID, self.Status.NOT_COMPUTED])
                    self.assertEqual(caught, ['ICMPv4 extension: checksum 0x87ae is wrong; 0xddf4 expected'])
                else:
                    self.assertEqual([info.get('checksum_status') for info in infos], [None] * 3)
                    self.assertEqual(caught, [])
        for compute in (False, True):
            with self.subTest(compute=compute), self.flags(compute=compute):
                made = self.ICMPv4.from_fields(type=11, code=0, checksum=b'\x00\x00', body={
                    'data': QUOTED, 'extension': {'objects': objects}}).data
                given = self.ICMPv4.from_fields(type=11, code=0, checksum=b'\x00\x00', body={
                    'data': QUOTED, 'extension': {'checksum': b'\x12\x34', 'objects': objects}}).data
            self.assertEqual(made[-12:], (EXTENSION if compute else EXTENSION[:2] + bytes(2) + EXTENSION[4:]))
            self.assertEqual(given[-12:], EXTENSION[:2] + b'\x12\x34' + EXTENSION[4:])

    def test_the_extension_sends_a_computed_zero_as_zero(self) -> None:
        # NOTE: The structure sums to all ones with its checksum zero, so the checksum is zero, which RFC 4884
        # section 7 reads as none sent; nothing there has it sent as all ones, as UDP's is.
        objects = [{'class_num': 1, 'c_type': 1, 'entries': [{'label': 0xDEF60, 's': False, 'ttl': 0}]}]
        with self.flags():
            made = self.ICMPv4.from_fields(type=11, code=0, body={'data': QUOTED, 'extension': {
                'objects': objects}}).data
            info = self.parse(self.ICMPv4, made).info
        self.assertEqual(made[-12:], bytes.fromhex('2000' '0000' '0008' '0101' 'def60000'))
        self.assertIs(info.extension.get('checksum_status'), self.Status.NOT_COMPUTED)
        self.assertIs(info.get('checksum_status'), self.Status.VALID)

    def test_icmpv6_shares_the_extension(self) -> None:
        packet = bytes.fromhex('0100' '0000' '10000000') + QUOTED + bytes(100) + spoil(EXTENSION)
        with self.flags(), collect_warnings() as caught:
            info = self.parse(self.ICMPv6, packet).info
        self.assertIs(info.extension.get('checksum_status'), self.Status.INVALID)
        self.assertIn('ICMPv6 extension: checksum 0x87ae is wrong; 0xddf4 expected', caught)

    def test_a_fragment_is_not_verified(self) -> None:
        for name, protocol, octets in (('ICMPv4', 1, ECHO), *(
                (name, 2, octets) for name, octets in IGMP_MESSAGES.items())):
            for packet in (octets, spoil(octets)):
                with self.subTest(name, packet=packet.hex()), self.flags(), collect_warnings() as caught:
                    ip = self.parse(self.IPv4, ipv4(packet, protocol, fragment=True))
                    whole = self.parse(self.IPv4, ipv4(packet, protocol))
                self.assertIs(ip.payload.info.get('checksum_status'), self.Status.NO_PSEUDO_HEADER)
                self.assertIs(whole.payload.info.get('checksum_status'),
                              self.Status.VALID if packet == octets else self.Status.INVALID)
                self.assertEqual(len(caught), int(packet != octets))

    def test_a_cut_header_reads_truncated_at_every_octet(self) -> None:
        from pcapkit.corekit.schema.short_read import cut_at
        from pcapkit.utilities.exceptions import ProtocolError

        cases = [('ICMPv4', self.ICMPv4, ECHO), *((name, self.IGMP, octets) for name, octets in IGMP_MESSAGES.items())]
        for name, klass, octets in cases:
            cuts = 0
            for end in range(1, len(octets)):
                with self.subTest(name, end=end), self.flags():
                    layer = None
                    with collect_warnings() as caught, contextlib.suppress(ProtocolError):
                        layer = self.parse(klass, octets[:end])
                    if layer is not None and cut_at(layer.__header__) is not None:
                        cuts += 1
                        self.assertIs(layer.info.get('checksum_status'), self.Status.TRUNCATED)
                        self.assertFalse([message for message in caught if 'checksum' in message], caught)
            self.assertTrue(cuts, name)

    def test_the_frame_cut_is_covered(self) -> None:
        from pcapkit.utilities.contextvars import frame_length

        for name, klass, octets in (('ICMPv4', self.ICMPv4, ECHO), ('IGMPv1', self.IGMP, IGMP_MESSAGES['IGMPv1'])):
            token = frame_length.set((len(octets), len(octets) + 4))
            try:
                with self.subTest(name), self.flags():
                    status = self.parse(klass, octets).info.get('checksum_status')
            finally:
                frame_length.reset(token)
            self.assertIs(status, self.Status.TRUNCATED)

    def test_an_fmipv4_message_sums_its_reserved_bits_as_zero(self) -> None:
        # NOTE: RFC 4988 section 5.5 sets the Reserved bits to 0 for the checksum; each engine sums them as sent.
        for value, status in ((None, self.Status.VALID), ('wireshark', self.Status.INVALID),
                              ('dpkt', self.Status.INVALID), ('scapy', self.Status.INVALID)):
            with self.subTest(value), self.flags(), mimic(value), collect_warnings():
                info = self.parse(self.ICMPv4, HI).info
                made = self.ICMPv4.from_data(info, checksum=None).data
            self.assertIs(info.get('checksum_status'), status)
            self.assertEqual(made, HI if value is None else fix(HI))


if __name__ == '__main__':
    unittest.main()
