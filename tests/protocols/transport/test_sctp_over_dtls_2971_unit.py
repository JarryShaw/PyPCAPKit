# -*- coding: utf-8 -*-
"""SCTP dispatches the over-DTLS payload protocol identifiers to DTLS (GitHub issue #2971).

RFC 6083, section 4.1, carries one DTLS record per SCTP user message, and section 4.3
has an application over DTLS/SCTP use a PPID of its own. IANA registers 47, Diameter
(RFC 6733, section 2.1.1), and 66 to 69, NGAP, XnAP, F1AP and E1AP. PPID 66 was
registered to NGAP, whose decoder failed on a DTLS record, and the others to nothing,
so every one of them read as ``Raw``.

The cases build DTLS 1.2 records (RFC 6347, section 4.1) into DATA chunks (RFC 9260,
section 3.3.1): a handshake record decodes, a protected one keeps its content as
ciphertext with no NGAP claimed, and a record fragmented across DATA chunks decodes
once reassembled.

Every case builds its own octets, so this belongs to the unit tier.

"""
from __future__ import annotations

import io
import struct
import unittest
import warnings
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a per-protocol dispatch table.
__tier__ = 'LATEST'

#: The PPIDs IANA registers for a protocol over DTLS over SCTP.
OVER_DTLS = (47, 66, 67, 68, 69)

#: A DTLS ``ClientHello`` body (RFC 6347, section 4.2.1): version 0xFEFD, a random,
#: no session ID, a 4-octet cookie, TLS_AES_128_GCM_SHA256, the null compression
#: method, and no extensions.
CLIENT_HELLO = (b'\xfe\xfd' + bytes(range(32)) + b'\x00' + b'\x04\xab\xcd\xef\x01'
                + b'\x00\x02\x13\x01' + b'\x01\x00' + b'\x00\x00')
#: The ``ClientHello`` as a handshake message: type 1, message_seq 0, unfragmented.
HANDSHAKE = (b'\x01' + len(CLIENT_HELLO).to_bytes(3, 'big') + b'\x00\x00' + bytes(3)
             + len(CLIENT_HELLO).to_bytes(3, 'big') + CLIENT_HELLO)
#: A cleartext ``handshake`` record carrying it, epoch 0, sequence number 0.
HANDSHAKE_RECORD = b'\x16\xfe\xfd' + bytes(8) + len(HANDSHAKE).to_bytes(2, 'big') + HANDSHAKE
#: The protected PDU of an ``application_data`` record, opaque without its keys.
CIPHERTEXT = bytes(range(0x40, 0x58))
#: An ``application_data`` record of epoch 1, sequence number 7, carrying it.
APPLICATION_RECORD = (b'\x17\xfe\xfd\x00\x01' + (7).to_bytes(6, 'big')
                      + len(CIPHERTEXT).to_bytes(2, 'big') + CIPHERTEXT)


def _flags(*, B: bool = True, E: bool = True) -> int:
    """The ``B`` and ``E`` bits of a DATA chunk's flags."""
    return (B << 1) | E


def _data(tsn: int, payload: bytes, *, ppid: int, **bits: bool) -> bytes:
    """A DATA chunk on stream 0, SSN 0, padded: the handshake's stream (RFC 6083, section 4.4)."""
    chunk = struct.pack('!BBHIHHI', 0, _flags(**bits), 16 + len(payload), tsn, 0, 0, ppid) + payload
    return chunk + bytes(-len(chunk) % 4)


def _packet(*chunks: bytes) -> 'Any':
    """Parse an SCTP packet, ports 3868 to 38412 with a zero checksum, of ``chunks``."""
    from pcapkit.protocols.transport.sctp.protocol import SCTP

    octets = struct.pack('!HHII', 3868, 38412, 0x1234ABCD, 0) + b''.join(chunks)
    return SCTP(io.BytesIO(octets), len(octets)), octets


class SCTPOverDTLSTests(unittest.TestCase):
    """Each over-DTLS PPID reads its user message as a DTLS record."""

    def assertNoNGAP(self, packet: 'Any') -> None:
        """No layer of ``packet`` is NGAP."""
        from pcapkit.protocols.application.ngap.protocol import NGAP

        self.assertNotIn(NGAP, packet.protochain.protocols)

    def test_the_registry_binds_dtls_and_keeps_ngap_on_60(self) -> None:
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        for ppid, target in ((60, ('pcapkit.protocols.application.ngap.protocol', 'NGAP')),
                             *((ppid, ('pcapkit.protocols.application.dtls.protocol', 'DTLS'))
                               for ppid in OVER_DTLS)):
            with self.subTest(ppid=ppid):
                self.assertIn(ppid, SCTP.__proto__)
                entry = SCTP.__proto__[ppid]
                module = getattr(entry, 'module', None)
                if module is None:      # resolved by an earlier dispatch
                    self.assertEqual((entry.__module__, entry.__name__), target)
                else:
                    self.assertEqual((module, entry.name), target)

    def test_a_handshake_record_decodes_and_rebuilds(self) -> None:
        from pcapkit.const.tls.handshake_type import HandshakeType
        from pcapkit.protocols.application.dtls.protocol import DTLS
        from pcapkit.protocols.application.ssl.data import ClientHello
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        for ppid in OVER_DTLS:
            with self.subTest(ppid=ppid):
                with warnings.catch_warnings():
                    warnings.simplefilter('error')
                    packet, octets = _packet(_data(1, HANDSHAKE_RECORD, ppid=ppid))
                self.assertIsInstance(packet.payload, DTLS)
                self.assertEqual(str(packet.protochain), 'SCTP:DTLS 1.2')
                message, = packet.payload.info.content
                self.assertIs(message.msg_type, HandshakeType.client_hello)
                self.assertIsInstance(message.body, ClientHello)
                self.assertEqual(message.body.cookie, b'\xab\xcd\xef\x01')
                self.assertEqual(SCTP.from_data(packet.info).data, octets)

    def test_a_protected_record_keeps_its_ciphertext(self) -> None:
        from pcapkit.const.tls.content_type import ContentType
        from pcapkit.protocols.application.dtls.protocol import DTLS
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        for ppid in OVER_DTLS:
            with self.subTest(ppid=ppid):
                packet, octets = _packet(_data(1, APPLICATION_RECORD, ppid=ppid))
                self.assertIsInstance(packet.payload, DTLS)
                info = packet.payload.info
                self.assertIs(info.content_type, ContentType.application_data)
                self.assertEqual((info.epoch, info.sequence_number), (1, 7))
                self.assertEqual(info.content, CIPHERTEXT)
                self.assertNoNGAP(packet)
                self.assertEqual(SCTP.from_data(packet.info).data, octets)

    def test_a_record_made_with_a_member_or_an_int_parses_back(self) -> None:
        from pcapkit.const.sctp.chunk import Chunk
        from pcapkit.const.sctp.payload_protocol_identifier import PayloadProtocolIdentifier
        from pcapkit.const.tls.content_type import ContentType
        from pcapkit.protocols.application.dtls.protocol import DTLS
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        member = PayloadProtocolIdentifier.PayloadProtocolIdentifier_3GPP_NGAP_over_DTLS_over_SCTP
        for ppid in (member, 66):
            for content_type in (ContentType.application_data, 23):
                with self.subTest(ppid=ppid, content_type=content_type):
                    record = DTLS.from_fields(content_type=content_type, epoch=1, sequence_number=7,
                                              content=CIPHERTEXT).data
                    self.assertEqual(record, APPLICATION_RECORD)
                    octets = SCTP.from_fields(srcport=3868, dstport=38412, vtag=0x1234ABCD,
                                              chksum=bytes(4),
                                              chunks=[(Chunk.Payload_Data,
                                                       {'ppid': ppid, 'data': record})]).data
                    packet = SCTP(io.BytesIO(octets), len(octets))
                    self.assertIs(packet.ppid, member)
                    self.assertIsInstance(packet.payload, DTLS)
                    self.assertEqual(packet.payload.info.content, CIPHERTEXT)

    def test_analyze_reads_a_record_as_the_frame_does(self) -> None:
        from pcapkit.protocols.application.dtls.protocol import DTLS
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        for ppid in OVER_DTLS:
            with self.subTest(ppid=ppid):
                packet, _ = _packet(_data(1, HANDSHAKE_RECORD, ppid=ppid))
                layer = SCTP.analyze(ppid, HANDSHAKE_RECORD)
                self.assertIsInstance(layer, DTLS)
                self.assertIs(type(layer), type(packet.payload))
                self.assertEqual(layer.info, packet.payload.info)

    def test_octets_that_are_no_record_stay_raw_quietly(self) -> None:
        from pcapkit.protocols.misc.raw.protocol import Raw

        with warnings.catch_warnings():
            warnings.simplefilter('error')
            packet, _ = _packet(_data(1, b'ngap-pdu', ppid=66))
        self.assertIsInstance(packet.payload, Raw)
        self.assertEqual(packet.payload.data, b'ngap-pdu')
        self.assertEqual(str(packet.protochain),
                         'SCTP:PayloadProtocolIdentifier_3GPP_NGAP_over_DTLS_over_SCTP')

    def test_a_fragmented_record_decodes_once_reassembled(self) -> None:
        import ipaddress

        from pcapkit.const.sctp.chunk import Chunk
        from pcapkit.const.sctp.payload_protocol_identifier import PayloadProtocolIdentifier
        from pcapkit.foundation.analysis import sctp_message
        from pcapkit.foundation.reassembly.sctp.data import Packet
        from pcapkit.foundation.reassembly.sctp.reassembly import SCTP as SCTP_Reassembly
        from pcapkit.protocols.application.dtls.protocol import DTLS
        from pcapkit.protocols.misc.raw.protocol import Raw

        half = len(HANDSHAKE_RECORD) // 2
        pieces = (HANDSHAKE_RECORD[:half], HANDSHAKE_RECORD[half:])

        # In the frame the first fragment is a record cut short.
        first, _ = _packet(_data(1, pieces[0], ppid=66, E=False))
        self.assertIsInstance(first.payload, Raw)

        src, dst = ipaddress.ip_address('192.0.2.1'), ipaddress.ip_address('198.51.100.1')
        engine = SCTP_Reassembly()
        for num, piece in enumerate(pieces):
            engine(Packet(bufid=(3868, 38412, 0x1234ABCD), src=src, dst=dst, num=num + 1,
                          chunk=Chunk.Payload_Data, tsn=10 + num, stream_id=0, unordered=False,
                          beginning=num == 0, ending=num == 1, ssn=0, mid=None, fsn=None,
                          ppid=PayloadProtocolIdentifier(66), payload=piece, timestamp=0.0))
        datagram, = engine.datagram
        self.assertEqual(datagram.payload, HANDSHAKE_RECORD)
        for layer in (datagram.packet, sctp_message(datagram)):
            self.assertIsInstance(layer, DTLS)
            message, = layer.info.content
            self.assertEqual(message.body.cookie, b'\xab\xcd\xef\x01')


if __name__ == '__main__':
    unittest.main()
