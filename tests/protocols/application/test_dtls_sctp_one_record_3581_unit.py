# -*- coding: utf-8 -*-
"""Over SCTP, octets after the DTLS record opening a user message warn, and are read on (#3581).

RFC 6083, section 4.1: "Every SCTP user message MUST consist of exactly one DTLS record." So
after the record an over-DTLS PPID's DATA chunk opens, a further record, or octets that open none,
warn once on a parse and a rebuild of the SCTP layer and are read on, as ``rfc-conformance``'s
default has it; the octets rebuild exactly. Over UDP, RFC 9147, section 4.3, lets a datagram carry
several records, so the same octets stay quiet there.

Wireshark 5.0's ``dissect_dtls`` (``epan/dissectors/packet-dtls.c``) reads every record of a user
message as it reads a datagram's and flags none, so under ``PCAPKIT_MIMIC=wireshark`` the octets
are read silently. DPKT and Scapy dissect no DTLS, so theirs is as unset. Every case builds its
octets in memory.

"""
from __future__ import annotations

import contextlib
import io
import struct
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import mimic

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): pure-Python record checks under a process variable.
__tier__ = 'LATEST'

#: The PPIDs IANA registers for a protocol over DTLS over SCTP (RFC 6083, section 4.3).
OVER_DTLS = (47, 66, 67, 68, 69)

#: The protected PDU of an ``application_data`` record, opaque without its keys.
CIPHERTEXT = bytes(range(0x40, 0x58))
#: A DTLS 1.2 ``application_data`` record (RFC 6347, section 4.1), epoch 1, sequence number 7.
RECORD = b'\x17\xfe\xfd\x00\x01' + (7).to_bytes(6, 'big') + len(CIPHERTEXT).to_bytes(2, 'big') + CIPHERTEXT
#: A cleartext DTLS 1.2 ``alert`` record, epoch 0, sequence number 8: a ``close_notify`` warning.
ALERT = b'\x15\xfe\xfd\x00\x00' + (8).to_bytes(6, 'big') + b'\x00\x02' + b'\x01\x00'
#: A DTLS 1.3 unified header (RFC 9147, section 4): ``001CSLEE`` with ``L`` set, epoch 1,
#: an 8-bit sequence number 3, and its length.
UNIFIED = b'\x25\x03' + len(CIPHERTEXT).to_bytes(2, 'big') + CIPHERTEXT
#: A connection ID, and a ``tls12_cid`` record (RFC 9146, section 4) carrying it.
CID = b'\xc1\xc2\xc3\xc4'
CID_RECORD = (b'\x19\xfe\xfd\x00\x01' + (9).to_bytes(6, 'big') + CID
              + len(CIPHERTEXT).to_bytes(2, 'big') + CIPHERTEXT)

#: The warning octets after the record of an SCTP user message raise.
PATTERN = (r'^DTLS 1\.[23]: invalid SCTP user message: {} octets follow its record, '
           r'which it carries alone \(RFC 6083 section 4\.1\)$')


@contextlib.contextmanager
def reported() -> 'Iterator[list[str]]':
    """Collect the :class:`~pcapkit.utilities.warnings.ProtocolWarning` messages the block issues."""
    from pcapkit.utilities.warnings import ProtocolWarning

    messages = []  # type: list[str]
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        yield messages
    messages.extend(str(item.message) for item in caught if issubclass(item.category, ProtocolWarning))


def sctp(user: bytes, *, ppid: int = 66) -> bytes:
    """An SCTP packet, ports 3868 to 38412 with a zero checksum, of one whole DATA chunk carrying ``user``."""
    chunk = struct.pack('!BBHIHHI', 0, 0b11, 16 + len(user), 1, 0, 0, ppid) + user
    return struct.pack('!HHII', 3868, 38412, 0x1234ABCD, 0) + chunk + bytes(-len(chunk) % 4)


def udp(user: bytes) -> bytes:
    """A UDP datagram on port 5684, ``coaps``, with a zero checksum, carrying ``user``."""
    return struct.pack('!HHHH', 5684, 5684, 8 + len(user), 0) + user


class SCTPUserMessageTests(unittest.TestCase):
    """Over SCTP, octets after the record warn once, are read on, and rebuild exactly."""

    def parse(self, record: bytes, rest: bytes = b'', *, ppid: int = 66, **keywords: 'Any') -> 'Any':
        """Parse ``record`` and ``rest`` in a DATA chunk and rebuild them exactly, each warning once if ``rest``."""
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        octets = sctp(record + rest, ppid=ppid)
        with reported() as parsed:
            packet = SCTP(io.BytesIO(octets), len(octets), **keywords)
        with reported() as rebuilt:
            self.assertEqual(SCTP.from_data(packet.info, **keywords).data, octets)
        for messages in (parsed, rebuilt):
            self.assertEqual(len(messages), int(bool(rest)), messages)
            for message in messages:
                self.assertRegex(message, PATTERN.format(len(rest)))
        return packet

    def test_a_second_record_warns_once_and_is_read_on(self) -> None:
        from pcapkit.protocols.application.dtls.protocol import DTLS
        from pcapkit.protocols.application.ssl.data import Alert

        for ppid in OVER_DTLS:
            with self.subTest(ppid=ppid):
                packet = self.parse(RECORD, ALERT, ppid=ppid)
                self.assertEqual(str(packet.protochain), 'SCTP:DTLS 1.2:DTLS 1.2')
                first, second = packet.payload, packet.payload.payload
                self.assertIsInstance(second, DTLS)
                self.assertEqual((first.info.sequence_number, first.info.content), (7, CIPHERTEXT))
                self.assertIsInstance(second.info.content, Alert)
                self.assertEqual(second.info.sequence_number, 8)

    def test_a_third_record_adds_no_warning(self) -> None:
        packet = self.parse(RECORD, ALERT + RECORD)
        self.assertEqual(str(packet.protochain), 'SCTP:DTLS 1.2:DTLS 1.2:DTLS 1.2')

    def test_octets_that_open_no_record_warn_and_stay_raw(self) -> None:
        from pcapkit.protocols.misc.raw.protocol import Raw

        packet = self.parse(RECORD, b'junk!')
        self.assertEqual(str(packet.protochain), 'SCTP:DTLS 1.2:Raw')
        self.assertIsInstance(packet.payload.payload, Raw)
        self.assertEqual(packet.payload.payload.data, b'junk!')

    def test_a_unified_header_and_a_cid_record_warn_too(self) -> None:
        from pcapkit.protocols.application.dtls.protocol import DTLSContext

        packet = self.parse(UNIFIED, RECORD)
        self.assertEqual(str(packet.protochain), 'SCTP:DTLS 1.3:DTLS 1.2')
        packet = self.parse(CID_RECORD, RECORD, context=DTLSContext(cid_length=len(CID)))
        self.assertEqual(str(packet.protochain), 'SCTP:DTLS 1.2:DTLS 1.2')
        self.assertEqual(packet.payload.info.cid, CID)

    def test_a_parse_stopped_at_dtls_still_warns(self) -> None:
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        octets = sctp(RECORD + ALERT)
        with reported() as messages:
            packet = SCTP(io.BytesIO(octets), len(octets), protocol='DTLS')
        self.assertEqual(len(messages), 1, messages)
        self.assertRegex(messages[0], PATTERN.format(len(ALERT)))
        self.assertEqual(str(packet.protochain), 'SCTP:DTLS 1.2:Raw')
        self.assertEqual(packet.payload.payload.data, ALERT)

    def test_one_record_is_quiet(self) -> None:
        for record in (RECORD, ALERT, UNIFIED):
            with self.subTest(record=record.hex()):
                self.parse(record)

    def test_a_dispatch_on_any_code_but_the_remainder_is_refused_quietly(self) -> None:
        """Only the ``-1`` remainder is read on, as ``Application`` dispatches no other code."""
        from pcapkit.utilities.exceptions import UnsupportedCall

        first = self.parse(RECORD, ALERT).payload
        with reported() as messages, self.assertRaises(UnsupportedCall):
            first._import_next_layer(66, len(ALERT))  # pylint: disable=protected-access
        self.assertEqual(messages, [])

    def test_the_records_rebuild_from_their_own_data_quietly(self) -> None:
        from pcapkit.protocols.application.dtls.protocol import DTLS

        packet = self.parse(RECORD, ALERT)
        with reported() as messages:
            self.assertEqual(DTLS.from_data(packet.payload.info).data, RECORD + ALERT)
        self.assertEqual(messages, [])

    def test_a_chunk_made_with_a_member_or_an_int_parses_back_with_the_warning(self) -> None:
        from pcapkit.const.sctp.chunk import Chunk
        from pcapkit.const.sctp.payload_protocol_identifier import PayloadProtocolIdentifier
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        member = PayloadProtocolIdentifier.PayloadProtocolIdentifier_3GPP_NGAP_over_DTLS_over_SCTP
        for ppid in (member, 66):
            with self.subTest(ppid=ppid):
                with reported() as messages:
                    made = SCTP.from_fields(srcport=3868, dstport=38412, vtag=0x1234ABCD, chksum=bytes(4),
                                            chunks=[(Chunk.Payload_Data,
                                                     {'tsn': 1, 'ppid': ppid, 'data': RECORD + ALERT})])
                self.assertEqual(made.data, sctp(RECORD + ALERT))
                self.assertEqual(len(messages), 1, messages)
                self.assertEqual(str(made.protochain), 'SCTP:DTLS 1.2:DTLS 1.2')

    def test_analyze_given_the_member_warns_as_the_frame_does(self) -> None:
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        packet = self.parse(RECORD, ALERT)
        with reported() as messages:
            layer = SCTP.analyze(packet.ppid, RECORD + ALERT)
        self.assertEqual(len(messages), 1, messages)
        self.assertEqual(str(layer.protochain), 'DTLS 1.2:DTLS 1.2')
        self.assertEqual(layer.info, packet.payload.info)

    def test_analyze_given_an_int_warns_as_the_frame_does(self) -> None:
        """``analyze`` resolves an :obj:`int` PPID to the member a frame hands on."""
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        for ppid in OVER_DTLS:
            with self.subTest(ppid=ppid):
                packet = self.parse(RECORD, ALERT, ppid=ppid)
                with reported() as messages:
                    layer = SCTP.analyze(ppid, RECORD + ALERT)
                self.assertEqual(len(messages), 1, messages)
                self.assertRegex(messages[0], PATTERN.format(len(ALERT)))
                self.assertEqual(str(layer.protochain), 'DTLS 1.2:DTLS 1.2')
                self.assertEqual(layer.info, packet.payload.info)

    def test_a_reassembled_message_of_two_records_warns(self) -> None:
        import ipaddress

        from pcapkit.const.sctp.chunk import Chunk
        from pcapkit.const.sctp.payload_protocol_identifier import PayloadProtocolIdentifier
        from pcapkit.foundation.analysis import sctp_message
        from pcapkit.foundation.reassembly.sctp.data import Packet
        from pcapkit.foundation.reassembly.sctp.reassembly import SCTP as SCTP_Reassembly
        from pcapkit.protocols.application.dtls.protocol import DTLS

        message = RECORD + ALERT
        pieces = (message[:20], message[20:])
        src, dst = ipaddress.ip_address('192.0.2.1'), ipaddress.ip_address('198.51.100.1')
        engine = SCTP_Reassembly()
        for num, piece in enumerate(pieces):
            engine(Packet(bufid=(3868, 38412, 0x1234ABCD), src=src, dst=dst, num=num + 1,
                          chunk=Chunk.Payload_Data, tsn=10 + num, stream_id=0, unordered=False,
                          beginning=num == 0, ending=num == 1, ssn=0, mid=None, fsn=None,
                          ppid=PayloadProtocolIdentifier(66), payload=piece, timestamp=0.0))
        datagram, = engine.datagram
        self.assertEqual(datagram.payload, message)
        with reported() as messages:
            layer = sctp_message(datagram)
        self.assertIsInstance(layer, DTLS)
        self.assertEqual(str(layer.protochain), 'DTLS 1.2:DTLS 1.2')
        self.assertEqual(len(messages), 1, messages)
        self.assertRegex(messages[0], PATTERN.format(len(ALERT)))


class UDPDatagramTests(unittest.TestCase):
    """Over UDP a datagram may carry several records (RFC 9147, section 4.3), so none warns."""

    def test_several_records_and_trailing_octets_are_quiet(self) -> None:
        from pcapkit.protocols.transport.udp.protocol import UDP

        for user, chain in ((RECORD + ALERT, 'UDP:DTLS 1.2:DTLS 1.2'), (RECORD + b'junk!', 'UDP:DTLS 1.2:Raw')):
            with self.subTest(chain=chain):
                octets = udp(user)
                with reported() as messages:
                    packet = UDP(io.BytesIO(octets), len(octets))
                    self.assertEqual(UDP.from_data(packet.info).data, octets)
                self.assertEqual(messages, [])
                self.assertEqual(str(packet.protochain), chain)

    def test_a_bare_record_names_no_carrier(self) -> None:
        from pcapkit.protocols.application.dtls.protocol import DTLS

        with reported() as messages:
            layer = DTLS(io.BytesIO(RECORD + ALERT), len(RECORD + ALERT))
        self.assertEqual(messages, [])
        self.assertEqual(str(layer.protochain), 'DTLS 1.2:DTLS 1.2')


class MimicTests(unittest.TestCase):
    """Wireshark reads the octets silently; DPKT and Scapy dissect no DTLS, so theirs is as unset."""

    def check(self, value: 'Optional[str]', count: int) -> None:
        """Parse and rebuild two records in a user message under ``value``, with ``count`` warnings."""
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        octets = sctp(RECORD + ALERT)
        with mimic(value), reported() as messages:
            packet = SCTP(io.BytesIO(octets), len(octets))
            self.assertEqual(SCTP.from_data(packet.info).data, octets)
        self.assertEqual(len(messages), count, messages)
        self.assertEqual(str(packet.protochain), 'SCTP:DTLS 1.2:DTLS 1.2')

    def test_each_value(self) -> None:
        for value, count in ((None, 2), ('wireshark', 0), ('dpkt', 2), ('scapy', 2)):
            with self.subTest(value=value):
                self.check(value, count)


if __name__ == '__main__':
    unittest.main()
