# -*- coding: utf-8 -*-
"""A DCCP option or an SCTP chunk rebuilt from its data model without ``length`` (GitHub issue #4082).

The DCCP NDP Count, Timestamp, Timestamp Echo and Elapsed Time options and the SCTP
INIT, INIT ACK, HEARTBEAT, HEARTBEAT ACK, ABORT and ERROR chunks read ``length`` off the
parsed item they rebuild, so one handed to ``from_data`` without it raised
``AttributeError``, where ``make`` computes the length. Without ``length`` each rebuilds
to the octets ``make`` builds from the same fields; with it, each rebuilds as parsed, a
cut capture's included. Every case builds its own octets, so this is the unit tier.

"""
import struct
import unittest
import warnings
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

#: Header fields of a DCCP-Ack with 48-bit sequence numbers, as :func:`dccp_packet` writes it.
DCCP_FIELDS = {'srcport': 40000, 'dstport': 5001, 'type': 3, 'seq': 1, 'ack': 1, 'checksum': b'\x00\x00'}
#: SCTP common header fields.
SCTP_FIELDS = {'srcport': 9899, 'dstport': 38412, 'vtag': 0x11223344}

#: DCCP options as ``(type, fields)``, at each Length ``make`` computes.
DCCP_OPTIONS = (
    (37, {'count': 0x1234}),
    (41, {'timestamp': 0x01020304}),
    (42, {'timestamp': 7}),
    (42, {'timestamp': 7, 'elapsed': 0x10}),
    (42, {'timestamp': 7, 'elapsed': 0x10000}),
    (43, {'elapsed': 0x10}),
    (43, {'elapsed': 0x10000}),
)
#: DCCP options whose Length is longer than ``make`` computes, as ``(type, octets, fields)``.
DCCP_LONG = (
    (37, bytes([37, 8]) + (1).to_bytes(6, 'big'), {'count': 1}),
    (42, bytes([42, 10]) + (7).to_bytes(4, 'big') + (5).to_bytes(4, 'big'), {'timestamp': 7, 'elapsed': 5}),
    (43, bytes([43, 6]) + (5).to_bytes(4, 'big'), {'elapsed': 5}),
)
#: SCTP chunks as ``(type, fields)``; a nested item of odd length leaves the chunk's
#: Length short of its last padding.
SCTP_CHUNKS = (
    (1, {'init_tag': 1, 'parameters': [(11, {'name': b'ab\x00'})]}),
    (2, {'init_tag': 1, 'parameters': [(7, {'cookie': b'abc'})]}),
    (4, {'parameters': [(1, {'info': b'xyz'})]}),
    (5, {'parameters': [(1, {'info': b'xyzw'})]}),
    (6, {'error': [(12, {'info': b'bye'})]}),
    (9, {'error': [(1, {'stream_id': 3})]}),
)
#: DCCP options as ``(type, fields, octets)``, the octets as RFC 4340 lays them out.
DCCP_OCTETS = (
    (37, {'count': 0x1234}, bytes.fromhex('2504 1234')),  # section 7.7: the fewest octets
    (41, {'timestamp': 0x01020304}, bytes.fromhex('2906 01020304')),  # section 13.1
    (42, {'timestamp': 7}, bytes.fromhex('2a06 00000007')),  # section 13.3: no Elapsed Time
    (42, {'timestamp': 7, 'elapsed': 0x10}, bytes.fromhex('2a08 00000007 0010')),
    (42, {'timestamp': 7, 'elapsed': 0x10000}, bytes.fromhex('2a0a 00000007 00010000')),
    (43, {'elapsed': 0x10}, bytes.fromhex('2b04 0010')),  # section 13.2
)
#: A zero-checksum SCTP HEARTBEAT whose Heartbeat Info ends in an octet of padding: its
#: Length, 11, leaves out the padding of its last parameter (RFC 9260 section 3.2).
SCTP_HEARTBEAT = bytes.fromhex('26ab 960c 11223344 00000000 04 00 000b 0001 0007 78797a 00')


def dccp_packet(area: bytes) -> bytes:
    """A DCCP-Ack carrying the options ``area``, padded to a word with Padding options."""
    area += bytes(-len(area) % 4)
    header = struct.pack('!HHBB', 40000, 5001, (24 + len(area)) // 4, 0) + b'\x00\x00'
    return header + bytes([(3 << 1) | 1, 0]) + (1).to_bytes(6, 'big') + bytes(2) + (1).to_bytes(6, 'big') + area


def stripped(info: 'Any', field: str) -> 'Any':
    """The items of ``info``'s ``field``, each without ``length``, in their own collection."""
    items = info.to_dict()[field]
    return type(items)([(code, type(item).from_dict({key: value for key, value in item.items() if key != 'length'}))
                        for code, item in items.items(multi=True)])


def without_length(info: 'Any', field: str) -> 'dict[str, Any]':
    """``info`` as the :obj:`dict` ``from_data`` takes, each item of ``field`` without ``length``."""
    return {**info.to_dict(), field: stripped(info, field)}


class ItemWithoutLengthTests(unittest.TestCase):
    """Each item rebuilds without ``length`` as ``make`` builds it, and with it as parsed."""

    def setUp(self) -> None:
        catcher = warnings.catch_warnings()
        catcher.__enter__()
        self.addCleanup(catcher.__exit__, None, None, None)
        # a Length RFC 4340 does not allow, and a cut capture, warn on parse
        warnings.simplefilter('ignore')

    def test_dccp_option_without_length_is_made(self) -> None:
        from pcapkit.protocols.transport.dccp.protocol import DCCP

        for code, fields in DCCP_OPTIONS:
            made = DCCP.from_fields(options=[(code, fields)], **DCCP_FIELDS).data
            info = DCCP(made).info
            with self.subTest(type=code, fields=fields):
                self.assertEqual(DCCP.from_data(info.to_dict()).data, made)
                self.assertEqual(DCCP.from_data(without_length(info, 'options')).data, made)
                self.assertEqual(DCCP.from_fields(options=stripped(info, 'options'), **DCCP_FIELDS).data, made)

    def test_dccp_option_is_the_rfc_octets(self) -> None:
        # the cases above hold the rebuild to make, so these hold make to the RFC
        from pcapkit.protocols.transport.dccp.protocol import DCCP

        for code, fields, octets in DCCP_OCTETS:
            packet = dccp_packet(octets)
            with self.subTest(type=code, fields=fields):
                self.assertEqual(DCCP.from_fields(options=[(code, fields)], **DCCP_FIELDS).data, packet)
                self.assertEqual(DCCP.from_data(without_length(DCCP(packet).info, 'options')).data, packet)

    def test_dccp_option_longer_than_made(self) -> None:
        from pcapkit.protocols.transport.dccp.protocol import DCCP

        for code, octets, fields in DCCP_LONG:
            raw = dccp_packet(octets)
            info = DCCP(raw).info
            # the Padding options the parse read are fields of the packet as well
            padding = [(0, {})] * (-len(octets) % 4)
            made = DCCP.from_fields(options=[(code, fields), *padding], **DCCP_FIELDS).data
            with self.subTest(type=code, length=octets[1]):
                self.assertEqual(DCCP.from_data(info.to_dict()).data, raw)
                self.assertEqual(DCCP.from_data(without_length(info, 'options')).data, made)

    def test_dccp_option_cut_rebuilds_as_captured(self) -> None:
        from pcapkit.protocols.transport.dccp.protocol import DCCP

        for code, fields in DCCP_OPTIONS:
            whole = DCCP.from_fields(options=[(code, fields)], **DCCP_FIELDS).data
            for keep in range(25, len(whole)):
                raw = whole[:keep]
                with self.subTest(type=code, fields=fields, keep=keep):
                    self.assertEqual(DCCP.from_data(DCCP(raw, len(whole)).info.to_dict()).data, raw)

    def test_sctp_chunk_without_length_is_made(self) -> None:
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        for code, fields in SCTP_CHUNKS:
            made = SCTP.from_fields(chunks=[(code, fields)], **SCTP_FIELDS).data
            info = SCTP(made).info
            with self.subTest(type=code):
                self.assertEqual(SCTP.from_data(info.to_dict()).data, made)
                self.assertEqual(SCTP.from_data(without_length(info, 'chunks')).data, made)
                self.assertEqual(SCTP.from_fields(chunks=stripped(info, 'chunks'), **SCTP_FIELDS).data, made)

    def test_sctp_chunk_is_the_rfc_octets(self) -> None:
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        heartbeat = (4, {'parameters': [(1, {'info': b'xyz'})]})
        made = SCTP.from_fields(chunks=[heartbeat], chksum=bytes(4), **SCTP_FIELDS).data
        self.assertEqual(made, SCTP_HEARTBEAT)
        self.assertEqual(SCTP.from_data(without_length(SCTP(SCTP_HEARTBEAT).info, 'chunks')).data, SCTP_HEARTBEAT)

    def test_sctp_chunk_length_counting_its_last_padding(self) -> None:
        # RFC 9260 section 3.2 has a receiver accept the Length that counts it too
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        for code, fields in SCTP_CHUNKS:
            made = SCTP.from_fields(chunks=[(code, fields)], **SCTP_FIELDS).data
            length = int.from_bytes(made[14:16], 'big')
            if not length % 4:
                continue
            raw = made[:14] + (length + -length % 4).to_bytes(2, 'big') + made[16:]
            info = SCTP(raw).info
            with self.subTest(type=code):
                self.assertEqual(SCTP.from_data(info.to_dict()).data, raw)
                self.assertEqual(SCTP.from_data(without_length(info, 'chunks')).data, made)

    def test_sctp_chunk_cut_rebuilds_as_captured(self) -> None:
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        for code, fields in SCTP_CHUNKS:
            whole = SCTP.from_fields(chunks=[(code, fields)], **SCTP_FIELDS).data
            for keep in range(13, len(whole)):
                raw = whole[:keep]
                with self.subTest(type=code, keep=keep):
                    self.assertEqual(SCTP.from_data(SCTP(raw, len(whole)).info.to_dict()).data, raw)


if __name__ == '__main__':
    unittest.main()
