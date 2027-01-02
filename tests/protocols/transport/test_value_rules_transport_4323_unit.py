# -*- coding: utf-8 -*-
"""The transport layer's reserved fields, declared as ``rule=must_be_zero(...)`` (#4323).

These cases pin DCCP's Reserved fields (RFC 4340 section 5.1), a TCP option's
(RFC 4782 section 4.2, RFC 8684) and an SCTP chunk's or error cause's (RFC 9260,
RFC 8260), each a nested schema its list's reader checks, on a parse, a rebuild
and a construction under every :envvar:`PCAPKIT_MIMIC` value, each only where
the packet holds it.

Every case builds its own octets in memory and reads no capture.

"""

import unittest
from typing import TYPE_CHECKING

from tests._support import collect_protocol_warnings, mimic

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): pure-Python dissection, the same on every interpreter.
__tier__ = 'LATEST'

ENGINES = (None, 'wireshark', 'dpkt', 'scapy')


def dccp(**fields: 'Any') -> 'bytes':
    """A DCCP packet built with no Reserved field set, then given ``fields``' octets."""
    from pcapkit.protocols.transport.dccp.protocol import DCCP

    with mimic(None):
        octets = bytearray(DCCP.from_fields(srcport=1, dstport=2, **fields).data)
    return bytes(octets)


class DCCPTests(unittest.TestCase):
    """DCCP's ``Res`` bits, the octet ahead of a 48-bit Sequence Number, and the Acknowledgement Number's."""

    def check(self, octets: 'bytes', expected: 'list[str]') -> 'None':
        from pcapkit.protocols.transport.dccp.protocol import DCCP

        for engine in ENGINES:
            with self.subTest(engine=engine), mimic(engine):
                with collect_protocol_warnings() as parsed:
                    layer = DCCP(octets)
                with collect_protocol_warnings() as rebuilt:
                    again = DCCP.from_data(layer.info)
                self.assertEqual(again.data, octets)
                wanted = [] if engine == 'wireshark' else expected
                self.assertEqual(parsed, wanted)
                self.assertEqual(rebuilt, wanted)

    def test_each_field_on_a_parse_and_a_rebuild(self) -> 'None':
        # A DCCP-Ack with X set: Res, the reserved octet and a 16-bit ack Reserved.
        octets = bytearray(dccp(type=3, x=True))
        octets[8] |= 0xA0
        octets[9] = 0x0F
        octets[16:18] = b'\x12\x34'
        self.check(bytes(octets), [
            'DCCP: invalid reserved: reserved bits 0x5, not 0',
            'DCCP: invalid seq_reserved: reserved bits 0xf, not 0',
            'DCCP: invalid ack_reserved: reserved bits 0x1234, not 0',
        ])

    def test_the_8_bit_ack_reserved_with_x_clear(self) -> 'None':
        octets = bytearray(dccp(type=3, x=False))
        octets[12] = 0x80
        self.check(bytes(octets), ['DCCP: invalid ack_reserved: reserved bits 0x80, not 0'])

    def test_fields_the_packet_does_not_hold(self) -> 'None':
        # With X clear there is no reserved octet, so octet 9 is the Sequence Number; a
        # DCCP-Request holds no Acknowledgement Number Subheader, so octets 16 on are its
        # Service Code; neither is reserved.
        short = bytearray(dccp(type=3, x=False))
        short[9:12] = b'\xff\xff\xff'
        request = bytearray(dccp(type=0, x=True, service_code=0xFFFFFFFF))
        for octets in (short, request):
            self.check(bytes(octets), [])

    def test_a_construction(self) -> 'None':
        from pcapkit.protocols.transport.dccp.protocol import DCCP
        from pcapkit.utilities.exceptions import ProtocolError

        cases = (
            ({'reserved': 0b100}, 'invalid reserved: reserved bits 0x4'),
            ({'seq_reserved': 1}, 'invalid seq_reserved: reserved bits 0x1'),
            ({'ack_reserved': 2}, 'invalid ack_reserved: reserved bits 0x2'),
        )
        for engine in ENGINES:
            for fields, message in cases:
                with self.subTest(engine=engine, fields=fields), mimic(engine):
                    if engine != 'wireshark':
                        with self.assertRaisesRegex(ProtocolError, f'DCCP: {message}, not 0'):
                            DCCP.from_fields(srcport=1, dstport=2, type=3, x=True, **fields)
                        continue
                    with collect_protocol_warnings() as messages:
                        layer = DCCP.from_fields(srcport=1, dstport=2, type=3, x=True, **fields)
                    self.assertEqual(messages, [])
                    self.assertEqual(layer.info.get(next(iter(fields))), next(iter(fields.values())))

    def test_a_construction_of_a_field_the_packet_does_not_hold(self) -> 'None':
        # A value for a field the packet does not hold is dropped, as before, not refused.
        from pcapkit.protocols.transport.dccp.protocol import DCCP

        cases = (
            ({'type': 3, 'x': False, 'seq_reserved': 9}, dccp(type=3, x=False)),
            ({'type': 0, 'x': True, 'ack_reserved': 7}, dccp(type=0, x=True)),
            ({'type': 0, 'x': False, 'seq_reserved': 9, 'ack_reserved': 7}, dccp(type=0, x=False)),
        )
        for engine in ENGINES:
            for fields, octets in cases:
                with self.subTest(engine=engine, fields=fields), mimic(engine):
                    with collect_protocol_warnings() as messages:
                        layer = DCCP.from_fields(srcport=1, dstport=2, **fields)
                    self.assertEqual(messages, [])
                    self.assertEqual(layer.data, octets)

    def test_a_construction_keeps_the_value_given_to_a_field_the_packet_does_not_hold(self) -> 'None':
        # The maker passes the value given, not None, and check_rules skips the field (#4392).
        from pcapkit.protocols.transport.dccp.protocol import DCCP

        for engine in ENGINES:
            with self.subTest(engine=engine), mimic(engine):
                layer = DCCP.from_fields(srcport=1, dstport=2, type=0, x=False, seq_reserved=9, ack_reserved=7)
                self.assertEqual((layer.schema.seq_reserved, layer.schema.ack_reserved), (9, 7))


class QuickStartTests(unittest.TestCase):
    """A TCP Quick-Start Response's ``Resv.`` and ``R`` bits, checked as a nested option."""

    @staticmethod
    def octets(flags: 'int', last: 'int') -> 'bytes':
        from pcapkit.const.tcp.option import Option
        from pcapkit.protocols.transport.tcp.protocol import TCP

        with mimic(None):
            octets = bytearray(TCP.from_fields(srcport=1, dstport=2, options=[
                (Option.Quick_Start_Response, {'rate': 0, 'nonce': 5}),
            ]).data)
        at = octets.index(bytes([27, 8]))
        octets[at + 2] |= flags
        octets[at + 7] |= last
        return bytes(octets)

    def test_a_parse_and_a_rebuild(self) -> 'None':
        from pcapkit.protocols.transport.tcp.protocol import TCP

        octets = self.octets(0xA0, 0x03)
        expected = [
            'TCP: [OptNo 27] invalid reserved: reserved bits 0xa, not 0',
            'TCP: [OptNo 27] invalid nonce: reserved bits 0x3, not 0',
        ]
        for engine in ENGINES:
            with self.subTest(engine=engine), mimic(engine):
                with collect_protocol_warnings() as parsed:
                    layer = TCP(octets)
                with collect_protocol_warnings() as rebuilt:
                    again = TCP.from_data(layer.info)
                self.assertEqual(again.data, octets)
                self.assertEqual(parsed, [] if engine else expected)
                self.assertEqual(rebuilt, [] if engine else expected)

    def test_bits_not_reserved_read_silently(self) -> 'None':
        from pcapkit.protocols.transport.tcp.protocol import TCP

        # Every Rate Request bit, and every nonce bit but the two Reserved.
        octets = bytearray(self.octets(0x0F, 0xFC))
        at = octets.index(bytes([27, 8]))
        octets[at + 4:at + 7] = b'\xff\xff\xff'
        for engine in ENGINES:
            with self.subTest(engine=engine), mimic(engine), collect_protocol_warnings() as messages:
                TCP.from_data(TCP(bytes(octets)).info)
            self.assertEqual(messages, [])

    def test_a_construction(self) -> 'None':
        from pcapkit.const.tcp.option import Option
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.exceptions import ProtocolError

        # Each with the octet of the option it sets, and the bits it sets there.
        cases = (
            ({'reserved': 0b1001}, 'invalid reserved: reserved bits 0x9', 2, 0x90),
            ({'nonce_reserved': 0b10}, 'invalid nonce: reserved bits 0x2', 7, 0x02),
        )
        for engine in ENGINES:
            for fields, message, offset, bits in cases:
                options = [(Option.Quick_Start_Response, fields)]
                with self.subTest(engine=engine, fields=fields), mimic(engine):
                    if engine is None:
                        with self.assertRaisesRegex(ProtocolError, rf'TCP: \[OptNo 27\] {message}, not 0'):
                            TCP.from_fields(srcport=1, dstport=2, options=options)
                        continue
                    with collect_protocol_warnings() as messages:
                        layer = TCP.from_fields(srcport=1, dstport=2, options=options)
                    self.assertEqual(messages, [])
                    at = layer.data.index(bytes([27, 8]))
                    self.assertEqual(layer.data[at + offset], bits)


#: A TCP segment's flags octet, and a Multipath TCP option with every Reserved bit set,
#: with the warnings an unset parse gives (RFC 8684 sections 3.2 and 3.3).
MPTCP = {
    'join_syn': (0x02, bytes([30, 12, 0x1E, 1]) + bytes(8), ['invalid reserved: reserved bits 0x7']),
    'join_synack': (0x12, bytes([30, 16, 0x1E, 1]) + bytes(12), ['invalid reserved: reserved bits 0x7']),
    'join_ack': (0x10, bytes([30, 24, 0x1F, 0xFF]) + bytes(20), ['invalid reserved: reserved bits 0xfff']),
    'dss': (0x10, bytes([30, 4, 0x2F, 0xE0]), ['invalid reserved: reserved bits 0xf',
                                               'invalid flags: reserved bits 0xe0']),
}


def tcp_segment(flags: 'int', option: 'bytes') -> 'bytes':
    """A 20-octet TCP header carrying ``option``, padded to a word."""
    option += bytes(-len(option) % 4)
    return (bytes.fromhex('000100020000000000000000') + bytes([(20 + len(option)) << 2, flags])
            + b'\xff\xff' + bytes(4) + option)


class MPTCPTests(unittest.TestCase):
    """A Multipath TCP option's Reserved bits, checked as a nested option."""

    def test_a_parse_and_a_rebuild(self) -> 'None':
        from pcapkit.protocols.transport.tcp.protocol import TCP

        for name, (flags, option, messages) in MPTCP.items():
            octets = tcp_segment(flags, option)
            expected = [f'TCP: [OptNo 30] {message}, not 0' for message in messages]
            for engine in ENGINES:
                with self.subTest(name=name, engine=engine), mimic(engine):
                    with collect_protocol_warnings() as parsed:
                        layer = TCP(octets)
                    with collect_protocol_warnings() as rebuilt:
                        again = TCP.from_data(layer.info)
                    self.assertEqual(again.data, octets)
                    self.assertEqual(parsed, [] if engine else expected)
                    self.assertEqual(rebuilt, [] if engine else expected)

    def test_bits_not_reserved_read_silently(self) -> 'None':
        from pcapkit.protocols.transport.tcp.protocol import TCP

        # The backup flag, every DSS flag but the Reserved, and an ADD_ADDR's flags, which RFC 6824
        # reads as its IP version, so no rule declares them.
        cases = ((0x02, bytes([30, 12, 0x11, 1]) + bytes(8)), (0x10, bytes([30, 4, 0x20, 0x1F])),
                 (0x10, bytes([30, 8, 0x3E, 1, 10, 0, 0, 1])))
        for flags, option in cases:
            with self.subTest(option=option.hex()), collect_protocol_warnings() as messages:
                TCP.from_data(TCP(tcp_segment(flags, option)).info)
            self.assertEqual([message for message in messages if 'reserved' in message], [])

    def test_a_construction(self) -> 'None':
        from pcapkit.const.tcp.mp_tcp_option import MPTCPOption
        from pcapkit.const.tcp.option import Option
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.exceptions import ProtocolError

        cases = (
            ({'syn': True}, {'subtype': MPTCPOption.MP_JOIN, 'reserved': 0b100}, 'reserved: reserved bits 0x4'),
            ({'ack': True}, {'subtype': MPTCPOption.DSS, 'reserved': 0b1}, 'flags: reserved bits 0x20'),
        )
        for engine in ENGINES:
            for header, option, message in cases:
                fields = dict(srcport=1, dstport=2, options=[(Option.Multipath_TCP, option)], **header)
                with self.subTest(engine=engine, option=option), mimic(engine):
                    if engine is None:
                        with self.assertRaisesRegex(ProtocolError, rf'TCP: \[OptNo 30\] invalid {message}, not 0'):
                            TCP.from_fields(**fields)
                        continue
                    with collect_protocol_warnings() as messages:
                        TCP.from_fields(**fields)
                    self.assertEqual(messages, [])


def sctp(*chunks: 'bytes') -> 'bytes':
    """An SCTP packet of ``chunks``, with a zero checksum."""
    return bytes.fromhex('000100020000000000000000') + b''.join(chunks)


def chunk(code: 'int', flags: 'int', body: 'bytes' = b'') -> 'bytes':
    """A chunk of ``code`` holding ``body``, padded to a word."""
    return bytes([code, flags]) + (4 + len(body)).to_bytes(2, 'big') + body + bytes(-len(body) % 4)


class SCTPTests(unittest.TestCase):
    """An SCTP chunk's reserved bits, its flags by chunk type, and an error cause's."""

    def check(self, octets: 'bytes', expected: 'list[str]') -> 'None':
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        for engine in ENGINES:
            with self.subTest(engine=engine), mimic(engine):
                with collect_protocol_warnings() as parsed:
                    layer = SCTP(octets)
                with collect_protocol_warnings() as rebuilt:
                    again = SCTP.from_data(layer.info)
                self.assertEqual(again.data, octets)
                self.assertEqual([message for message in parsed if 'reserved' in message], [] if engine else expected)
                self.assertEqual([message for message in rebuilt if 'reserved' in message], [] if engine else expected)

    def test_flags_and_fields_on_a_parse_and_a_rebuild(self) -> 'None':
        cases = (
            (chunk(0, 0xF3, bytes(12) + b'x'), ['[Chunk 0] invalid flags: reserved bits 0xf0']),
            (chunk(64, 0xF3, bytes(6) + b'\x12\x34' + bytes(8) + b'x'),
             ['[Chunk 64] invalid flags: reserved bits 0xf0', '[Chunk 64] invalid reserved: reserved bits 0x1234']),
            (chunk(6, 0xFF), ['[Chunk 6] invalid flags: reserved bits 0xfe']),
            (chunk(14, 0xFF), ['[Chunk 14] invalid flags: reserved bits 0xfe']),
            (chunk(11, 0x81), ['[Chunk 11] invalid flags: reserved bits 0x81']),
            (chunk(192, 0x01, bytes(4)), ['[Chunk 192] invalid flags: reserved bits 0x1']),
            (chunk(9, 0, bytes.fromhex('0001000800051234')), ['[Cause 1] invalid reserved: reserved bits 0x1234']),
            # An I-FORWARD-TSN's second entry, its Reserved 0x2 beside U.
            (chunk(194, 0, bytes(4) + bytes.fromhex('0001000100000004' '0002000500000004')),
             ['[Chunk 194] invalid reserved: reserved bits 0x2']),
        )
        for octets, messages in cases:
            with self.subTest(octets=octets.hex()):
                self.check(sctp(octets), [f'SCTP: {message}, not 0' for message in messages])

    def test_flags_not_reserved_read_silently(self) -> 'None':
        # A DATA's I, U, B and E bits, an ABORT's T bit, an I-FORWARD-TSN entry's U bit, and a
        # chunk type pcapkit reads as unknown.
        for octets in (chunk(0, 0x0F, bytes(12) + b'x'), chunk(6, 0x01),
                       chunk(194, 0, bytes(4) + bytes.fromhex('0001000100000004')), chunk(63, 0xFF)):
            with self.subTest(octets=octets.hex()):
                self.check(sctp(octets), [])

    def test_a_construction(self) -> 'None':
        from pcapkit.const.sctp.chunk import Chunk
        from pcapkit.protocols.transport.sctp.data import IForwardTSNStream
        from pcapkit.protocols.transport.sctp.protocol import SCTP
        from pcapkit.utilities.exceptions import ProtocolError

        entry = IForwardTSNStream(stream_id=1, reserved=2, U=True, mid=4)
        cases = (
            (Chunk.Payload_Data, {'flags_reserved': 1, 'data': b'x'}, '[Chunk 0] invalid flags: reserved bits 0x10'),
            (Chunk.Payload_Data_supporting_Interleaving, {'reserved': 1, 'data': b'x'},
             '[Chunk 64] invalid reserved: reserved bits 0x1'),
            (Chunk.Shutdown_Complete, {'flags_reserved': 3}, '[Chunk 14] invalid flags: reserved bits 0x6'),
            (Chunk.Heartbeat_Request, {'flags': b'\x10'}, '[Chunk 4] invalid flags: reserved bits 0x10'),
            (Chunk.I_FORWARD_TSN, {'streams': [entry]}, '[Chunk 194] invalid reserved: reserved bits 0x2'),
        )
        for engine in ENGINES:
            for code, fields, message in cases:
                with self.subTest(engine=engine, code=code), mimic(engine):
                    if engine is None:
                        escaped = message.replace('[', r'\[')
                        with self.assertRaisesRegex(ProtocolError, rf'SCTP: {escaped}, not 0'):
                            SCTP.from_fields(chunks=[(code, fields)])
                        continue
                    with collect_protocol_warnings() as messages:
                        SCTP.from_fields(chunks=[(code, fields)])
                    self.assertEqual(messages, [])

    def test_a_construction_of_none_in_a_ruled_field(self) -> 'None':
        # None packs as zeros, so it is not checked, in a chunk, an I-DATA and an error cause (#4392).
        from pcapkit.const.sctp.cause_code import CauseCode
        from pcapkit.const.sctp.chunk import Chunk
        from pcapkit.protocols.transport.sctp.protocol import SCTP
        from pcapkit.protocols.transport.sctp.schema import (ErrorChunk, IDATAChunk,
                                                             InvalidStreamIdentifierCause, UnknownChunk)

        cases = (
            (lambda: UnknownChunk(type=15, flags=None, length=4, value=b''), '0f000004'),
            (lambda: IDATAChunk(type=Chunk.Payload_Data_supporting_Interleaving,
                                flags={'reserved': 0, 'I': 0, 'U': 0, 'B': 1, 'E': 1}, length=20, tsn=1,
                                stream_id=2, reserved=None, mid=3, ppid=0, fsn=None, data=b''),
             '4003001400000001000200000000000300000000'),
            (lambda: ErrorChunk(type=Chunk.Operation_Error, flags=b'\x00', length=12, error=[
                InvalidStreamIdentifierCause(code=CauseCode.Invalid_Stream_Identifier, length=8, stream_id=5,
                                             reserved=None),
            ]), '0900000c0001000800050000'),
        )
        for engine in ENGINES:
            for make, octets in cases:
                with self.subTest(engine=engine, octets=octets), mimic(engine):
                    with collect_protocol_warnings() as messages:
                        layer = SCTP.from_fields(srcport=1, dstport=2, vtag=0, chunks=[make()])
                    self.assertEqual(messages, [])
                    self.assertEqual(layer.data[12:].hex(), octets)


if __name__ == '__main__':
    unittest.main()
