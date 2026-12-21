# -*- coding: utf-8 -*-
"""L2F reads its packets as RFC 2341 lays them out (#3011).

The L2TP base reaches it at the version nibbles ``1`` and ``9``, as its ``Ver`` is
the low three bits under its ``C`` flag (RFC 2341, section 4.2.2). Each packet
parses against the specification's field values, with its optional Sequence,
Offset, Key and Checksum, and rebuilds byte-exactly from its data model and its
:obj:`dict`; a construction parses back to its own octets. An ``L2F_PROTO``
packet's management message is read with its sub-options (section 4.4), a PPP
payload is PPP and a SLIP one stays raw. The Checksum is the FCS-16 of RFC 1662
(section 4.2.9), verified and computed under ``PCAPKIT_CHECKSUM_VERIFY`` and
``PCAPKIT_CHECKSUM_COMPUTE``. A rule of sections 4.2 and 4.4 broken is warned of
on a parse, rebuilt byte-exactly, and refused on a fresh construction.

Unit tier: every case builds its own octets in memory and reads no capture.

"""
from __future__ import annotations

import struct
import unittest
import warnings
from unittest import mock

from pcapkit.corekit.checksum.crc import crc16
from tests._support import collect_protocol_warnings


def l2f(flags: int, protocol: int, mid: int, clid: int, body: bytes = b'', *, sequence: 'int | None' = 0,
        offset: 'int | None' = None, key: 'int | None' = None, checksum: bool = False) -> bytes:
    """An L2F packet: ``flags`` gets ``S``, ``F``, ``K`` and ``C`` from the fields given, and ``Ver`` 1."""
    flags |= 0x0001 | 0x1000 * (sequence is not None) | 0x8000 * (offset is not None)
    flags |= 0x4000 * (key is not None) | 0x0008 * checksum
    head = struct.pack('!HB', flags, protocol) + (b'' if sequence is None else bytes((sequence,)))
    head += struct.pack('!HH', mid, clid)
    rest = b'' if offset is None else struct.pack('!H', offset)
    rest += b'' if key is None else struct.pack('!I', key)
    rest += b'' if offset is None else bytes(offset)
    packet = head + struct.pack('!H', len(head) + 2 + len(rest) + len(body)) + rest + body
    return packet + crc16(packet).to_bytes(2, 'little') if checksum else packet


#: An L2F_CONF (section 4.4.2): its name, its challenge and its Assigned_CLID.
CONF = l2f(0, 1, 0, 0, b'\x01' b'\x02\x04nas1' b'\x03\x01c' b'\x04\x00\x00\x12\x34')

#: An L2F_OPEN of a client (section 4.4.4): every sub-option of a CHAP client.
OPEN = l2f(0, 1, 3, 0x1234, b'\x02' b'\x06\x02' b'\x01\x04user' b'\x02\x04chal' b'\x03\x04resp' b'\x07\x05'
           b'\x04\x00\x02\x01\x02' b'\x05\x00\x00' b'\x08\x00\x01\x09')

#: An L2F_OPEN of the tunnel (section 4.4.3): its response digest alone, on MID 0.
OPEN_TUNNEL = l2f(0, 1, 0, 0x1234, b'\x02\x03\x10' + bytes(range(16)))

#: An L2F_CLOSE (section 4.4.5): Authentication failed and Unknown user, and a string.
CLOSE = l2f(0, 1, 3, 0x1234, b'\x03' b'\x01\x00\x00\x00\x21' b'\x02\x00\x03bye')

#: A PPP frame, an LCP Echo-Request.
FRAME = b'\xff\x03\xc0\x21\x09\x01\x00\x08\x00\x00\x00\x00'

#: A PPP packet with every optional field: so the nibble 9.
FULL = l2f(0x2000, 2, 1, 2, FRAME, sequence=7, offset=2, key=0xDEADBEEF, checksum=True)


def udp(payload: bytes) -> bytes:
    """A UDP header from and to port 1701, carrying ``payload``."""
    return struct.pack('!HHHH', 1701, 1701, 8 + len(payload), 0) + payload


class L2FTests(unittest.TestCase):
    """Each packet reads its fields and rebuilds byte-exactly."""

    def assertRebuilds(self, layer: 'object', octets: bytes) -> None:  # pylint: disable=invalid-name
        """``layer`` holds ``octets``, and rebuilds them from its data model and its :obj:`dict`."""
        from pcapkit.protocols.link.l2f.protocol import L2F
        from pcapkit.protocols.link.l2tp.protocol import L2TP

        self.assertEqual(layer.data, octets)  # type: ignore[attr-defined]
        for form, data in (('info', layer.info), ('dict', layer.info.to_dict())):  # type: ignore[attr-defined]
            for klass in (L2F, L2TP):
                with self.subTest(form=form, klass=klass.__name__):
                    rebuilt = klass.from_data(data)
                    self.assertIs(type(rebuilt), L2F)
                    self.assertEqual(rebuilt.data, octets)
                    self.assertEqual(rebuilt.info, layer.info)  # type: ignore[attr-defined]

    def test_the_base_reads_the_nibbles_1_and_9(self) -> None:
        from pcapkit.protocols.link.l2f.protocol import L2F
        from pcapkit.protocols.link.l2tp.protocol import L2TP

        self.assertEqual((CONF[1] & 0x0F, FULL[1] & 0x0F), (1, 9))
        for octets in (CONF, FULL):
            with self.subTest(nibble=octets[1] & 0x0F):
                layer = L2TP(octets)
                self.assertIs(type(layer), L2F)
                self.assertIsInstance(layer, L2TP)
                self.assertEqual(layer.version, 1)
        self.assertIs(type(L2TP.from_fields(version=1)), L2F)
        self.assertEqual(L2F.id(), ('L2F', 'L2TPv1'))
        self.assertEqual(L2TP.id(), ('L2TP', 'L2F', 'L2TPv2', 'L2TPv3'))
        self.assertEqual(L2F.__index__(), 1701)

    def test_a_conf_message(self) -> None:
        from pcapkit.const.l2f.conf_suboption import ConfSuboption
        from pcapkit.const.l2f.message_type import MessageType
        from pcapkit.const.l2f.protocol import Protocol
        from pcapkit.protocols.link.l2f.protocol import L2F
        from pcapkit.protocols.misc.no_payload.protocol import NoPayload

        with collect_protocol_warnings() as warned:
            layer = L2F(CONF)
        self.assertEqual(warned, [])
        info = layer.info
        self.assertEqual((info.flags.offset, info.flags.key, info.flags.prio, info.flags.seq, info.flags.checksum,
                          info.flags.reserved), (False, False, False, True, False, 0))
        self.assertEqual((info.version, info.protocol, info.sequence, info.mid, info.clid, info.length),
                         (1, Protocol.L2F_PROTO, 0, 0, 0, 25))
        self.assertEqual((info.offset, info.padding, info.key, info.checksum), (None, None, None, None))
        self.assertIs(info.message.type, MessageType.L2F_CONF)
        self.assertEqual([(option.type, option.value) for option in info.message.suboptions],
                         [(ConfSuboption.L2F_CONF_NAME, b'nas1'), (ConfSuboption.L2F_CONF_CHAL, b'c'),
                          (ConfSuboption.L2F_CONF_CLID, 0x1234)])
        self.assertIs(type(info.message.suboptions[0].type), ConfSuboption)
        self.assertEqual(info.message.data, b'')
        self.assertIs(type(layer.payload), NoPayload)
        self.assertEqual((layer.length, len(layer), layer.protocol), (25, 25, Protocol.L2F_PROTO))
        self.assertEqual((layer.alias, layer.name, layer.info_name), ('L2F', 'Layer Two Forwarding Protocol', 'l2tp'))
        self.assertRebuilds(layer, CONF)

    def test_an_open_message_of_a_client(self) -> None:
        from pcapkit.const.l2f.auth_type import AuthType
        from pcapkit.const.l2f.open_suboption import OpenSuboption
        from pcapkit.protocols.link.l2f.protocol import L2F

        with collect_protocol_warnings() as warned:
            layer = L2F(OPEN)
        self.assertEqual(warned, [])
        self.assertEqual([(option.type, option.value) for option in layer.info.message.suboptions],
                         [(OpenSuboption.L2F_OPEN_TYPE, AuthType.PPP_CHAP), (OpenSuboption.L2F_OPEN_NAME, b'user'),
                          (OpenSuboption.L2F_OPEN_CHAL, b'chal'), (OpenSuboption.L2F_OPEN_RESP, b'resp'),
                          (OpenSuboption.L2F_OPEN_ID, 5), (OpenSuboption.L2F_ACK_LCP1, b'\x01\x02'),
                          (OpenSuboption.L2F_ACK_LCP2, b''), (OpenSuboption.L2F_REQ_LCP0, b'\x09')])
        self.assertIs(type(layer.info.message.suboptions[0].value), AuthType)
        self.assertRebuilds(layer, OPEN)

    def test_an_open_message_of_the_tunnel_and_a_close_message(self) -> None:
        from pcapkit.const.l2f.close_reason import CloseReason
        from pcapkit.const.l2f.close_suboption import CloseSuboption
        from pcapkit.const.l2f.open_suboption import OpenSuboption
        from pcapkit.protocols.link.l2f.protocol import L2F

        with collect_protocol_warnings() as warned:
            tunnel, close = L2F(OPEN_TUNNEL), L2F(CLOSE)
        self.assertEqual(warned, [])
        self.assertEqual([(option.type, option.value) for option in tunnel.info.message.suboptions],
                         [(OpenSuboption.L2F_OPEN_RESP, bytes(range(16)))])
        self.assertEqual([(option.type, option.value) for option in close.info.message.suboptions],
                         [(CloseSuboption.L2F_CLOSE_WHY, CloseReason.Authentication_failed | CloseReason.Unknown_user),
                          (CloseSuboption.L2F_CLOSE_STR, b'bye')])
        self.assertRebuilds(tunnel, OPEN_TUNNEL)
        self.assertRebuilds(close, CLOSE)

    def test_echo_messages_keep_their_data(self) -> None:
        from pcapkit.const.l2f.message_type import MessageType
        from pcapkit.protocols.link.l2f.protocol import L2F

        for code, type_ in ((4, MessageType.L2F_ECHO), (5, MessageType.L2F_ECHO_RESP)):
            octets = l2f(0, 1, 0, 0x1234, bytes((code,)) + bytes(64))
            with self.subTest(type=type_.name):
                with collect_protocol_warnings() as warned:
                    layer = L2F(octets)
                self.assertEqual(warned, [])
                self.assertEqual((layer.info.message.type, layer.info.message.suboptions, layer.info.message.data),
                                 (type_, (), bytes(64)))
                self.assertRebuilds(layer, octets)

    def test_every_optional_field(self) -> None:
        from pcapkit.const.l2f.protocol import Protocol
        from pcapkit.protocols.link.l2f.protocol import L2F
        from pcapkit.protocols.link.ppp.protocol import PPP

        layer = L2F(FULL)
        info = layer.info
        self.assertEqual((info.flags.offset, info.flags.key, info.flags.prio, info.flags.seq, info.flags.checksum),
                         (True, True, True, True, True))
        self.assertEqual((info.protocol, info.sequence, info.mid, info.clid, info.length),
                         (Protocol.L2F_PPP, 7, 1, 2, 16 + 2 + len(FRAME)))
        self.assertEqual((info.offset, info.padding, info.key, info.message), (2, b'\x00\x00', 0xDEADBEEF, None))
        self.assertEqual(info.checksum, int.from_bytes(FULL[-2:], 'little'))
        self.assertEqual(layer.length, 18)
        self.assertIs(type(layer.payload), PPP)
        self.assertEqual(layer.payload.data, FRAME)
        self.assertRebuilds(layer, FULL)

        # NOTE: S, F, K and C clear leave their fields out, and the fields after them move up.
        bare = l2f(0, 2, 1, 2, FRAME, sequence=None)
        self.assertEqual(bare[:9], bytes.fromhex('0001' '02' '0001' '0002' '0015'))
        layer = L2F(bare)
        self.assertEqual((layer.info.sequence, layer.info.offset, layer.info.key, layer.info.checksum, layer.length),
                         (None, None, None, None, 9))
        self.assertRebuilds(layer, bare)

    def test_slip_and_an_illegal_protocol_stay_raw(self) -> None:
        from pcapkit.protocols.link.l2f.protocol import L2F
        from pcapkit.protocols.misc.raw.protocol import Raw

        slip = l2f(0, 3, 1, 2, b'\xc0slip\xc0')
        layer = L2F(slip)
        self.assertIs(type(layer.payload), Raw)
        self.assertEqual(layer.payload.data, b'\xc0slip\xc0')
        self.assertRebuilds(layer, slip)

        with collect_protocol_warnings():
            layer = L2F(l2f(0, 0, 1, 2, b'frame'))
        self.assertIs(type(layer.payload), Raw)

    def test_a_trailer_past_the_checksum(self) -> None:
        from pcapkit.protocols.link.l2f.protocol import L2F

        layer = L2F(FULL + b'pad')
        self.assertEqual(layer.info.trailer, b'pad')
        self.assertEqual(layer.payload.data, FRAME)
        self.assertRebuilds(layer, FULL + b'pad')

    def test_udp_port_1701(self) -> None:
        from pcapkit.protocols.link.l2f.protocol import L2F
        from pcapkit.protocols.transport.udp.protocol import UDP

        for octets in (CONF, FULL):
            with self.subTest(nibble=octets[1] & 0x0F):
                layer = UDP(udp(octets))
                self.assertIs(type(layer.payload), L2F)
                self.assertEqual(layer.payload.data, octets)
                self.assertEqual(layer.info.to_dict()['l2tp']['mid'], layer.payload.info.mid)
                self.assertEqual(UDP.from_data(layer.info).data, udp(octets))


class L2FChecksumTests(unittest.TestCase):
    """The FCS-16 of RFC 1662, Appendix C, over the packet from its flags to the end of its payload."""

    def test_the_fcs_is_rfc_1662_s(self) -> None:
        """RFC 1662's FCS-16 of the check string ``123456789``, as #2970's CRC-16 gives it."""
        self.assertEqual(crc16(b'123456789'), 0x906E)

    def test_verify(self) -> None:
        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.protocols.link.l2f.protocol import L2F
        from pcapkit.protocols.transport.udp.protocol import UDP
        from pcapkit.utilities import config
        from pcapkit.utilities.warnings import ChecksumWarning

        bad = bytearray(FULL)
        bad[-1] ^= 0x01
        good, wrong = int.from_bytes(FULL[-2:], 'little'), int.from_bytes(bad[-2:], 'little')
        cases = (('valid', FULL, ChecksumStatus.VALID, []),
                 ('invalid', bytes(bad), ChecksumStatus.INVALID,
                  [f'L2F: checksum {wrong:#06x} is wrong; {good:#06x} expected']),
                 ('cut', FULL[:-1], ChecksumStatus.TRUNCATED, []),
                 ('absent', CONF, ChecksumStatus.NOT_COMPUTED, []))
        with mock.patch.object(config, 'CHECKSUM_VERIFY', True):
            for label, octets, status, messages in cases:
                with self.subTest(case=label), warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    layer = L2F(octets)
                    self.assertIs(layer.info.checksum_status, status)
                    self.assertEqual([str(item.message) for item in caught if item.category is ChecksumWarning],
                                     messages)
            # NOTE: The frame's own parse warns once. Built as a payload being rebuilt, it is
            # quiet; the rebuilt frame's parse warns once.
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                frame = UDP(udp(bytes(bad)))
            self.assertEqual([(item.category, str(item.message)) for item in caught],
                             [(ChecksumWarning, f'L2F: checksum {wrong:#06x} is wrong; {good:#06x} expected')])
            with self.subTest(case='rebuilt'), warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                rebuilt = UDP.from_data(frame.info)
                self.assertEqual(rebuilt.data, udp(bytes(bad)))
                self.assertEqual([str(item.message) for item in caught if item.category is ChecksumWarning],
                                 [f'L2F: checksum {wrong:#06x} is wrong; {good:#06x} expected'])
        with mock.patch.object(config, 'CHECKSUM_VERIFY', False):
            self.assertNotIn('checksum_status', L2F(FULL).info)

    def test_compute(self) -> None:
        from pcapkit.protocols.link.l2f.protocol import L2F
        from pcapkit.utilities import config

        fields = {'protocol': 2, 'priority': True, 'sequence': 7, 'mid': 1, 'clid': 2, 'offset': 2,
                  'key': 0xDEADBEEF, 'payload': FRAME}
        with mock.patch.object(config, 'CHECKSUM_COMPUTE', True):
            self.assertEqual(L2F.from_fields(checksum_present=True, **fields).data, FULL)
            self.assertEqual(L2F.from_fields(checksum=0x1234, **fields).data[-2:], b'\x34\x12')
            self.assertEqual(L2F.from_fields(checksum_present=True, trailer=b'pad', **fields).data, FULL + b'pad')
        with mock.patch.object(config, 'CHECKSUM_COMPUTE', False):
            self.assertEqual(L2F.from_fields(checksum_present=True, **fields).data, FULL[:-2] + b'\x00\x00')


class L2FConstructionTests(unittest.TestCase):
    """``make()`` builds each packet, from enumeration members or from codes."""

    def test_a_construction_parses_back(self) -> None:
        from pcapkit.const.l2f.auth_type import AuthType
        from pcapkit.const.l2f.close_reason import CloseReason
        from pcapkit.const.l2f.conf_suboption import ConfSuboption
        from pcapkit.const.l2f.message_type import MessageType
        from pcapkit.const.l2f.open_suboption import OpenSuboption
        from pcapkit.const.l2f.protocol import Protocol
        from pcapkit.protocols.link.l2f.data import Suboption
        from pcapkit.protocols.link.l2f.protocol import L2F
        from pcapkit.protocols.link.l2tp.protocol import L2TP

        conf = {'type': MessageType.L2F_CONF, 'suboptions': [
            (ConfSuboption.L2F_CONF_NAME, b'nas1'), {'type': 3, 'value': b'c'}, Suboption(type=4, value=0x1234)]}
        for label, klass, fields, octets in (
                ('conf, by members', L2F, {'protocol': Protocol.L2F_PROTO, 'message': conf}, CONF),
                ('conf, by codes', L2TP, {'version': 1, 'protocol': 1, 'message': {'type': 1, 'suboptions': [
                    (2, b'nas1'), (3, b'c'), (4, 0x1234)]}}, CONF),
                ('open', L2F, {'mid': 3, 'clid': 0x1234, 'message': {'type': 2, 'suboptions': [
                    (OpenSuboption.L2F_OPEN_TYPE, AuthType.PPP_CHAP), (1, b'user'), (2, b'chal'), (3, b'resp'),
                    (7, 5), (4, b'\x01\x02'), (5, b''), (8, b'\x09')]}}, OPEN),
                ('close', L2F, {'mid': 3, 'clid': 0x1234, 'message': {'type': 3, 'suboptions': [
                    (1, CloseReason.Authentication_failed | CloseReason.Unknown_user), (2, b'bye')]}}, CLOSE),
                ('echo', L2F, {'clid': 0x1234, 'message': {'type': 4, 'data': bytes(64)}},
                 l2f(0, 1, 0, 0x1234, b'\x04' + bytes(64))),
                ('ppp', L2F, {'protocol': Protocol.L2F_PPP, 'mid': 1, 'clid': 2, 'payload': FRAME},
                 l2f(0, 2, 1, 2, FRAME, sequence=None)),
                ('sequenced ppp', L2F, {'protocol': 2, 'mid': 1, 'clid': 2, 'sequence_present': True,
                                        'payload': FRAME}, l2f(0, 2, 1, 2, FRAME))):
            with self.subTest(case=label):
                layer = klass.from_fields(**fields)
                self.assertIs(type(layer), L2F)
                self.assertEqual(layer.data, octets)
                self.assertEqual(L2F(octets).info, layer.info)

    def test_make_refuses_what_the_packet_cannot_carry(self) -> None:
        from pcapkit.protocols.link.l2f.protocol import L2F
        from pcapkit.utilities.exceptions import ProtocolError

        for fields, message in (
                ({'version': 2}, 'L2F: version=2 names another member'),
                ({'version': True}, 'L2F: invalid version: True'),
                ({'protocol': 'L2F_PPP'}, "L2F: invalid protocol: 'L2F_PPP'"),
                ({'protocol': 0x100}, 'L2F: invalid protocol: 256'),
                ({'reserved': 0x0001}, 'L2F: reserved bits outside 0x0ff0: 0x0001'),
                ({'sequence': 1, 'sequence_present': False}, 'L2F: sequence given with sequence_present=False'),
                ({'checksum': 1, 'checksum_present': False}, 'L2F: checksum given with checksum_present=False'),
                ({'padding': b'\x00'}, 'L2F: padding given without offset'),
                ({'sequence': 0x100}, 'L2F: invalid sequence: 256'),
                ({'mid': 0x10000}, 'L2F: invalid mid: 65536'),
                ({'key': 1 << 32}, 'L2F: invalid key: 4294967296'),
                ({'payload': b'frame'}, 'L2F: payload given, but an L2F_PROTO packet carries a message'),
                ({'protocol': 2, 'mid': 1, 'message': {'type': 4}},
                 'L2F: message given, but this packet carries none'),
                ({'message': {'data': b''}}, "L2F: invalid message: no type in {'data': b''}"),
                ({'message': {'type': 'L2F_ECHO'}}, "L2F: invalid message type: 'L2F_ECHO'"),
                ({'message': {'type': 4, 'data': 'ping'}}, "L2F: invalid message data: 'ping'"),
                ({'message': {'type': 4, 'suboptions': [(1, b'')]}},
                 'L2F: sub-option given, but L2F_ECHO carries none'),
                ({'message': {'type': 1, 'suboptions': [(9, b'')]}},
                 'L2F: invalid L2F_CONF sub-option: 9, which has no layout; give its octets in data'),
                ({'message': {'type': 1, 'suboptions': [b'\x02\x00']}},
                 "L2F: invalid sub-option: must be a (type, value) pair or a mapping of its type and value, "
                 "not b'\\x02\\x00'"),
                ({'message': {'type': 1, 'suboptions': [(2, 'nas1')]}}, "L2F: invalid L2F_CONF_NAME: 'nas1'"),
                ({'message': {'type': 1, 'suboptions': [(4, 1 << 32)]}}, 'L2F: invalid L2F_CONF_CLID: 4294967296'),
                ({'message': {'type': 1, 'suboptions': [(2, bytes(256))]}}, 'L2F: invalid L2F_CONF_NAME length: 256')):
            with self.subTest(fields=fields):
                with self.assertRaises(ProtocolError) as caught:
                    L2F.from_fields(**fields)
                self.assertEqual(str(caught.exception), message)


class L2FStructureTests(unittest.TestCase):
    """What the header's layout cannot hold is refused; inside a frame, the layer stays raw."""

    def test_a_layout_rfc_2341_does_not_give_is_refused(self) -> None:
        from pcapkit.protocols.link.l2f.protocol import L2F
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.protocols.transport.udp.protocol import UDP
        from pcapkit.utilities.exceptions import ProtocolError

        for label, octets, message in (
                ('another version', struct.pack('!HHH', 0x0002, 0x1234, 0x5678) + b'\xff\x03\x00\x21PPP',
                 'L2F: invalid version: 2'),
                ('C set, another version', struct.pack('!HHH', 0x000A, 0x1234, 0x5678) + b'\xff\x03\x00\x21PPP',
                 'L2F: invalid version: 2'),
                ('a Length short of the header', struct.pack('!HBHHH', 0x0001, 3, 1, 2, 8) + b'x',
                 'L2F: invalid length: 8, shorter than the 9-octet header'),
                ('an Offset past the Length', struct.pack('!HBHHHH', 0x8001, 3, 1, 2, 12, 10) + bytes(10),
                 'L2F: invalid offset: 10, past the length 12'),
                ('a sub-option past the message', l2f(0, 1, 0, 0, b'\x01\x02\x09nas1'),
                 'L2F: invalid L2F_CONF_NAME: 11 octets, past the 6 left in the message')):
            with self.subTest(case=label):
                with self.assertRaises(ProtocolError) as caught:
                    L2F(octets)
                self.assertEqual(str(caught.exception), message)
                if octets[1] & 0x0F in (1, 9):
                    layer = UDP(udp(octets))
                    self.assertIs(type(layer.payload), Raw)
                    self.assertEqual(UDP.from_data(layer.info).data, udp(octets))

    def test_a_packet_cut_short_on_its_own(self) -> None:
        """A sub-option the cut ends inside is kept raw, quietly, and the cut rebuilt."""
        from pcapkit.const.l2f.conf_suboption import ConfSuboption
        from pcapkit.protocols.link.l2f.protocol import L2F

        for cut, kept, rest in ((len(CONF) - 3, [ConfSuboption.L2F_CONF_NAME, ConfSuboption.L2F_CONF_CHAL],
                                 b'\x04\x00'),
                                (12, [], b'\x02')):
            octets = CONF[:cut]
            with self.subTest(cut=cut):
                with collect_protocol_warnings() as warned:
                    layer = L2F(octets)
                self.assertEqual(warned, [])
                self.assertEqual([option.type for option in layer.info.message.suboptions], kept)
                self.assertEqual(layer.info.message.data, rest)
                self.assertEqual(L2F.from_data(layer.info).data, octets)
        with collect_protocol_warnings() as warned:
            layer = L2F(CONF[:3])
        self.assertEqual((warned, layer.info.message), ([], None))
        self.assertEqual(L2F.from_data(layer.info).data, CONF[:3])


class L2FConformanceTests(unittest.TestCase):
    """A rule RFC 2341 sets is warned of on a parse, rebuilt byte-exactly, and refused on a construction."""

    def test_each_rule(self) -> None:
        from pcapkit.protocols.link.l2f.protocol import L2F
        from pcapkit.utilities.exceptions import ProtocolError

        conf = b'\x02\x04nas1' b'\x03\x01c' b'\x04\x00\x00\x12\x34'
        for label, octets, messages in (
                ('a reserved bit', l2f(0x0400, 3, 1, 2, b'x', sequence=None),
                 ['L2F: invalid reserved bits: 0x0400, which must be zero']),
                ('an illegal protocol', l2f(0, 0, 1, 2, b'x', sequence=None),
                 ['L2F: invalid protocol: 0, which is illegal']),
                ('an unrecognised protocol', l2f(0, 7, 1, 2, b'x', sequence=None),
                 ['L2F: invalid protocol: 7, which is illegal']),
                ('a management packet without S', l2f(0, 1, 0, 0, b'\x04', sequence=None),
                 ['L2F: invalid S bit: 0, which a management packet sets']),
                ('PPP on MID 0', l2f(0, 2, 0, 2, FRAME, sequence=None),
                 ['L2F: invalid MID: 0, which only management packets use']),
                ('L2F_CONF on a client', l2f(0, 1, 5, 0, b'\x01' + conf),
                 ['L2F: invalid MID: 5, where L2F_CONF is sent on 0']),
                ('L2F_CONF with a key', l2f(0, 1, 0, 0, b'\x01' + conf, key=0),
                 ['L2F: invalid K bit: 1, where L2F_CONF carries no key']),
                ('L2F_CONF without its Assigned_CLID', l2f(0, 1, 0, 0, b'\x01' + conf[:9]),
                 ['L2F: L2F_CONF without L2F_CONF_CLID, which it must carry']),
                ('L2F_CONF with an empty name', l2f(0, 1, 0, 0, b'\x01\x02\x00' + conf[6:]),
                 ['L2F: invalid L2F_CONF_NAME length: 0, which must not be zero']),
                ('L2F_CONF with a 32-bit Assigned_CLID', l2f(0, 1, 0, 0, b'\x01' + conf[:9] + b'\x04\x00\x01\x12\x34'),
                 ['L2F: invalid L2F_CONF_CLID: 0x00011234, which is a non-zero 16-bit value']),
                ('L2F_CONF with a zero Assigned_CLID', l2f(0, 1, 0, 0, b'\x01' + conf[:9] + b'\x04' + bytes(4)),
                 ['L2F: invalid L2F_CONF_CLID: 0x00000000, which is a non-zero 16-bit value']),
                ('an invalid sub-option', l2f(0, 1, 0, 0, b'\x01\x09\x01\x02'),
                 ['L2F: invalid L2F_CONF sub-option: 9']),
                ('an unknown message type', l2f(0, 1, 0, 0, b'\x09abc'), ['L2F: invalid message type: 9']),
                ('L2F_OPEN on MID 0 with more than its digest', l2f(0, 1, 0, 0, b'\x02\x03\x10' + bytes(16) + b'\x07\x01'),
                 ['L2F: invalid L2F_OPEN on MID 0, which carries an L2F_OPEN_RESP of 16 octets alone']),
                ('L2F_OPEN on MID 0 with a short digest', l2f(0, 1, 0, 0, b'\x02\x03\x0f' + bytes(15)),
                 ['L2F: invalid L2F_OPEN on MID 0, which carries an L2F_OPEN_RESP of 16 octets alone']),
                ('L2F_OPEN without its type', l2f(0, 1, 3, 0, b'\x02\x01\x04user'),
                 ['L2F: L2F_OPEN without L2F_OPEN_TYPE, which it must carry']),
                ('L2F_OPEN of CHAP without a name', l2f(0, 1, 3, 0, b'\x02\x06\x02'),
                 ['L2F: L2F_OPEN without L2F_OPEN_NAME, which it must carry unless its authentication type '
                  'is PPP_None']),
                ('L2F_ECHO on a client', l2f(0, 1, 4, 0, b'\x04'), ['L2F: invalid MID: 4, where L2F_ECHO is sent on 0']),
                ('L2F_ECHO_RESP past its limit', l2f(0, 1, 0, 0, b'\x05' + bytes(65)),
                 ['L2F: invalid L2F_ECHO_RESP payload: 65 octets, past 64'])):
            with self.subTest(case=label):
                with collect_protocol_warnings() as warned:
                    layer = L2F(octets)
                self.assertEqual(warned, messages)
                with collect_protocol_warnings():
                    self.assertEqual(L2F.from_data(layer.info).data, octets)
                    self.assertEqual(L2F.from_data(layer.info.to_dict()).data, octets)
                with self.assertRaises(ProtocolError) as caught:
                    L2F.from_fields(**L2F._make_data(layer.info))  # pylint: disable=protected-access
                self.assertEqual(str(caught.exception), messages[0])

    def test_what_rfc_2341_allows(self) -> None:
        """A Home Gateway's L2F_OPEN carries no sub-options, and a client with no authentication no name."""
        from pcapkit.protocols.link.l2f.protocol import L2F

        for octets in (l2f(0, 1, 3, 0, b'\x02'), l2f(0, 1, 3, 0, b'\x02\x06\x04'), l2f(0, 1, 0, 0)):
            with self.subTest(octets=octets.hex()):
                with collect_protocol_warnings() as warned:
                    layer = L2F(octets)
                self.assertEqual(warned, [])
                self.assertEqual(L2F.from_fields(**L2F._make_data(layer.info)).data, octets)  # pylint: disable=protected-access


if __name__ == '__main__':
    unittest.main()
