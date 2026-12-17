# -*- coding: utf-8 -*-
"""A header the data ends inside rebuilds as captured, in every family.

This guards against GitHub issues #1458 and #1451, where, when the data ended
inside a fixed-width field, the parse read the missing octets as zeros and
recorded nothing, so ``from_data(info)`` wrote the field -- and every field
after it -- at full width. ``Ethernet(bytes(12) + b'\\x08')`` rebuilt as 14
octets.

:meth:`Schema.unpack <pcapkit.protocols.schema.Schema.unpack>`
records the field the data ends inside and how much of it was read, as
``__short_read__``; :meth:`Schema.pack <pcapkit.protocols.schema.Schema.pack>`
writes back only those octets, and the layer base classes carry the record
through ``info``. Each packet below is cut at every offset and must either be
refused with an in-library exception or meet ``Cls(raw).data == raw`` and
``Cls.from_data(Cls(raw).info).data == raw``.

Every case builds its own octets in memory and reads no capture. Classes are
imported inside each test.

"""

import importlib
import struct
import unittest
import warnings

#: Test tier (#1958): a sweep that cuts every protocol family at every offset.
__tier__ = 'LATEST'

ETHERNET = 'link.ethernet.protocol:Ethernet'
IPV6 = 'internet.ipv6.protocol:IPv6'


def _ipv6(code: int, body: bytes) -> bytes:
    return (bytes([0x60, 0, 0, 0]) + struct.pack('!HBB', len(body), code, 64)
            + bytes(15) + b'\x01' + bytes(15) + b'\x02' + body)


HIT = bytes(range(32))

#: Label, ``module:Class`` under :mod:`pcapkit.protocols`, parse keywords, and
#: one whole packet.
CASES = (
    ('ethernet', ETHERNET, {}, bytes.fromhex('0123456789abfedcba98765488b5')),
    ('c-tag', 'link.c_tag.protocol:C_Tag', {}, bytes.fromhex('ffff88b5706c')),
    ('s-tag', 'link.s_tag.protocol:S_Tag', {}, bytes.fromhex('1fff8100000188b5')),
    ('arp', 'link.arp.protocol:ARP', {}, bytes.fromhex('000186dd06100001') + bytes(range(44))),
    ('rarp', 'application.rarp.protocol:RARP', {}, bytes.fromhex('0001080006040003') + bytes(range(20))),
    ('l2tpv2', 'link.l2tpv2.protocol:L2TPv2', {}, bytes.fromhex('fff2000e00000000000000000000')),
    ('gre', 'link.gre.protocol:GRE', {}, struct.pack('>HH', 0xB000, 0x0800) + struct.pack('>HH', 0, 0)
     + struct.pack('>I', 0x11223344) + struct.pack('>I', 99)
     + bytes.fromhex('450000141234000040fd7b83c0000201c6336401')),
    ('loopback-null', 'link.loopback.protocol:Loopback', {}, bytes.fromhex('020000004500')),
    ('loopback-loop', 'link.loopback.protocol:Loopback', {'alias': 108}, bytes.fromhex('000000024500')),
    ('netlink', 'link.netlink.protocol:Netlink', {}, struct.pack('<IHHII', 20, 3, 0, 1, 0) + b'\xaa\xbb\xcc\xdd'),
    ('radiotap', 'link.radiotap.protocol:Radiotap', {}, bytes.fromhex('0000' '0c00' '01000000' '11223344')
     + bytes.fromhex('aabbccddeeff')),
    ('radiotap-ieee802_11', 'link.radiotap.protocol:Radiotap', {}, bytes.fromhex('0000' '0c00' '01000000' '11223344')
     + bytes.fromhex('d4000000' '010203040506' 'aabbccdd')),
    ('ieee802_11-qos', 'link.ieee802_11.protocol:IEEE802_11', {}, bytes.fromhex(
        '8883' '2c00' '010101010101' '020202020202' '030303030303' '5134' '040404040404' 'b57e'
        '01000080') + b'body'),
    ('ieee802_11-rts', 'link.ieee802_11.protocol:IEEE802_11', {}, bytes.fromhex(
        'b4002c01' '010101010101' '020202020202' '11223344')),
    ('frad', 'link.frad.protocol:FRAD', {}, bytes.fromhex(
        '0c21' '03cc' '450000141234000040fd7b83c0000201c6336401')),
    ('frad-snap', 'link.frad.protocol:FRAD', {}, bytes.fromhex(
        '0c21' '0300' '80' '000000' '0806'
        '00010800060400010011223344550a0000010000000000000a000002')),
    ('ospf', 'application.ospf.protocol:OSPF', {}, bytes.fromhex('020100180102030400000000abcd0000') + bytes(8)),
    ('ipx', 'internet.ipx.protocol:IPX', {}, bytes.fromhex('ffff001e0000000000000101010101010451000000000202020202020452')),
    ('ipv4', 'internet.ipv4.protocol:IPv4', {}, bytes.fromhex('450000141234000040fd7b83c0000201c6336401')),
    ('igmpv3-report', 'internet.ipv4.protocol:IPv4', {}, bytes.fromhex(
        '45000040123400000102bd710a000001e0000016' '2200c7e100000002'
        '01000002ef0101010a0000010a000002' '02000003ef0202020a0000030a0000040a000005')),
    ('igmpv3-query', 'internet.ipv4.protocol:IPv4', {}, bytes.fromhex(
        '45000028123400000102bd9e0a000001e0000001' '1164df14ef0102030a7d0002' '0a0000010a000002')),
    # #2660: parsed on its own, with no IPv4 length to run past
    ('igmpv3-report-direct', 'internet.igmpv3.protocol:IGMPv3', {}, bytes.fromhex(
        '2200c7e100000002' '01000002ef0101010a0000010a000002' '02000003ef0202020a0000030a0000040a000005')),
    ('igmpv3-query-direct', 'internet.igmpv3.protocol:IGMPv3', {}, bytes.fromhex(
        '1164df14ef0102030a7d0002' '0a0000010a000002')),
    ('ipv6', IPV6, {}, _ipv6(59, b'')),
    ('ipv6-chain', IPV6, {}, bytes.fromhex(
        '600000000020004000000000000000000000000000000001000000000000000000000000000000023c'
        '000000000000002b000104000000002c00c800000000003b00000000000000')),
    ('hopopt', IPV6, {}, _ipv6(0, bytes([17, 1, 5, 2, 0, 0, 1, 8]) + bytes(8))),
    ('ipv6-opts', IPV6, {}, _ipv6(60, bytes([17, 1, 5, 2, 0, 0, 1, 8]) + bytes(8))),
    ('ipv6-route-0', IPV6, {}, _ipv6(43, bytes([17, 2, 0, 1]) + bytes(4) + b'\x11' * 16)),
    ('ipv6-route-2', IPV6, {}, _ipv6(43, bytes([17, 2, 2, 1]) + bytes(4) + b'\x11' * 16)),
    ('ipv6-route-unknown', IPV6, {}, _ipv6(43, bytes([17, 1, 9, 1]) + b'\x44' * 12)),
    ('ipv6-frag', IPV6, {}, _ipv6(44, bytes([17, 0, 0, 8, 0x12, 0x34, 0x56, 0x78]))),
    ('ah', IPV6, {}, _ipv6(51, bytes([17, 4, 0, 0, 0, 0, 1, 0, 0, 0, 0, 7]) + b'\xaa' * 12)),
    ('ah-ipv4', 'internet.ah.protocol:AH', {}, bytes([17, 4, 0, 0, 0, 0, 1, 0, 0, 0, 0, 7]) + b'\xaa' * 12),
    ('mh', IPV6, {}, _ipv6(135, bytes([59, 1, 5, 0, 0, 0, 0, 1, 0x80, 0, 0, 0x10, 1, 2, 0, 0]))),
    ('hip', 'internet.hip.protocol:HIP', {'extension': True}, bytes.fromhex('3b04102100000000') + HIT),
    ('hip-param', IPV6, {}, _ipv6(139, bytes([59, 5, 1, 0x21, 0, 0, 0, 0]) + HIT
                                  + struct.pack('!HH', 63661, 4) + b'\x55' * 4)),
    ('shim6', IPV6, {}, _ipv6(140, bytes([59, 1, 0x80, 0, 0, 0, 0, 0]) + b'\x66' * 8)),
    ('esp', 'internet.esp.protocol:ESP', {}, bytes.fromhex('0000000100000002') + b'\x77' * 16),
    ('tcp', 'transport.tcp.protocol:TCP', {}, bytes.fromhex('9c409c41000000010000000060020000ffff0000020405b4')),
    ('udp', 'transport.udp.protocol:UDP', {}, bytes.fromhex('9c409c41000c000061626364')),
    ('dccp', 'transport.dccp.protocol:DCCP', {}, bytes.fromhex(
        '9c40138906008f3a0100000000000001123456782004010268656c6c6f')),
    # #3799: a DCCP-Ack carrying every option but Padding, so a cut lands inside each
    ('dccp-options', 'transport.dccp.protocol:DCCP', {}, bytes.fromhex(
        'c350138918000000070000000000000100000000000000010102200501020321060102020322040601'
        '2304060124050102032504010226050340ff27050340ff280405b22906112233442a08112233441234'
        '2b06001234562c060102030400007a7a')),
    ('sctp', 'transport.sctp.protocol:SCTP', {}, bytes.fromhex(
        '13881389deadbeef000000000003001400000001000100020000000061626364')),
    # #2673: a COOKIE ACK, then an INIT with an IPv4 Address parameter, in an IPv4
    # datagram declaring all of it, so a cut leaves its length past the data
    ('sctp-ipv4', 'internet.ipv4.protocol:IPv4', {}, bytes.fromhex(
        '450000401234000040847bcfc0000201c6336402' '13881389deadbeef00000000' '0b000004'
        '0100001c000000010000ffff0001000100000001' '00050008c0000202')),
    ('ftp', 'application.ftp.protocol:FTP', {}, b'XYZW arg\r\n'),
    ('http1', 'application.httpv1.protocol:HTTPv1', {}, b'GET / HTTP/1.1\r\n\r\n'),
    # an HTTP/2 SETTINGS frame of three settings, to TCP port 80 (#2659)
    ('httpv2-settings', 'internet.ipv4.protocol:IPv4', {}, bytes.fromhex(
        '450000431234000040067c4ac0000201c6336402' '9c40005000000001000000015010ffff00000000'
        '000012040000000000' '000100001000' '000300000064' '000400010000')),
    # the same, after the connection preface (#2665)
    ('httpv2-preface', 'internet.ipv4.protocol:IPv4', {}, bytes.fromhex(
        '4500005b1234000040067c32c0000201c6336402' '9c40005000000001000000015010ffff00000000'
        '505249202a20485454502f322e300d0a0d0a534d0d0a0d0a'
        '000012040000000000' '000100001000' '000300000064' '000400010000')),
)


def _quiet(case: unittest.TestCase) -> None:
    # a cut header warns that its length runs past the data, which is the point
    catcher = warnings.catch_warnings()
    catcher.__enter__()
    case.addCleanup(catcher.__exit__, None, None, None)
    warnings.simplefilter('ignore')


def _resolve(path: str) -> type:
    module, _, name = path.partition(':')
    return getattr(importlib.import_module(f'pcapkit.protocols.{module}'), name)


class TestShortReadRoundTrip(unittest.TestCase):
    """Pin byte-exact round trips of packets cut at every offset."""

    def setUp(self) -> None:
        _quiet(self)

    def test_every_family_cut_at_every_offset(self) -> None:
        from pcapkit.utilities.exceptions import BaseError

        for label, path, kwargs, packet in CASES:
            cls = _resolve(path)
            for keep in range(1, len(packet) + 1):
                raw = packet[:keep]
                with self.subTest(case=label, keep=keep):
                    with warnings.catch_warnings():
                        warnings.simplefilter('ignore')
                        try:
                            # NOTE: A case's keywords are state the enclosing layer hands on (#2840).
                            proto = cls._from_parent(raw, len(raw), **kwargs)  # pylint: disable=protected-access
                        except BaseError:
                            continue
                        self.assertEqual(proto.data, raw)
                        self.assertEqual(type(proto).from_data(proto.info).data, raw)
                        self.assertEqual(type(proto).from_data(proto.info.to_dict()).data, raw)

    def test_extension_header_cut_at_every_offset(self) -> None:
        # #1451: each extension header rebuilds from its own info, too
        for label, path, _, packet in CASES:
            if path != IPV6:
                continue
            cls = _resolve(path)
            for keep in range(41, len(packet) + 1):
                raw = packet[:keep]
                with self.subTest(case=label, keep=keep):
                    with warnings.catch_warnings():
                        warnings.simplefilter('ignore')
                        ipv6 = cls(raw, len(raw))
                        for ext in ipv6.extension_headers.values():
                            self.assertEqual(type(ext).from_data(ext.info).data, ext.data)
                            self.assertEqual(type(ext).from_data(ext.info.to_dict()).data, ext.data)

    def test_issue_1458_repro(self) -> None:
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        raw = bytes(12) + b'\x08'
        eth = Ethernet(raw, 13)
        self.assertEqual(Ethernet.from_data(eth.info).data, raw)
        self.assertEqual(Ethernet.from_data(eth.info.to_dict()).data, raw)
        # the value still decodes, the missing octet read as zero
        self.assertEqual(eth.info.type, 0x0800)

    def test_issue_1451_repro(self) -> None:
        # a Routing header declaring 24 octets, of which 23 are captured
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        raw = _ipv6(43, (bytes([17, 2, 0, 1]) + bytes(4) + b'\x11' * 16)[:23])
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            ipv6 = IPv6(raw, len(raw))
            ext = ipv6.extension_headers.get(43)
            self.assertIs(type(ext), IPv6_Route)
            self.assertEqual(len(ext.data), 23)
            self.assertEqual(IPv6_Route.from_data(ext.info).data, ext.data)
            self.assertEqual(IPv6.from_data(ipv6.info).data, raw)
            self.assertEqual(IPv6.from_data(ipv6.info.to_dict()).data, raw)

    def test_record_rides_in_to_dict_only_when_cut(self) -> None:
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        whole = Ethernet(bytes(14), 14)
        self.assertNotIn('__short_read__', whole.info)
        self.assertIsNone(whole.info.get('__short_read__'))

        self.assertNotIn('__short_read__', whole.info.to_dict())
        self.assertNotIn('__short_read__', list(whole.info))

        cut = Ethernet(bytes(13), 13)
        self.assertEqual(cut.info['__short_read__'], ('type', 1))
        self.assertEqual(cut.info.to_dict()['__short_read__'], ('type', 1))

        again = Ethernet.from_data(cut.info.to_dict())
        self.assertEqual(again.info['__short_read__'], ('type', 1))
        self.assertEqual(Ethernet.from_data(again.info.to_dict()).data, bytes(13))
        # a hand-written dict may carry the record as a list, which replays
        # the same
        record = dict(cut.info.to_dict(), __short_read__=['type', 1])
        self.assertEqual(Ethernet.from_data(record).data, bytes(13))

    def test_record_is_left_out_of_repr_and_dumps(self) -> None:
        import json
        import os
        import tempfile

        import dictdumper.json

        from pcapkit.dumpkit.common import make_dumper
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        # GitHub issue #2003: metadata, which ``__excluded__`` names.
        info = Ethernet(bytes(13), 13).info
        self.assertIn('__short_read__', info.to_dict())
        self.assertNotIn('__short_read__', repr(info))
        self.assertNotIn('__short_read__', str(info))
        with tempfile.TemporaryDirectory() as tmp:
            for index, value in enumerate((info, info.to_dict())):
                with self.subTest(dumped=type(value).__name__):
                    path = os.path.join(tmp, f'{index}.json')
                    make_dumper(dictdumper.json.JSON)(path)(value, name='Ethernet')
                    with open(path, encoding='utf-8') as file:
                        dumped = json.load(file)['Ethernet']
                    self.assertNotIn('__short_read__', dumped)
                    self.assertIn('dst', dumped)


class TestSchemaShortRead(unittest.TestCase):
    """Pin the schema-level record and the pack that honours it."""

    def setUp(self) -> None:
        _quiet(self)

    def test_unpack_records_and_pack_cuts(self) -> None:
        from pcapkit.protocols.link.ethernet.schema import Ethernet

        raw = bytes(range(1, 11))
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            schema = Ethernet.unpack(raw)
        self.assertEqual(schema.__dict__['__short_read__'], ('src', 4))
        self.assertEqual(bytes(schema), raw)

        schema.type = 0x86dd  # a field after the cut: still not written
        self.assertEqual(schema.pack(), raw)

    def test_whole_schema_has_no_record(self) -> None:
        from pcapkit.protocols.link.ethernet.schema import Ethernet

        schema = Ethernet.unpack(bytes(14))
        self.assertNotIn('__short_read__', schema.__dict__)
        self.assertNotIn('__short_read__', schema.to_dict())

    def test_record_survives_to_dict_and_from_dict(self) -> None:
        from pcapkit.protocols.link.ethernet.schema import Ethernet

        raw = bytes(range(1, 11))
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            dict_ = Ethernet.unpack(raw).to_dict()
        self.assertEqual(dict_['__short_read__'], ('src', 4))
        self.assertEqual(bytes(Ethernet.from_dict(dict_)), raw)


if __name__ == '__main__':
    unittest.main()
