# -*- coding: utf-8 -*-
"""#4407: IP and the transport protocols declare their rebuilds.

IPX, SCTP, T2 and UDP rebuild from their ``__rebuild_aliases__`` alone. IPv4, IPv6,
TCP and DCCP add the rows their tables cannot name, the options a cut capture fills
out and IPv6's extension headers, over ``super()._make_data(data)``. Each table gives
a field ``make`` takes under another name, or spreads a sub-model, so a keyword
beside the field it is given for is two names of one argument.

"""

import importlib
import inspect
import unittest
import warnings

from pcapkit.utilities.exceptions import UnexpectedKeyword

#: Test tier (#1958): pure-Python control flow over octets built here, the same on every interpreter.
__tier__ = 'LATEST'

P = 'pcapkit.protocols.'

#: The protocols whose rebuild is their table alone.
DECLARED = {'internet.ipx': 'IPX', 'transport.sctp': 'SCTP', 'transport.t2': 'T2', 'transport.udp': 'UDP'}

#: The protocols whose rebuild is their table and a short override over it.
OVERRIDDEN = {'internet.ipv4': 'IPv4', 'internet.ipv6': 'IPv6', 'transport.dccp': 'DCCP', 'transport.tcp': 'TCP'}


def klass(module: 'str', name: 'str') -> 'type':
    """Import ``name`` from the ``protocol`` module of the package ``module``."""
    return getattr(importlib.import_module(f'{P}{module}.protocol'), name)


def parsed(cls: 'type', **fields: 'object') -> 'tuple[bytes, object]':
    """The octets ``cls`` builds from ``fields``, and their parse."""
    octets = bytes(cls.from_fields(**fields))
    return octets, cls(octets)


def without(data: 'dict', *keys: 'str') -> 'dict':
    """``data`` but ``keys``."""
    return {key: value for key, value in data.items() if key not in keys}


class DeclarationTests(unittest.TestCase):
    """Which classes rebuild from a table alone, and which add rows over it."""

    def test_a_table_alone(self) -> 'None':
        for module, name in DECLARED.items():
            with self.subTest(name=name):
                cls = klass(module, name)
                self.assertIn('__rebuild_aliases__', vars(cls))
                self.assertNotIn('_make_data', vars(cls))

    def test_a_table_and_a_short_override(self) -> 'None':
        for module, name in OVERRIDDEN.items():
            with self.subTest(name=name):
                cls = klass(module, name)
                self.assertIn('__rebuild_aliases__', vars(cls))
                self.assertIn('super()._make_data(data)', inspect.getsource(vars(cls)['_make_data']))


class InternetRebuildTests(unittest.TestCase):
    """IPX converts its addresses, and IPv4 and IPv6 rename and spread their fields."""

    def test_ipx_gives_each_address_as_its_octets(self) -> 'None':
        from pcapkit.protocols.internet.ipx.protocol import IPX

        dst, src = bytes(range(12)), bytes(range(12, 24))
        octets, proto = parsed(IPX, count=1, type=17, dst=dst, src=src, payload=b'ab')
        made = IPX._make_data(proto.info)
        self.assertEqual((made['dst'], made['src'], made['total_length']), (dst, src, proto.info.len))
        self.assertNotIn('len', made)
        data = proto.info.to_dict()
        self.assertEqual(bytes(IPX.from_data(data)), octets)
        with self.assertRaisesRegex(UnexpectedKeyword, "'total_length' and 'len'"):
            IPX.from_data({**data, 'total_length': 32})

    def test_ipv4_spreads_its_tos_and_flags(self) -> 'None':
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        octets, proto = parsed(IPv4, id=5, df=True, offset=3, ttl=64, protocol=17,
                               src='10.0.0.1', dst='10.0.0.2', tos_pre=1, payload=b'ab')
        info = proto.info
        made = IPv4._make_data(info)
        self.assertEqual((made['tos_pre'], made['tos_del'], made['df'], made['mf'], made['reserved']),
                         (info.tos.pre, info.tos['del'], True, False, 0))
        self.assertEqual((info.offset, made['offset'], made['total_length']), (24, 3, info.len))
        for name in ('tos', 'flags', 'len', 'version', 'hdr_len'):
            self.assertNotIn(name, made)
        data = info.to_dict()
        self.assertEqual(bytes(IPv4.from_data(data)), octets)
        with self.assertRaisesRegex(UnexpectedKeyword, "'df' and 'flags.df'"):
            IPv4.from_data({**data, 'df': False})
        # NOTE: A sub-model left out leaves each keyword it spreads over to ``make``'s default.
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            rebuilt = IPv4.from_data(without(data, 'tos'))
        self.assertEqual(bytes(rebuilt), bytes(IPv4.from_fields(**without(made, 'tos_pre'))))

    def test_ipv6_renames_and_rebuilds_its_payload(self) -> 'None':
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        octets, proto = parsed(IPv6, traffic_class=3, flow_label=7, next=59, hop_limit=9,
                               src='::1', dst='::2', payload=b'ab')
        info = proto.info
        made = IPv6._make_data(info)
        self.assertEqual((made['traffic_class'], made['flow_label'], made['hop_limit'], made['payload_length']),
                         (3, 7, 9, 2))
        self.assertEqual(bytes(made['payload']), b'ab')
        for name in ('class', 'label', 'limit', 'version', 'hdr_len'):
            self.assertNotIn(name, made)
        data = info.to_dict()
        self.assertEqual(bytes(IPv6.from_data(data)), octets)
        with self.assertRaisesRegex(UnexpectedKeyword, "'hop_limit' and 'limit'"):
            IPv6.from_data({**data, 'hop_limit': 9})
        # NOTE: A renamed field left out takes the default of the keyword it stands for.
        self.assertEqual(bytes(IPv6.from_data(without(data, 'limit'))),
                         bytes(IPv6.from_fields(**without(made, 'hop_limit', 'payload'), payload=b'ab')))


class TransportRebuildTests(unittest.TestCase):
    """TCP renames its fields and spreads its flags; the rest give theirs as they are."""

    def test_tcp_gives_the_ack_number_and_the_ack_flag_apart(self) -> 'None':
        from pcapkit.protocols.transport.tcp.protocol import TCP

        octets, proto = parsed(TCP, srcport=1, dstport=2, seq_no=3, ack_no=4, ack=True, syn=True,
                               window=5, urgent=6, payload=b'ab')
        made = TCP._make_data(proto.info)
        self.assertEqual((made['seq_no'], made['ack_no'], made['ack'], made['syn'], made['window'], made['urgent']),
                         (3, 4, True, True, 5, 6))
        for name in ('seq', 'flags', 'window_size', 'urgent_pointer', 'hdr_len'):
            self.assertNotIn(name, made)
        data = proto.info.to_dict()
        self.assertEqual(bytes(TCP.from_data(data)), octets)
        with self.assertRaisesRegex(UnexpectedKeyword, "'seq_no' and 'seq'"):
            TCP.from_data({**data, 'seq_no': 3})
        # NOTE: A Window left out takes ``make``'s, as a header built afresh does.
        rebuilt = TCP.from_data(without(data, 'window_size'))
        self.assertEqual(rebuilt.info.window_size, 65535)

    def test_udp_gives_its_length_and_its_options(self) -> 'None':
        from pcapkit.protocols.transport.udp.protocol import UDP

        octets, proto = parsed(UDP, srcport=1, dstport=2, payload=b'ab')
        made = UDP._make_data(proto.info)
        self.assertEqual(made['total_length'], proto.info.len)
        self.assertNotIn('len', made)
        self.assertNotIn('options', made)
        data = proto.info.to_dict()
        self.assertEqual(bytes(UDP.from_data(data)), octets)
        with self.assertRaisesRegex(UnexpectedKeyword, "'total_length' and 'len'"):
            UDP.from_data({**data, 'total_length': 10})
        # NOTE: Options given without their checksum leave it to ``make``.
        self.assertNotIn('ocs', UDP._make_data(UDP.__data__.from_dict({**data, 'options': None})))
        self.assertEqual(bytes(UDP.from_data({**data, 'options': None})), octets)

    def test_sctp_gives_a_trailer_only_where_the_data_holds_one(self) -> 'None':
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        octets, proto = parsed(SCTP, srcport=1, dstport=2, vtag=3)
        made = SCTP._make_data(proto.info)
        self.assertEqual(sorted(made), ['chksum', 'chunks', 'dstport', 'srcport', 'vtag'])
        self.assertEqual(bytes(SCTP.from_data(proto.info.to_dict())), octets)
        edited = SCTP.__data__.from_dict({**proto.info.to_dict(), 'trailer': b'\x00\x00'})
        self.assertEqual(SCTP._make_data(edited)['trailer'], b'\x00\x00')

    def test_t2_gives_ports_only_where_the_data_holds_them(self) -> 'None':
        from pcapkit.protocols.transport.t2.protocol import T2

        for aid, keys in ((0x41, ['aid', 'dstport', 'payload', 'srcport']), (0x31, ['aid', 'payload'])):
            with self.subTest(aid=aid):
                octets, proto = parsed(T2, aid=aid)
                self.assertEqual(sorted(T2._make_data(proto.info)), keys)
                self.assertEqual(bytes(T2.from_data(proto.info.to_dict())), octets)

    def test_dccp_leaves_the_fields_its_type_lacks_to_make(self) -> 'None':
        from pcapkit.protocols.transport.dccp.protocol import DCCP

        octets, proto = parsed(DCCP, srcport=1, dstport=2, type=0, seq=5, service_code=7, payload=b'ab')
        made = DCCP._make_data(proto.info)
        self.assertEqual(made['service_code'], 7)
        for name in ('ack', 'ack_reserved', 'reset_code', 'reset_data', 'hdr_len'):
            self.assertNotIn(name, made)
        self.assertEqual((made['type'], made['x']), (proto.info.type, proto.info.x))
        self.assertEqual(bytes(DCCP.from_data(proto.info.to_dict())), octets)


if __name__ == '__main__':
    unittest.main()
