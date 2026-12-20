# -*- coding: utf-8 -*-
"""BGP-1 over TCP port 179 (#3749).

A ``BGPv1`` layer reads a message of RFC 1105, its 8-octet header and an OPEN, an
UPDATE and a NOTIFICATION by their fields, a KEEPALIVE and an OPEN CONFIRM as the
header alone, and rebuilds byte for byte. The family base gives it octets whose
two-octet Marker is all ones, Length 8 to 1024, Version 1 and Type 1 to 5, unless a
``BGPContext`` names a later version, whose Marker need be all ones only in an OPEN
or with no authentication (RFC 1163 and RFC 1267, section 4.1); fields under
``version=1``; and its data model. Each rule of RFC 1105 refuses where nothing more
is laid out, and warns on a parse and refuses on a construction otherwise. Every
octet string is built here.

"""
from __future__ import annotations

import struct
import unittest
import warnings

from tests._support import mimic

#: Test tier (#1958): hand-picked round-trip cases, not a sweep.
__tier__ = 'ALL'


def msg(type_: int, body: bytes = b'', *, marker: bytes = b'\xff\xff', length: 'int | None' = None,
        version: int = 1) -> bytes:
    """A message of ``type_`` carrying ``body``, of a Hold Time of 180 (RFC 1105 section 3.1)."""
    return marker + struct.pack('!HBBH', 8 + len(body) if length is None else length, version, type_, 180) + body


def update(*, gateway: bytes = bytes((10, 0, 0, 1)), path: bytes = b'\x01\xfd\xe8\x05\x00\xc8',
           nets: 'int | None' = None, routes: bytes = b'\x0a\x00\x00\x00\xff\xff\x0b\x00\x00\x00\x00\x0a') -> bytes:
    """An UPDATE of AS path ``path``, pairs of a Direction and an AS Number (RFC 1105 section 3.4)."""
    count = struct.pack('!H', len(routes) // 6 if nets is None else nets)
    return msg(2, gateway + bytes((len(path) // 3,)) + path + count + routes)


#: One message of each Type RFC 1105 section 3.1 defines, and the fields it reads.
MESSAGES = {
    'OPEN': (msg(1, b'\xfd\xe8\x02\x00'),
             {'my_as': 65000, 'link_type': 2, 'authentication_code': 0, 'authentication_data': b''}),
    'UPDATE': (update(), {'gateway': '10.0.0.1', 'as_count': 2, 'net_count': 2}),
    'NOTIFICATION': (msg(3, b'\x00\x04\x00\x01\xab\xcd'), {'opcode': 4, 'subcode': 1, 'data': b'\xab\xcd'}),
    'KEEPALIVE': (msg(4), {}),
    'OPEN CONFIRM': (msg(5), {}),
}

#: Messages each rule of RFC 1105 refuses, as nothing past them is laid out.
REFUSED = {
    'a Length below the header': (msg(4, length=7), r'invalid length: 7'),
    'a Length past the octets': (msg(4, length=9), r'length 9 past the 8 octet\(s\)'),
    'an OPEN short of its fields': (msg(1, b'\xfd\xe8\x02'), r'\[Type 1\] invalid length: 11'),
    'a Version other than 1': (msg(4, version=2), r'unsupported version: 2'),
    'an AS path past the message': (msg(2, b'\x0a\x00\x00\x01\x02\x01\x00\x01\x00\x00'), r'AS path runs past'),
    'an update error with no subcode': (msg(3, b'\x00\x04\x00'), r'subcode runs past'),
}

#: Messages each rule of RFC 1105 warns of on a parse, and refuses on a construction.
WARNED = {
    'a Marker not all ones': (msg(4, marker=b'\xff\xfe'), r'invalid marker: fffe'),
    'a Type other than 1 to 5': (msg(6), r'invalid message type: 6'),
    'a Length over 1024': (msg(1, b'\xfd\xe8\x02\x01' + bytes(1013)), r'\[Type 1\] invalid length: 1025'),
    'a KEEPALIVE of a Length other than 8': (msg(4, b'\x00'), r'\[Type 4\] invalid length: 9'),
    'an OPEN CONFIRM of a Length other than 8': (msg(5, b'\x00'), r'\[Type 5\] invalid length: 9'),
    'a Link Type other than 0 to 3': (msg(1, b'\xfd\xe8\x04\x00'), r'invalid link type: 4'),
    'Authentication Data with no Code': (msg(1, b'\xfd\xe8\x02\x00\xaa'), r'Authentication Data, with no'),
    'a Gateway that is no host address': (update(gateway=bytes(4)), r'Gateway is no host address'),
    'an AS count of zero': (update(path=b''), r'invalid AS count: 0'),
    'a Direction other than 1 to 5': (update(path=b'\x06\x00\x01'), r'invalid direction code: 6'),
    'an EGP_LINK before the end': (update(path=b'\x04\x00\x01\x01\x00\x02'), r'direction 4 before the end'),
    'an AS twice in the AS path': (update(path=b'\x01\x00\x01\x02\x00\x01'), r'routing loop: AS 1'),
    'a Net Count above the pairs': (update(nets=3), r'invalid Net Count: 3 for 12 octet\(s\)'),
    'a Net Count below the pairs': (update(nets=1), r'invalid Net Count: 1 for 12 octet\(s\)'),
    'a Network that is no network number': (update(routes=b'\x0a\x00\x00\x01\x00\x01'), r'is no network number'),
    'an Opcode other than 1 to 10': (msg(3, b'\x00\x0b'), r'invalid opcode: 11'),
    'a subcode other than 1 to 8': (msg(3, b'\x00\x04\x00\x09'), r'invalid subcode: 9'),
    'Data of another length than its Opcode gives': (msg(3, b'\x00\x0a\x00'), r'1 octet\(s\) of data for opcode 10'),
    'no Data for opcode 1': (msg(3, b'\x00\x01'), r'0 octet\(s\) of data for opcode 1$'),
    'one octet of Data for opcode 6': (msg(3, b'\x00\x06\x00'), r'1 octet\(s\) of data for opcode 6$'),
    'no Data for opcode 7': (msg(3, b'\x00\x07'), r'0 octet\(s\) of data for opcode 7$'),
    'no Data for opcode 8': (msg(3, b'\x00\x08'), r'0 octet\(s\) of data for opcode 8$'),
}

#: A KEEPALIVE of a later version whose Marker opens as a BGP-1 header does but for
#: its Length and Type, as RFC 1163 and RFC 1267, section 4.1 allow but in an OPEN.
LATER = b'\xff\xff\x12\x34\x01' + b'\x77' * 11 + struct.pack('!HB', 19, 4)


class BGPv1Tests(unittest.TestCase):
    """Each message of RFC 1105, its rules, and the family base's dispatch to it."""

    def test_each_message_rebuilds_byte_for_byte(self) -> None:
        from pcapkit.protocols.application.bgpv1 import BGPv1

        for name, (octets, fields) in MESSAGES.items():
            with self.subTest(message=name), warnings.catch_warnings():
                warnings.simplefilter('error')
                layer = BGPv1(octets)
                info = layer.info
                self.assertEqual((info.version, info.hold_time, info.length), (1, 180, len(octets)))
                self.assertEqual((layer.name, layer.type, layer.length),
                                 ('Border Gateway Protocol', info.type, len(octets)))
                for key, value in fields.items():
                    self.assertEqual(str(getattr(info.message, key)), str(value))
                self.assertEqual(BGPv1.from_data(info).data, octets)
                self.assertEqual(BGPv1.from_data(info).info, info)
                self.assertEqual(BGPv1(**BGPv1._make_data(info)).data, octets)  # pylint: disable=protected-access

    def test_update_reads_each_pair(self) -> None:
        from pcapkit.protocols.application.bgpv1 import BGPv1

        message = BGPv1(MESSAGES['UPDATE'][0]).info.message
        self.assertEqual([(hop.direction, hop.as_number) for hop in message.as_path], [(1, 65000), (5, 200)])
        self.assertEqual([(str(route.network), route.metric) for route in message.networks],
                         [('10.0.0.0', 0xFFFF), ('11.0.0.0', 10)])
        built = BGPv1(type=2, hold_time=180, message={
            'gateway': '10.0.0.1', 'as_path': [{'direction': 1, 'as_number': 65000}, {'direction': 5, 'as_number': 200}],
            'networks': [{'network': '10.0.0.0', 'metric': 0xFFFF}, {'network': '11.0.0.0', 'metric': 10}]})
        self.assertEqual(built.data, MESSAGES['UPDATE'][0])

    def test_a_cut_at_every_octet_is_refused_on_its_own(self) -> None:
        from pcapkit.protocols.application.bgpv1 import BGPv1
        from pcapkit.utilities.exceptions import ProtocolError

        for name, (octets, _) in MESSAGES.items():
            for size in range(1, len(octets)):
                with self.subTest(message=name, size=size), self.assertRaisesRegex(
                        ProtocolError, r'^BGP-1: (invalid format: \d+ octet\(s\) for the header'
                                       r'|length \d+ past the \d+ octet\(s\) on the wire)$'):
                    BGPv1(octets[:size])

    def test_each_refusal(self) -> None:
        from pcapkit.protocols.application.bgpv1 import BGPv1
        from pcapkit.utilities.exceptions import ProtocolError

        for name, (octets, pattern) in REFUSED.items():
            with self.subTest(rule=name), self.assertRaisesRegex(ProtocolError, pattern):
                BGPv1(octets)

    def test_each_warning_and_its_construction(self) -> None:
        from pcapkit.protocols.application.bgpv1 import BGPv1
        from pcapkit.utilities.exceptions import ProtocolError
        from pcapkit.utilities.warnings import ProtocolWarning

        for value in (None, 'wireshark', 'dpkt', 'scapy'):
            for name, (octets, pattern) in WARNED.items():
                with self.subTest(rule=name, mimic=value), mimic(value):
                    with self.assertWarnsRegex(ProtocolWarning, pattern):
                        info = BGPv1(octets).info
                    with self.assertWarnsRegex(ProtocolWarning, pattern):
                        self.assertEqual(BGPv1.from_data(info).data, octets)
                    with self.assertRaisesRegex(ProtocolError, pattern):
                        BGPv1(**{**BGPv1._make_data(info), 'total_length': None})  # pylint: disable=protected-access

    def test_a_net_count_off_the_pairs_keeps_the_networks_raw(self) -> None:
        from pcapkit.protocols.application.bgpv1 import BGPv1
        from pcapkit.utilities.warnings import ProtocolWarning

        routes = update()[-12:]
        for nets in (1, 3):
            octets = update(nets=nets)
            with self.subTest(nets=nets):
                with self.assertWarnsRegex(ProtocolWarning, rf'invalid Net Count: {nets} for 12 octet\(s\)'):
                    info = BGPv1(octets).info
                self.assertEqual((info.message.net_count, info.message.networks), (nets, routes))
                with self.assertWarnsRegex(ProtocolWarning, rf'invalid Net Count: {nets} for 12 octet\(s\)'):
                    self.assertEqual(BGPv1.from_data(info).data, octets)

    def test_make_refuses_what_does_not_fit(self) -> None:
        from pcapkit.protocols.application.bgpv1 import BGPv1
        from pcapkit.utilities.exceptions import ProtocolError

        for fields, pattern in (({'marker': b'\xff'}, r'marker'), ({'total_length': 9}, r'length 9 is not'),
                                ({'hold_time': 65536}, r'hold time'), ({'type': 3, 'message': {'opcode': 4}},
                                                                         r'subcode None for opcode 4'),
                                ({'type': 3, 'message': {'subcode': 1}}, r'subcode 1 for opcode 10'),
                                ({'type': 2, 'message': {'as_count': 2}}, r'AS count 2 is not the 0'),
                                ({'type': 2, 'message': {'networks': [{'network': '10.0.0.0'}], 'net_count': 2}},
                                 r'Net Count 2 is not the 1 pair'),
                                ({'type': 2, 'message': {'gateway': 'x'}}, r'Gateway invalid'),
                                ({'type': 1, 'message': 5}, r'invalid message: 5')):
            with self.subTest(fields=fields), self.assertRaisesRegex(ProtocolError, pattern):
                BGPv1(**fields)

    def test_make_refuses_a_key_no_builder_reads(self) -> None:
        """In an AS path pair and in a network pair too (#3572)."""
        from pcapkit.protocols.application.bgpv1 import BGPv1
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        for message, pattern in (
                ({'gateway': '10.0.0.1', 'as_path': [{'direction': 1, 'as_number': 1, 'bogus': 1}]},
                 r"AS path unexpected keyword\(s\): 'bogus'"),
                ({'gateway': '10.0.0.1', 'as_path': [{'direction': 1, 'as_number': 1}],
                  'networks': [{'network': '10.0.0.0', 'x': 1}]}, r"networks unexpected keyword\(s\): 'x'")):
            with self.subTest(message=message), self.assertRaisesRegex(UnexpectedKeyword,
                                                                       rf'^BGP-1: \[Type 2\] {pattern}$'):
                BGPv1(type=2, message=message)

    def test_base_dispatches_on_both_paths(self) -> None:
        from pcapkit.protocols.application.bgp import BGP
        from pcapkit.protocols.application.bgp.protocol import BGPContext
        from pcapkit.protocols.application.bgpv1 import BGPv1
        from pcapkit.protocols.application.bgpv4 import BGPv4
        from pcapkit.utilities.exceptions import ProtocolError

        for name, (octets, _) in MESSAGES.items():
            for kwargs in ({}, {'context': BGPContext(version=1)}):
                with self.subTest(message=name, **kwargs):
                    layer = BGP(octets, **kwargs)
                    self.assertIs(type(layer), BGPv1)
                    self.assertIs(type(BGP.from_data(layer.info)), BGPv1)
                    self.assertEqual(BGP.from_data(layer.info).data, octets)
        with self.assertRaisesRegex(ProtocolError, r'^BGP-4: invalid format: 8 octet\(s\) for the header$'):
            BGP(MESSAGES['KEEPALIVE'][0], context=BGPContext(version=4))
        self.assertIs(type(BGP(version=1, type=5)), BGPv1)
        self.assertEqual(BGP(version=1, type=5).data, MESSAGES['OPEN CONFIRM'][0][:6] + b'\x00\x00')
        self.assertIs(type(BGP(b'\xff' * 16 + b'\x00\x13\x04')), BGPv4)
        with self.assertRaisesRegex(ProtocolError, r'^BGP-1: length 65535 past the 19 octet\(s\) on the wire$'):
            BGP(b'\xff' * 16 + b'\x00\x13\x04', version=1)
        with self.assertRaisesRegex(ProtocolError, r'^BGP-4: '):
            BGP(msg(4, version=2))
        self.assertEqual((BGPv1.id(), BGPv1(MESSAGES['KEEPALIVE'][0]).alias), (('BGP',), 'BGP-1'))

    def test_a_cut_head_through_the_base(self) -> None:
        """Six octets hold a BGP-1 Type, so BGPv1 refuses them, and five do not, so BGPv4 does."""
        from pcapkit.protocols.application.bgp import BGP
        from pcapkit.utilities.exceptions import ProtocolError

        for size, alias in ((5, 'BGP-4'), (6, 'BGP-1'), (7, 'BGP-1')):
            with self.subTest(size=size), self.assertRaisesRegex(
                    ProtocolError, rf'^{alias}: invalid format: {size} octet\(s\) for the header$'):
                BGP(MESSAGES['KEEPALIVE'][0][:size])

    def test_a_later_marker_is_read_by_a_later_version(self) -> None:
        """The member the context names, else BGPv4, each warning as without BGP-1."""
        from pcapkit.protocols.application.bgp import BGP
        from pcapkit.protocols.application.bgp.protocol import BGPContext
        from pcapkit.protocols.application.bgpv2 import BGPv2
        from pcapkit.protocols.application.bgpv3 import BGPv3
        from pcapkit.protocols.application.bgpv4 import BGPv4

        warned = [f'BGP-4: invalid marker: {LATER[:16].hex()}']
        for version, member, told in ((None, BGPv4, warned), (2, BGPv2, []), (3, BGPv3, []), (4, BGPv4, warned)):
            kwargs = {} if version is None else {'context': BGPContext(version=version)}
            with self.subTest(context=version), warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                layer = BGP(LATER, **kwargs)
                self.assertEqual((type(layer), layer.data), (member, LATER))
                self.assertEqual([str(item.message) for item in caught], told)

    def test_the_header_guess_and_the_context(self) -> None:
        """Each of the Marker, Length, Version and Type decides, and a later context wins."""
        from pcapkit.protocols.application.bgp import BGP
        from pcapkit.protocols.application.bgp.protocol import BGPContext

        def head(length: int, type_: int, *, marker: bytes = b'\xff\xff', version: int = 1) -> bytes:
            return marker + struct.pack('!HBB', length, version, type_) + b'\x77' * 14

        for octets, guessed in ((head(8, 1), 1), (head(1024, 5), 1), (head(7, 4), 4), (head(1025, 4), 4),
                                (head(19, 0), 4), (head(19, 6), 4), (head(19, 4, marker=b'\xff\xfe'), 4),
                                (head(19, 4, version=2), 4), (head(19, 4)[:5], 4)):
            for version in (None, 1, 2, 3, 4):
                context = None if version is None else BGPContext(version=version)
                with self.subTest(head=octets.hex(), context=version):
                    self.assertEqual(BGP._version_of(octets, context),  # pylint: disable=protected-access
                                     guessed if version is None else version)

    def test_messages_in_one_segment(self) -> None:
        from pcapkit.protocols.application.bgpv1 import BGPv1
        from pcapkit.protocols.misc.raw import Raw

        layer = BGPv1(MESSAGES['KEEPALIVE'][0] + MESSAGES['OPEN'][0] + b'\xff\xff\x00')
        self.assertIs(type(layer.payload), BGPv1)
        self.assertEqual(int(layer.payload.info.type), 1)
        self.assertIs(type(layer.payload.payload), Raw)


if __name__ == '__main__':
    unittest.main()
