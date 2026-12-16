# -*- coding: utf-8 -*-
"""GitHub issue #2982: RIPng messages and their route table entries.

``RIPng`` reads RFC 2080's message at UDP port 521: a Request or a Response of route
table entries, one of metric ``0xFF`` a next hop (RFC 2080, section 2.1.1). A rule
broken warns on a parse and a rebuild and is refused on a construction; under
``PCAPKIT_MIMIC`` Wireshark reads and builds it silently, and DPKT and Scapy, whose
``RIPng`` ``scapy.all`` does not load, are as unset. The Wireshark mimic replays
where tshark 5.0.0 marks a frame measured malformed. Every octet string is built
here, and every message rebuilds byte-exactly.

"""

import ipaddress
import struct
import unittest

from tests._support import VALUES, collect_protocol_warnings, mimic

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'


def header(command: 'int', version: 'int' = 1, reserved: 'int' = 0) -> 'bytes':
    """The header of a RIPng message."""
    return struct.pack('!BBH', command, version, reserved)


def rte(prefix: 'str' = '::', tag: 'int' = 0, prefix_len: 'int' = 0, metric: 'int' = 1) -> 'bytes':
    """A route table entry (RFC 2080, section 2.1)."""
    return ipaddress.IPv6Address(prefix).packed + struct.pack('!HBB', tag, prefix_len, metric)


def udp(payload: 'bytes', port: 'int' = 521) -> 'bytes':
    """A UDP datagram of ``payload`` to and from ``port``."""
    return struct.pack('!HHHH', port, port, 8 + len(payload), 0) + payload


#: A route to 2001:db8::/32, tagged 7.
ROUTE = rte('2001:db8::', 7, 32, 1)
#: A next hop entry for fe80::1.
NEXT_HOP = rte('fe80::1', 0, 0, 0xFF)
#: A Response of a next hop and the route through it.
RESPONSE = header(2) + NEXT_HOP + ROUTE

#: A message breaking each rule a parse warns of, and its warning.
RULES = (
    ('must-be-zero', header(2, reserved=1) + ROUTE, 'RIPng: must-be-zero field: 0x0001'),
    ('prefix length 129', header(2) + rte(prefix_len=129), 'RIPng: entry 0: invalid prefix length: 129'),
    ('Response metric 0', header(2) + rte(metric=0), 'RIPng: entry 0: invalid metric: 0'),
    ('Response metric 17', header(2) + rte(metric=17), 'RIPng: entry 0: invalid metric: 17'),
    ('next hop with a route tag and a prefix length', header(2) + rte(tag=1, prefix_len=3, metric=0xFF),
     'RIPng: entry 0: next hop with route tag 1 and prefix length 3'),
    ('next hop in a Request', header(1) + rte(tag=1, metric=0xFF),
     'RIPng: entry 0: next hop with route tag 1 and prefix length 0'),
)


class RIPngTests(unittest.TestCase):
    """The RFC 2080 message."""

    def test_a_response_reads_each_entry(self) -> 'None':
        from pcapkit.const.rip.ripng_command import RIPngCommand
        from pcapkit.protocols.application.ripng.protocol import RIPng

        with collect_protocol_warnings() as messages:
            layer = RIPng(RESPONSE)
        self.assertEqual(messages, [])
        info = layer.info
        self.assertEqual((info.command, info.version, info.reserved, layer.command, layer.length),
                         (RIPngCommand.Response, 1, 0, RIPngCommand.Response, 44))
        self.assertEqual([(str(entry.prefix), entry.route_tag, entry.prefix_len, entry.metric)
                          for entry in info.entries], [('fe80::1', 0, 0, 0xFF), ('2001:db8::', 7, 32, 1)])
        self.assertEqual(RIPng.from_data(info).data, RESPONSE)
        self.assertEqual(RIPng.from_fields(command=RIPngCommand.Response, entries=[
            {'prefix': 'fe80::1', 'metric': 0xFF},
            {'prefix': '2001:db8::', 'route_tag': 7, 'prefix_len': 32, 'metric': 1}]).data, RESPONSE)

    def test_a_request_for_the_whole_table_is_its_default_entry(self) -> 'None':
        """RFC 2080, section 2.4.1: prefix 0, prefix length 0 and metric 16; a Request's metric is not checked."""
        from pcapkit.protocols.application.ripng.protocol import RIPng

        whole = header(1) + rte(metric=16)
        self.assertEqual(RIPng.from_fields(command=1, entries=[{}]).data, whole)
        self.assertEqual(RIPng.from_fields().data, header(1))
        for metric in (16, 0, 17):
            octets = header(1) + rte(metric=metric)
            with self.subTest(metric=metric):
                with collect_protocol_warnings() as messages:
                    rebuilt = RIPng.from_data(RIPng(octets).info).data
                    built = RIPng.from_fields(command=1, entries=[{'metric': metric}]).data
                self.assertEqual((rebuilt, built, messages), (octets, octets, []))

    def test_a_command_with_no_format_keeps_its_body(self) -> 'None':
        """RFC 2080, section 2.1, gives commands 1 and 2 alone; IANA lists 3 to 255 unassigned."""
        from pcapkit.protocols.application.ripng.protocol import RIPng

        for command in (0, 3, 255):
            octets = header(command) + b'junk'
            with self.subTest(command=command):
                with collect_protocol_warnings() as messages:
                    layer = RIPng(octets)
                    rebuilt = RIPng.from_data(layer.info).data
                    built = RIPng.from_fields(command=command, payload=b'junk').data
                self.assertEqual((layer.length, layer.info.entries, int(layer.info.command)), (4, (), command))
                self.assertEqual((str(layer.protochain), layer.payload.data), ('RIPng:Raw', b'junk'))
                self.assertEqual((rebuilt, built, messages), (octets, octets, []))

    def test_make_takes_an_enum_or_an_int(self) -> 'None':
        from pcapkit.const.rip.ripng_command import RIPngCommand
        from pcapkit.protocols.application.ripng.protocol import RIPng

        for command in (RIPngCommand.Request, 1):
            with self.subTest(command=command):
                self.assertEqual(RIPng.from_fields(command=command, entries=[{'metric': 16}]).data,
                                 header(1) + rte(metric=16))

    def test_make_refuses_what_would_not_read_back(self) -> 'None':
        from pcapkit.protocols.application.ripng.protocol import RIPng
        from pcapkit.utilities.exceptions import ProtocolError

        for fields, message in (
                ({'version': 2}, 'invalid version: 2'),
                ({'version': True}, 'invalid version: True'),
                ({'command': 'Request'}, "invalid command: 'Request'"),
                ({'command': 256}, 'invalid command: 256'),
                ({'command': 3, 'entries': [{}]}, 'command 3 carries no entries'),
                ({'command': 2, 'entries': [5]}, 'invalid entry 0: 5'),
                ({'command': 2, 'entries': [{'afi': 2}]}, 'invalid entry 0: unknown field(s) afi'),
                ({'command': 2, 'entries': [{'prefix': '192.0.2.0'}]}, "invalid entry 0 prefix: '192.0.2.0'"),
                ({'command': 2, 'entries': [{'route_tag': 0x10000}]}, 'invalid entry 0 route tag: 65536'),
                ({'command': 2, 'entries': [{'prefix_len': 256}]}, 'invalid entry 0 prefix length: 256'),
                ({'command': 2, 'entries': [{'metric': 256}]}, 'invalid entry 0 metric: 256'),
                ({'command': 2, 'reserved': 0x10000}, 'invalid reserved: 65536'),
        ):
            with self.subTest(fields=fields):
                with self.assertRaises(ProtocolError) as context:
                    RIPng.from_fields(**fields)
                self.assertEqual(str(context.exception), f'RIPng: {message}')


class RefusalTests(unittest.TestCase):
    """A message RIPng does not read is refused, and is ``Raw`` behind UDP, quietly, under every mimic."""

    def test_a_version_other_than_1_is_refused(self) -> 'None':
        """RFC 2080, section 2.1, gives version 1 alone."""
        from pcapkit.protocols.application.ripng.protocol import RIPng
        from pcapkit.protocols.transport.udp.protocol import UDP
        from pcapkit.utilities.exceptions import ProtocolError

        for version in (0, 2, 255):
            octets = header(1, version) + rte(metric=16)
            message = f'RIPng: invalid version: {version}'
            for value in VALUES:
                with self.subTest(version=version, mimic=value):
                    with mimic(value), self.assertRaises(ProtocolError) as context:
                        RIPng(octets)
                    self.assertEqual(str(context.exception), message)
                    with mimic(value), self.assertNoLogs('pcapkit', level='DEBUG'), \
                            collect_protocol_warnings() as messages:
                        layer = UDP(udp(octets))
                    self.assertEqual((str(layer.protochain), layer.payload.info.error, messages),
                                     ('UDP:Raw', message, []))

    def test_octets_on_the_wire_ending_inside_an_entry_are_refused(self) -> 'None':
        """A capture cut of the same octets, the datagram whole on the wire, is read as captured (#2880)."""
        from pcapkit.protocols.application.ripng.protocol import RIPng
        from pcapkit.protocols.transport.udp.protocol import UDP

        for size in (5, 23, 25, 43):
            message = (f'RIPng: {size - 4} octet(s) of entries on the wire, '
                       'not a whole number of 20-octet entries')
            for value in VALUES:
                with self.subTest(size=size, mimic=value):
                    with mimic(value), self.assertNoLogs('pcapkit', level='DEBUG'), \
                            collect_protocol_warnings() as messages:
                        layer = UDP(udp(RESPONSE[:size]))
                    self.assertEqual((str(layer.protochain), layer.payload.info.error, messages),
                                     ('UDP:Raw', message, []))
            with self.subTest(size=size, captured=True):
                with collect_protocol_warnings() as messages:
                    layer = UDP(udp(RESPONSE)[:8 + size])
                    rebuilt = RIPng.from_data(layer.payload.info).data
                self.assertIsInstance(layer.payload, RIPng)
                self.assertEqual((layer.payload.data, rebuilt, messages), (RESPONSE[:size], RESPONSE[:size], []))
        for octets in (header(2)[:2], header(2)[:3]):
            with self.subTest(octets=octets.hex()):
                with collect_protocol_warnings() as messages:
                    layer = UDP(udp(octets))
                self.assertEqual((str(layer.protochain), messages), ('UDP:Raw', []))


class CutTests(unittest.TestCase):
    """Every cut of a message on its own reads as captured, quietly, and rebuilds byte-exactly (#2880)."""

    def test_every_cut_rebuilds_as_captured(self) -> 'None':
        from pcapkit.protocols.application.ripng.protocol import RIPng

        for octets in (RESPONSE, header(1) + rte(metric=16), header(3) + b'junk'):
            for size in range(1, len(octets) + 1):
                cut = octets[:size]
                with self.subTest(octets=octets.hex(), size=size):
                    with collect_protocol_warnings() as messages:
                        rebuilt = RIPng.from_data(RIPng(cut).info).data
                    self.assertEqual((rebuilt, messages), (cut, []))


class RuleTests(unittest.TestCase):
    """Each rule a parse warns of, under each mimic: Wireshark reads and builds it silently.

    DPKT has no RIPng dissector, and ``scapy.all`` does not load Scapy 2.8.0's, so both
    are as unset.

    """

    def test_each_rule_under_each_mimic(self) -> 'None':
        from pcapkit.protocols.application.ripng.protocol import RIPng
        from pcapkit.utilities.exceptions import ProtocolError

        for label, octets, message in RULES:
            for value in VALUES:
                expected = [] if value == 'wireshark' else [message]
                with self.subTest(case=label, mimic=value), mimic(value):
                    with collect_protocol_warnings() as parsed:
                        layer = RIPng(octets)
                    self.assertEqual(parsed, expected)
                    with collect_protocol_warnings() as rebuilt:
                        self.assertEqual(RIPng.from_data(layer.info).data, octets)
                    self.assertEqual(rebuilt, expected)
                    fields = RIPng._make_data(layer.info)  # pylint: disable=protected-access
                    if value == 'wireshark':
                        with collect_protocol_warnings() as made:
                            self.assertEqual(RIPng.from_fields(**fields).data, octets)
                        self.assertEqual(made, [])
                    else:
                        with self.assertRaises(ProtocolError) as context:
                            RIPng.from_fields(**fields)
                        self.assertEqual(str(context.exception), message)


class WiresharkReplayTests(unittest.TestCase):
    """The Wireshark mimic warns where tshark 5.0.0 marks a frame measured ``Malformed Packet``, behind UDP port 521.

    A frame cut by the capture holds the whole datagram on the wire.

    """

    #: The message, its octets captured, and whether it is malformed.
    READ = (
        ('Request', header(1) + rte(metric=16), None, False),
        ('Response', header(2) + NEXT_HOP + ROUTE, None, False),
        ('must-be-zero', header(2, reserved=1) + ROUTE, None, False),
        ('prefix length 129', header(2) + rte(prefix_len=129), None, False),
        ('metric 17', header(2) + rte(metric=17), None, False),
        ('next hop with a route tag and a prefix length', header(2) + rte(tag=1, prefix_len=3, metric=0xFF), None,
         False),
        ('command 3', header(3) + b'junk', None, True),
        ('Response cut at 30', header(2) + ROUTE * 2, 30, False),
    )

    #: Frames UDP keeps as ``Raw``, with the error each holds: tshark reads the first
    #: silently, as the Version row has it, and marks the rest malformed.
    REFUSED = (
        ('version 2', header(1, 2) + ROUTE, 'RIPng: invalid version: 2'),
        ('an entry and an octet', header(1) + ROUTE + b'x',
         'RIPng: 21 octet(s) of entries on the wire, not a whole number of 20-octet entries'),
        ('5 octets', header(2) + bytes(1),
         'RIPng: 1 octet(s) of entries on the wire, not a whole number of 20-octet entries'),
        ('3 octets', header(2)[:3], 'RIPng: 3 octet(s) on the wire, short of its 4-octet header'),
        ('2 octets', header(2)[:2], 'RIPng: 2 octet(s) on the wire, short of its 4-octet header'),
    )

    def test_each_frame_tshark_reads(self) -> 'None':
        from pcapkit.protocols.application.ripng.protocol import RIPng
        from pcapkit.protocols.transport.udp.protocol import UDP

        for label, octets, captured, malformed in self.READ:
            datagram = udp(octets)[:None if captured is None else 8 + captured]
            expected = ([f'RIPng: a read of octets 4 to 23 runs past the {len(octets)}-octet message, '
                         'which Wireshark marks malformed'] if malformed else [])
            with self.subTest(case=label):
                with mimic('wireshark'), collect_protocol_warnings() as messages:
                    layer = UDP(datagram)
                self.assertIsInstance(layer.payload, RIPng)
                self.assertEqual(messages, expected)

    def test_a_message_on_its_own_ends_with_its_data(self) -> 'None':
        """A read of its header past it is marked malformed, as tshark marks a frame of those octets alone."""
        from pcapkit.protocols.application.ripng.protocol import RIPng

        for octets, (start, end) in ((header(2)[:1], (0, 1)), (header(2)[:2], (2, 3)), (header(2)[:3], (2, 3))):
            message = (f'RIPng: a read of octets {start} to {end} runs past the {len(octets)}-octet message, '
                       'which Wireshark marks malformed')
            with self.subTest(octets=octets.hex()):
                with mimic('wireshark'), collect_protocol_warnings() as messages:
                    layer = RIPng(octets)
                with collect_protocol_warnings() as unset:
                    rebuilt = RIPng.from_data(RIPng(octets).info).data
                self.assertEqual((layer.data, messages, unset, rebuilt), (octets, [message], [], octets))

    def test_a_frame_ripng_refuses_stays_raw_quietly(self) -> 'None':
        from pcapkit.protocols.transport.udp.protocol import UDP

        for label, octets, error in self.REFUSED:
            with self.subTest(case=label):
                with mimic('wireshark'), self.assertNoLogs('pcapkit', level='DEBUG'), \
                        collect_protocol_warnings() as messages:
                    layer = UDP(udp(octets))
                self.assertEqual((str(layer.protochain), layer.payload.info.error, messages),
                                 ('UDP:Raw', error, []))


if __name__ == '__main__':
    unittest.main()
