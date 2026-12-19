# -*- coding: utf-8 -*-
"""GitHub issue #2982: RIPv1 and RIPv2 messages, their headers, entries and authentication.

``RIPv1`` reads RFC 1058's message and ``RIPv2`` RFC 2453's, each with the header a
triggered message of RFC 1582 or an update message of RFC 2091 adds, and RIPv2 its
authentication entry (RFC 2453, section 4.1) and RFC 4822's cryptographic
authentication and trailer. ``RIPv1`` reads a version over 2 too, RFC 1058's
must-be-zero fields ignored (section 3.4) and an RFC 2091 header's still checked. A
rule broken warns on a parse and a rebuild and is refused on a construction; under
``PCAPKIT_MIMIC`` each engine follows the family's Mimic Mode rows.
``TheInstalledScapyTests`` checks those of Scapy 2.8.0 against Scapy itself, and the
Wireshark mimic replays the flags tshark 5.0.0 gives each frame measured. Every octet
string is built here, and every message rebuilds byte-exactly.

"""

import struct
import unittest

from tests._support import HAS_SCAPY, VALUES, collect_protocol_warnings, mimic, skip_unless_pinned

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'


def header(command: 'int', version: 'int', reserved: 'int' = 0) -> 'bytes':
    """The header every version opens with."""
    return struct.pack('!BBH', command, version, reserved)


def v1_entry(afi: 'int' = 2, address: 'tuple[int, ...]' = (10, 0, 0, 0), metric: 'int' = 1,
             mbz: 'tuple[int, int, int]' = (0, 0, 0)) -> 'bytes':
    """A RIPv1 entry (RFC 1058, section 3.1)."""
    return struct.pack('!HH4sIII', afi, mbz[0], bytes(address), mbz[1], mbz[2], metric)


def v2_entry(afi: 'int' = 2, address: 'tuple[int, ...]' = (10, 0, 0, 0), metric: 'int' = 1, tag: 'int' = 0,
             mask: 'tuple[int, ...]' = (255, 255, 255, 0), hop: 'tuple[int, ...]' = (0, 0, 0, 0)) -> 'bytes':
    """A RIPv2 entry (RFC 2453, section 4)."""
    return struct.pack('!HH4s4s4sI', afi, tag, bytes(address), bytes(mask), bytes(hop), metric)


def crypto(packet_length: 'int', auth_data_len: 'int' = 16, reserved: 'bytes' = bytes(8)) -> 'bytes':
    """Cryptographic authentication of Key ID 1 and Sequence Number 7 (RFC 4822, section 2.1)."""
    return struct.pack('!HHHBBI', 0xFFFF, 3, packet_length, 1, auth_data_len, 7) + reserved


def udp(sport: 'int', dport: 'int', payload: 'bytes', wire: 'int | None' = None) -> 'bytes':
    """A UDP datagram of ``payload``, its Length ``wire`` octets of it or all of them."""
    return struct.pack('!HHHH', sport, dport, 8 + (len(payload) if wire is None else wire), 0) + payload


#: A password authentication entry, ``secret`` (RFC 2453, section 4.1).
PASSWORD = struct.pack('!HH', 0xFFFF, 2) + b'secret'.ljust(16, b'\x00')
#: A password authentication entry of zeros.
BLANK_PASSWORD = struct.pack('!HH', 0xFFFF, 2) + bytes(16)
#: The header of the authentication trailer (RFC 4822, section 2.1).
TRAILER = struct.pack('!HH', 0xFFFF, 1)

#: A RIPv1 Response of two routes.
V1_RESPONSE = header(2, 1) + v1_entry() + v1_entry(address=(10, 1, 0, 0), metric=3)
#: A RIPv2 Response of a route tagged 7 through 192.0.2.1.
V2_RESPONSE = header(2, 2) + v2_entry(tag=7, hop=(192, 0, 2, 1))
#: A RIPv2 Response under Keyed-MD5, its digest 16 octets (RFC 2082, section 3).
V2_MD5 = header(2, 2) + crypto(44) + v2_entry() + TRAILER + bytes(range(16))

#: A message breaking each rule a parse on its own warns of, its warning, and what
#: the Wireshark mimic warns of in its place: the flags ``dissect_rip`` gives it.
RULES = (
    ('RIPv1 header must-be-zero', header(2, 1, 1) + v1_entry(), 'RIPv1: must-be-zero field: 0x0001', ()),
    ('RIPv1 entry must-be-zero', header(2, 1) + v1_entry(mbz=(1, 0, 0)),
     'RIPv1: entry 0: must-be-zero field reserved_1: 1', ()),
    ('RIPv1 Unspecified entry must-be-zero', header(1, 1) + v1_entry(0, (0, 0, 0, 0), 16, (0, 0, 5)),
     'RIPv1: entry 0: must-be-zero field reserved_3: 5', ()),
    ('RIPv1 Response metric 17', header(2, 1) + v1_entry(metric=17), 'RIPv1: entry 0: invalid metric: 17', ()),
    ('RIPv1 version 3 Response metric 17', header(2, 3) + v1_entry(metric=17), 'RIPv1: entry 0: invalid metric: 17',
     ()),
    ('RIPv1 Triggered Response metric 0', header(7, 1) + struct.pack('!HBB', 5, 0, 1) + v1_entry(metric=0),
     'RIPv1: entry 0: invalid metric: 0',
     ('RIPv1: octet 4: unknown address family 5, which Wireshark flags',
      'RIPv1: a read of octets 40 to 43 runs past the 28-octet message, which Wireshark marks malformed')),
    ('RIPv1 26 entries', header(2, 1) + v1_entry() * 26, 'RIPv1: 26 entries, over 25', ()),
    ('RIPv1 Update Request must-be-zero', header(9, 1) + bytes((1, 0, 0, 1)),
     'RIPv1: Update Request: must-be-zero octets: 0x000001',
     ('RIPv1: octet 4: unknown address family 256, which Wireshark flags',
      'RIPv1: a read of octets 4 to 23 runs past the 8-octet message, which Wireshark marks malformed')),
    ('RIPv1 version 3 Update Request must-be-zero', header(9, 3) + bytes((1, 0, 0, 1)),
     'RIPv1: Update Request: must-be-zero octets: 0x000001',
     ('RIPv1: octet 4: unknown address family 256, which Wireshark flags',
      'RIPv1: a read of octets 4 to 23 runs past the 8-octet message, which Wireshark marks malformed')),
    ('RIPv1 Flush 2', header(10, 1) + struct.pack('!BBH', 1, 2, 77) + v1_entry(), 'RIPv1: invalid flush: 2',
     ('RIPv1: octet 4: unknown address family 258, which Wireshark flags',
      'RIPv1: a read of octets 40 to 43 runs past the 28-octet message, which Wireshark marks malformed')),
    ('RIPv1 octets past an Update Acknowledge', header(11, 1) + struct.pack('!BBH', 1, 0, 77) + b'xx',
     'RIPv1: 2 octet(s) past a command 11 message',
     ('RIPv1: octet 4: unknown address family 256, which Wireshark flags',
      'RIPv1: a read of octets 4 to 23 runs past the 10-octet message, which Wireshark marks malformed')),
    ('RIPv1 octets past a Triggered Request', header(6, 1) + b'xyz', 'RIPv1: 3 octet(s) past a command 6 message',
     ('RIPv1: octet 4: unknown address family 30841, which Wireshark flags',
      'RIPv1: a read of octets 4 to 23 runs past the 7-octet message, which Wireshark marks malformed')),
    ('RIPv2 Response metric 0', header(2, 2) + v2_entry(metric=0), 'RIPv2: entry 0: invalid metric: 0', ()),
    ('RIPv2 Update Response Next Hop', header(10, 2) + struct.pack('!BBH', 1, 0, 3) + v2_entry(hop=(9, 9, 9, 9)),
     'RIPv2: entry 0: Update Response next hop: 9.9.9.9',
     ('RIPv2: octet 4: unknown address family 256, which Wireshark flags',
      'RIPv2: a read of octets 40 to 43 runs past the 28-octet message, which Wireshark marks malformed')),
    ('RIPv2 25 entries and an authentication entry', header(2, 2) + PASSWORD + v2_entry() * 25,
     'RIPv2: 25 entries, over 24', ()),
    ('RIPv2 cryptographic must-be-zero', header(2, 2) + crypto(44, reserved=b'\x01' + bytes(7)) + v2_entry()
     + TRAILER + bytes(16), 'RIPv2: cryptographic authentication: must-be-zero octets: 0100000000000000', ()),
    ('RIPv2 trailer of type 2', header(2, 2) + crypto(44) + v2_entry() + struct.pack('!HH', 0xFFFF, 2) + bytes(16),
     'RIPv2: authentication trailer: invalid header: 0xffff 0x0002', ()),
    ('RIPv2 trailer of family 2', header(2, 2) + crypto(44) + v2_entry() + struct.pack('!HH', 2, 1) + bytes(16),
     'RIPv2: authentication trailer: invalid header: 0x0002 0x0001', ()),
    ('RIPv2 Auth Data Len under the trailer', header(2, 2) + crypto(44, 12) + v2_entry() + TRAILER + bytes(16),
     'RIPv2: auth data len 12, not the 16 octet(s) of the trailer', ()),
    ('RIPv2 Update Request must-be-zero', header(9, 2) + bytes((1, 0, 0, 1)),
     'RIPv2: Update Request: must-be-zero octets: 0x000001',
     ('RIPv2: octet 4: unknown address family 256, which Wireshark flags',
      'RIPv2: a read of octets 4 to 23 runs past the 8-octet message, which Wireshark marks malformed')),
    ('RIPv2 octets past a Triggered Request', header(6, 2) + bytes(4) + b'xy',
     'RIPv2: 2 octet(s) past a command 6 message',
     ('RIPv2: a read of octets 20 to 23 runs past the 10-octet message, which Wireshark marks malformed',)),
)


def _parse(octets: 'bytes') -> 'object':
    """``octets`` through the base, which picks the member."""
    from pcapkit.protocols.application.rip.protocol import RIP

    return RIP(octets)


class RIPv1Tests(unittest.TestCase):
    """The RFC 1058 message, and the headers RFC 1582 and RFC 2091 add to it."""

    def test_a_response_reads_each_entry(self) -> 'None':
        from pcapkit.const.rip.address_family import AddressFamily
        from pcapkit.const.rip.command import Command
        from pcapkit.protocols.application.ripv1.protocol import RIPv1

        with collect_protocol_warnings() as messages:
            layer = RIPv1(V1_RESPONSE)
        self.assertEqual(messages, [])
        info = layer.info
        self.assertEqual((info.command, info.version, info.reserved, layer.command, layer.length),
                         (Command.Response, 1, 0, Command.Response, 44))
        self.assertEqual([(entry.afi, str(entry.address), entry.metric, entry.reserved_1, entry.reserved_2,
                           entry.reserved_3) for entry in info.entries],
                         [(AddressFamily.IP, '10.0.0.0', 1, 0, 0, 0), (AddressFamily.IP, '10.1.0.0', 3, 0, 0, 0)])
        for key in ('trigger', 'update_request', 'update', 'auth'):
            self.assertNotIn(key, info)
        self.assertEqual(RIPv1.from_data(info).data, V1_RESPONSE)

    def test_a_request_for_the_whole_table_is_one_unspecified_entry(self) -> 'None':
        """RFC 1058, section 3.4.1: family 0 and metric 16; a Request's metric is not checked."""
        from pcapkit.const.rip.address_family import AddressFamily
        from pcapkit.protocols.application.ripv1.protocol import RIPv1

        for metric in (16, 0):
            octets = header(1, 1) + v1_entry(0, (0, 0, 0, 0), metric)
            with self.subTest(metric=metric):
                with collect_protocol_warnings() as messages:
                    entry, = RIPv1(octets).info.entries
                    made = RIPv1.from_fields(command=1, entries=[{'afi': 0, 'metric': metric}]).data
                self.assertEqual((entry.afi, entry.metric, made, messages),
                                 (AddressFamily.Unspecified, metric, octets, []))

    def test_an_entry_of_another_family_keeps_its_octets(self) -> 'None':
        """RFC 1058, section 3.1: the receiver skips it, so nothing of it is checked."""
        from pcapkit.protocols.application.ripv1.data import OtherEntry
        from pcapkit.protocols.application.ripv1.protocol import RIPv1

        octets = header(2, 1) + struct.pack('!H', 7) + bytes(range(18))
        with collect_protocol_warnings() as messages:
            entry, = RIPv1(octets).info.entries
        self.assertEqual(messages, [])
        self.assertIsInstance(entry, OtherEntry)
        self.assertEqual((entry.afi, entry.value), (7, bytes(range(18))))
        self.assertEqual(RIPv1.from_fields(command=2, entries=[{'afi': 7, 'value': bytes(range(18))}]).data, octets)

    def test_the_headers_of_rfc_1582_and_rfc_2091(self) -> 'None':
        from pcapkit.protocols.application.ripv1.protocol import RIPv1

        entry = v1_entry(address=(192, 0, 2, 0), metric=2)
        for label, octets, key, fields, entries in (
                ('Triggered Response', header(7, 1) + struct.pack('!HBB', 5, 1, 2) + entry, 'trigger',
                 {'sequence': 5, 'fragment': 1, 'fragments': 2}, 1),
                ('Triggered Acknowledgement', header(8, 1) + struct.pack('!HBB', 5, 1, 2), 'trigger',
                 {'sequence': 5, 'fragment': 1, 'fragments': 2}, 0),
                ('Update Request', header(9, 1) + bytes((1, 0, 0, 0)), 'update_request',
                 {'version': 1, 'reserved': 0}, 0),
                ('Update Response', header(10, 1) + struct.pack('!BBH', 1, 1, 77) + entry, 'update',
                 {'version': 1, 'flush': 1, 'sequence': 77}, 1),
                ('Update Acknowledge', header(11, 1) + struct.pack('!BBH', 1, 0, 77), 'update',
                 {'version': 1, 'flush': 0, 'sequence': 77}, 0),
        ):
            made = {'command': octets[0], key: fields}
            if entries:
                made['entries'] = [{'address': '192.0.2.0', 'metric': 2}]
            with self.subTest(command=label):
                with collect_protocol_warnings() as messages:
                    layer = RIPv1(octets)
                    rebuilt = RIPv1.from_data(layer.info).data
                    built = RIPv1.from_fields(**made).data
                self.assertEqual({name: layer.info[key][name] for name in fields}, fields)
                self.assertEqual((len(layer.info.entries), layer.length), (entries, len(octets)))
                self.assertEqual((rebuilt, built, messages), (octets, octets, []))

    def test_a_header_not_given_is_built_as_zeros_and_version_1(self) -> 'None':
        from pcapkit.protocols.application.ripv1.protocol import RIPv1

        for command, tail in ((7, bytes(4)), (8, bytes(4)), (9, bytes((1, 0, 0, 0))), (10, bytes((1, 0, 0, 0))),
                              (11, bytes((1, 0, 0, 0)))):
            with self.subTest(command=command):
                self.assertEqual(RIPv1.from_fields(command=command).data, header(command, 1) + tail)

    def test_a_command_with_no_format_keeps_its_body(self) -> 'None':
        """RFC 1058, section 3.1, has traceon, traceoff and Sun's 5 ignored; IANA lists 0 invalid."""
        from pcapkit.protocols.application.ripv1.protocol import RIPv1

        for command in (0, 3, 4, 5, 12, 254, 255):
            octets = header(command, 1) + b'/tmp/trace'
            with self.subTest(command=command):
                with collect_protocol_warnings() as messages:
                    layer = RIPv1(octets)
                    rebuilt = RIPv1.from_data(layer.info).data
                    built = RIPv1.from_fields(command=command, payload=b'/tmp/trace').data
                self.assertEqual((layer.length, layer.info.entries, int(layer.info.command)), (4, (), command))
                self.assertEqual((str(layer.protochain), layer.payload.data), ('RIPv1:Raw', b'/tmp/trace'))
                self.assertEqual((rebuilt, built, messages), (octets, octets, []))

    def test_a_later_version_is_read_as_version_1_its_must_be_zero_fields_ignored(self) -> 'None':
        """RFC 1058, section 3.4: its must-be-zero fields are kept, neither checked nor warned of under any mimic."""
        from pcapkit.protocols.application.rip.protocol import RIP
        from pcapkit.protocols.application.ripv1.protocol import RIPv1
        from pcapkit.protocols.transport.udp.protocol import UDP

        for version in (3, 4, 255):
            octets = (header(2, version, 0x1234) + v1_entry(mbz=(5, 6, 7))
                      + v1_entry(0, (0, 0, 0, 0), 16, (8, 9, 10)))
            fields = {'version': version, 'command': 2, 'reserved': 0x1234, 'entries': [
                {'address': '10.0.0.0', 'metric': 1, 'reserved_1': 5, 'reserved_2': 6, 'reserved_3': 7},
                {'afi': 0, 'metric': 16, 'reserved_1': 8, 'reserved_2': 9, 'reserved_3': 10}]}
            for value in VALUES:
                with self.subTest(version=version, mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = RIP(octets)
                        framed = UDP(udp(520, 520, octets))
                        rebuilt = RIP.from_data(layer.info).data
                        built = RIPv1.from_fields(**fields).data
                    self.assertIs(type(layer), RIPv1)
                    self.assertEqual(str(framed.protochain), 'UDP:RIPv1')
                    info = layer.info
                    self.assertEqual((info.version, info.reserved), (version, 0x1234))
                    self.assertEqual([(entry.reserved_1, entry.reserved_2, entry.reserved_3) for entry in info.entries],
                                     [(5, 6, 7), (8, 9, 10)])
                    self.assertEqual((rebuilt, built, messages), (octets, octets, []))

    def test_make_takes_an_enum_or_an_int(self) -> 'None':
        from pcapkit.const.rip.address_family import AddressFamily
        from pcapkit.const.rip.command import Command
        from pcapkit.protocols.application.ripv1.protocol import RIPv1

        for command, afi in ((Command.Response, AddressFamily.IP), (2, 2)):
            with self.subTest(command=command, afi=afi):
                self.assertEqual(RIPv1.from_fields(command=command, entries=[
                    {'afi': afi, 'address': '10.0.0.0', 'metric': 1},
                    {'afi': afi, 'address': 0x0A010000, 'metric': 3}]).data, V1_RESPONSE)

    def test_make_refuses_what_would_not_read_back(self) -> 'None':
        from pcapkit.protocols.application.ripv1.protocol import RIPv1
        from pcapkit.utilities.exceptions import ProtocolError

        for fields, message in (
                ({'version': 2}, 'version=2 names another member'),
                ({'command': 'Request'}, "invalid command: 'Request'"),
                ({'command': True}, 'invalid command: True'),
                ({'command': 256}, 'invalid command: 256'),
                ({'command': 2, 'reserved': 0x10000}, 'invalid reserved: 65536'),
                ({'command': 9, 'entries': [{}]}, 'command 9 carries no entries'),
                ({'command': 1, 'trigger': {}}, 'command 1 carries no trigger header'),
                ({'command': 10, 'update_request': {}}, 'command 10 carries no Update Request header'),
                ({'command': 9, 'update': {}}, 'command 9 carries no update header'),
                ({'command': 7, 'trigger': 5}, 'invalid trigger: 5'),
                ({'command': 7, 'trigger': {'flush': 1}}, 'invalid trigger: unknown field(s) flush'),
                ({'command': 7, 'trigger': {'sequence': 0x10000}}, 'invalid sequence number: 65536'),
                ({'command': 2, 'entries': {'afi': 2}}, "invalid entries: {'afi': 2}"),
                ({'command': 2, 'entries': b'xx'}, "invalid entries: b'xx'"),
                ({'command': 2, 'entries': 5}, 'invalid entries: 5'),
                ({'command': 2, 'entries': [5]}, 'invalid entry 0: 5'),
                ({'command': 2, 'entries': [{'route_tag': 1}]}, 'invalid entry 0: unknown field(s) route_tag'),
                ({'command': 2, 'entries': [{'afi': 7, 'metric': 1}]}, 'invalid entry 0: unknown field(s) metric'),
                ({'command': 2, 'entries': [{'afi': 'IP'}]}, "invalid entry 0 address family: 'IP'"),
                ({'command': 2, 'entries': [{'afi': 0x10000}]}, 'invalid entry 0 address family: 65536'),
                ({'command': 2, 'entries': [{'address': 'nope'}]}, "invalid entry 0 address: 'nope'"),
                ({'command': 2, 'entries': [{'address': True}]}, 'invalid entry 0 address: True'),
                ({'command': 2, 'entries': [{'metric': 2 ** 32}]}, 'invalid entry 0 metric: 4294967296'),
        ):
            with self.subTest(fields=fields):
                with self.assertRaises(ProtocolError) as context:
                    RIPv1.from_fields(**fields)
                self.assertEqual(str(context.exception), f'RIPv1: {message}')


class RIPv2Tests(unittest.TestCase):
    """The RFC 2453 message, its authentication, and RFC 4822's."""

    def test_a_response_reads_route_tag_mask_and_next_hop(self) -> 'None':
        from pcapkit.const.rip.command import Command
        from pcapkit.protocols.application.ripv2.protocol import RIPv2

        with collect_protocol_warnings() as messages:
            layer = RIPv2(V2_RESPONSE)
        self.assertEqual(messages, [])
        self.assertIs(layer.command, Command.Response)
        entry, = layer.info.entries
        self.assertEqual((entry.route_tag, str(entry.address), str(entry.mask), str(entry.next_hop), entry.metric),
                         (7, '10.0.0.0', '255.255.255.0', '192.0.2.1', 1))
        self.assertEqual(layer.length, 24)
        self.assertEqual(RIPv2.from_data(layer.info).data, V2_RESPONSE)
        self.assertEqual(RIPv2.from_fields(command=2, entries=[{'route_tag': 7, 'address': '10.0.0.0',
                                                                'mask': '255.255.255.0', 'next_hop': '192.0.2.1',
                                                                'metric': 1}]).data, V2_RESPONSE)

    def test_a_command_with_no_format_keeps_its_body(self) -> 'None':
        """Even one opening with ``0xFFFF``: only a command with a format carries authentication."""
        from pcapkit.protocols.application.ripv2.protocol import RIPv2

        for command in (0, 3, 4, 5, 12, 255):
            octets = header(command, 2) + PASSWORD
            with self.subTest(command=command):
                with collect_protocol_warnings() as messages:
                    layer = RIPv2(octets)
                    rebuilt = RIPv2.from_data(layer.info).data
                    built = RIPv2.from_fields(command=command, payload=PASSWORD).data
                self.assertEqual((layer.length, layer.info.entries, int(layer.info.command)), (4, (), command))
                self.assertNotIn('auth', layer.info)
                self.assertEqual((str(layer.protochain), layer.payload.data), ('RIPv2:Raw', PASSWORD))
                self.assertEqual((rebuilt, built, messages), (octets, octets, []))

    def test_the_first_entry_alone_authenticates(self) -> 'None':
        """RFC 2453, section 4.1: an entry of ``0xFFFF`` past the first is one of a family not known."""
        from pcapkit.protocols.application.ripv2.data import OtherEntry, PasswordAuthentication
        from pcapkit.protocols.application.ripv2.protocol import RIPv2

        octets = header(2, 2) + PASSWORD + v2_entry() + PASSWORD
        with collect_protocol_warnings() as messages:
            layer = RIPv2(octets)
        self.assertEqual(messages, [])
        self.assertIsInstance(layer.info.auth, PasswordAuthentication)
        self.assertEqual((layer.info.auth.type, layer.info.auth.password), (2, b'secret'.ljust(16, b'\x00')))
        self.assertIsInstance(layer.info.entries[1], OtherEntry)
        self.assertEqual((layer.info.entries[1].afi, layer.info.entries[1].value), (0xFFFF, PASSWORD[2:]))
        self.assertEqual(RIPv2.from_data(layer.info).data, octets)

    def test_cryptographic_authentication_and_its_trailer(self) -> 'None':
        """RFC 4822, section 2.1: the Packet Length ends the entries, and the trailer follows them."""
        from pcapkit.protocols.application.ripv2.data import AuthenticationTrailer, CryptographicAuthentication
        from pcapkit.protocols.application.ripv2.protocol import RIPv2

        for label, octets, entries, data in (
                ('Keyed-MD5', V2_MD5, 1, bytes(range(16))),
                ('HMAC-SHA-256', header(2, 2) + crypto(44, 32) + v2_entry() + TRAILER + bytes(range(32)), 1,
                 bytes(range(32))),
                ('no entries', header(2, 2) + crypto(24) + TRAILER + bytes(16), 0, bytes(16)),
                ('Update Response', header(10, 2) + struct.pack('!BBH', 1, 0, 3) + crypto(48) + v2_entry()
                 + TRAILER + bytes(16), 1, bytes(16)),
        ):
            with self.subTest(case=label):
                with collect_protocol_warnings() as messages:
                    layer = RIPv2(octets)
                    rebuilt = RIPv2.from_data(layer.info).data
                auth, trailer = layer.info.auth, layer.info.auth_trailer
                self.assertIsInstance(auth, CryptographicAuthentication)
                self.assertIsInstance(trailer, AuthenticationTrailer)
                self.assertEqual((auth.key_id, auth.auth_data_len, auth.sequence, auth.reserved),
                                 (1, len(data), 7, bytes(8)))
                self.assertEqual(auth.packet_length, len(octets) - 4 - len(data))
                self.assertEqual((trailer.afi, trailer.type, trailer.data), (0xFFFF, 1, data))
                self.assertEqual((len(layer.info.entries), layer.length), (entries, len(octets)))
                self.assertEqual((rebuilt, messages), (octets, []))

    def test_another_authentication_type_keeps_its_octets(self) -> 'None':
        from pcapkit.protocols.application.ripv2.data import OtherAuthentication
        from pcapkit.protocols.application.ripv2.protocol import RIPv2

        for kind in (0, 1, 4):
            octets = header(2, 2) + struct.pack('!HH', 0xFFFF, kind) + bytes(range(16)) + v2_entry()
            with self.subTest(type=kind):
                with collect_protocol_warnings() as messages:
                    layer = RIPv2(octets)
                    rebuilt = RIPv2.from_data(layer.info).data
                    built = RIPv2.from_fields(command=2, auth={'type': kind, 'value': bytes(range(16))},
                                              entries=[{'address': '10.0.0.0', 'mask': '255.255.255.0',
                                                        'metric': 1}]).data
                self.assertIsInstance(layer.info.auth, OtherAuthentication)
                self.assertEqual((layer.info.auth.type, layer.info.auth.value), (kind, bytes(range(16))))
                self.assertNotIn('auth_trailer', layer.info)
                self.assertEqual((rebuilt, built, messages), (octets, octets, []))

    def test_a_triggered_request_carries_its_header_or_none(self) -> 'None':
        """RFC 1582, section 4: it should carry the header, as zeros, before any authentication entry."""
        from pcapkit.protocols.application.ripv2.protocol import RIPv2

        for label, octets, trigger, auth in (('header', header(6, 2) + bytes(4), True, False),
                                             ('bare', header(6, 2), False, False),
                                             ('authentication', header(6, 2) + PASSWORD, False, True),
                                             ('header and authentication', header(6, 2) + bytes(4) + PASSWORD,
                                              True, True)):
            fields = {'command': 6, 'trigger': {} if trigger else None,
                      'auth': {'password': b'secret'.ljust(16, b'\x00')} if auth else None}
            with self.subTest(case=label):
                with collect_protocol_warnings() as messages:
                    layer = RIPv2(octets)
                    rebuilt = RIPv2.from_data(layer.info).data
                    built = RIPv2.from_fields(**fields).data
                self.assertEqual(('trigger' in layer.info, 'auth' in layer.info), (trigger, auth))
                self.assertEqual(layer.length, len(octets))
                self.assertEqual((rebuilt, built, messages), (octets, octets, []))

    def test_make_computes_the_packet_length_and_the_trailer(self) -> 'None':
        from pcapkit.protocols.application.ripv2.protocol import RIPv2

        layer = RIPv2.from_fields(command=2, auth={'type': 3, 'key_id': 1, 'sequence': 7},
                                  entries=[{'address': '10.0.0.0', 'mask': '255.255.255.0', 'metric': 1}],
                                  auth_trailer={'data': bytes(range(16))})
        self.assertEqual(layer.data, V2_MD5)
        self.assertEqual(RIPv2.from_fields(command=2, auth={'type': 3, 'key_id': 1, 'sequence': 7}).data,
                         header(2, 2) + crypto(24) + TRAILER + bytes(16))

    def test_a_packet_length_that_does_not_fit_is_refused(self) -> 'None':
        """RFC 4822, section 2.1: it ends the entries, and the trailer's 4-octet header follows them.

        Of the octets on the wire inside a frame; on its own, the end of the data is a cut.

        """
        from pcapkit.protocols.application.ripv2.protocol import RIPv2
        from pcapkit.protocols.transport.udp.protocol import UDP
        from pcapkit.utilities.exceptions import ProtocolError

        body = v2_entry() + TRAILER + bytes(16)
        for label, octets, message, framed in (
                ('mid-entry', header(2, 2) + crypto(50) + body,
                 'invalid packet length: 50, not 24 octet(s) of headers and whole 20-octet entries', False),
                ('before the headers', header(2, 2) + crypto(0) + body,
                 'invalid packet length: 0, not 24 octet(s) of headers and whole 20-octet entries', False),
                ('entries for a header-only command', header(6, 2) + crypto(48) + body,
                 'invalid packet length: 48, not 24 octet(s) of headers and whole 20-octet entries', False),
                ('past the wire', header(2, 2) + crypto(84) + body,
                 'packet length 84 past the 64 octet(s) on the wire', True),
                ('no trailer header', header(2, 2) + crypto(44) + v2_entry() + b'\xff\xff',
                 '2 octet(s) of authentication trailer on the wire, short of its 4-octet header', True),
        ):
            with self.subTest(case=label, on_its_own=True):
                if framed:
                    with collect_protocol_warnings() as messages:
                        rebuilt = RIPv2.from_data(RIPv2(octets).info).data
                    self.assertEqual((rebuilt, messages), (octets, []))
                else:
                    with self.assertRaises(ProtocolError) as context:
                        RIPv2(octets)
                    self.assertEqual(str(context.exception), f'RIPv2: {message}')
            for value in VALUES:
                with self.subTest(case=label, mimic=value):
                    with mimic(value), self.assertNoLogs('pcapkit', level='DEBUG'), \
                            collect_protocol_warnings() as messages:
                        layer = UDP(udp(520, 520, octets))
                    self.assertEqual((str(layer.protochain), layer.payload.info.error, messages),
                                     ('UDP:Raw', f'RIPv2: {message}', []))

    def test_make_refuses_what_would_not_read_back(self) -> 'None':
        from pcapkit.protocols.application.ripv2.protocol import RIPv2
        from pcapkit.utilities.exceptions import ProtocolError

        for fields, message in (
                ({'version': 1}, 'version=1 names another member'),
                ({'command': 3, 'auth': {}}, 'command 3 carries no authentication'),
                ({'command': 6, 'entries': [{}]}, 'command 6 carries no entries'),
                ({'command': 2, 'auth_trailer': {}}, 'an authentication trailer needs cryptographic authentication'),
                ({'command': 2, 'auth': {}, 'auth_trailer': {}},
                 'an authentication trailer needs cryptographic authentication'),
                ({'command': 2, 'auth': 5}, 'invalid auth: 5'),
                ({'command': 2, 'auth': {'type': 2, 'packet_length': 3}}, 'invalid auth: unknown field(s) packet_length'),
                ({'command': 2, 'auth': {'type': 3, 'password': b''}}, 'invalid auth: unknown field(s) password'),
                ({'command': 2, 'auth': {'password': b'x' * 17}},
                 "invalid password: must be 16 octets, not b'xxxxxxxxxxxxxxxxx'"),
                ({'command': 2, 'auth': {'type': 3}, 'auth_trailer': {'data': 'x'}},
                 "invalid authentication data: 'x'"),
                ({'command': 2, 'auth': {'type': 3, 'packet_length': 30}},
                 'invalid packet length: 30, not 24 octet(s) of headers and whole 20-octet entries'),
                ({'command': 2, 'entries': [{'metric': 0}]}, 'entry 0: invalid metric: 0'),
                ({'command': 2, 'entries': [5]}, 'invalid entry 0: 5'),
        ):
            with self.subTest(fields=fields):
                with self.assertRaises(ProtocolError) as context:
                    RIPv2.from_fields(**fields)
                self.assertEqual(str(context.exception), f'RIPv2: {message}')


class RefusalTests(unittest.TestCase):
    """A message the members do not read is refused, and is ``Raw`` behind UDP, quietly, under every mimic."""

    def test_an_update_header_of_another_version_is_refused(self) -> 'None':
        """RFC 2091, section 5, has the message discarded."""
        from pcapkit.protocols.transport.udp.protocol import UDP
        from pcapkit.utilities.exceptions import ProtocolError

        for version, alias in ((1, 'RIPv1'), (2, 'RIPv2')):
            for octets, update in ((header(9, version) + bytes((2, 0, 0, 0)), 2),
                                   (header(10, version) + struct.pack('!BBH', 0, 0, 1), 0),
                                   (header(11, version) + struct.pack('!BBH', 3, 0, 1), 3)):
                message = f'{alias}: invalid update version: {update}'
                for value in VALUES:
                    with self.subTest(octets=octets.hex(), mimic=value):
                        with mimic(value), self.assertRaises(ProtocolError) as context:
                            _parse(octets)
                        self.assertEqual(str(context.exception), message)
                        with mimic(value), self.assertNoLogs('pcapkit', level='DEBUG'), \
                                collect_protocol_warnings() as messages:
                            layer = UDP(udp(520, 520, octets))
                        self.assertEqual((str(layer.protochain), layer.payload.info.error, messages),
                                         ('UDP:Raw', message, []))

    def test_octets_on_the_wire_ending_inside_the_headers_or_an_entry_are_refused(self) -> 'None':
        """A capture cut of the same octets, the datagram whole on the wire, is read as captured (#2880).

        One short of the 4-octet header is kept as ``Raw``, as any layer's is (#1170).

        """
        from pcapkit.protocols.transport.udp.protocol import UDP

        for label, octets, size, message, cut in (
                ('RIPv1 inside the header', V1_RESPONSE, 3, 'RIPv1: 3 octet(s) on the wire, short of its 4-octet header',
                 'Raw'),
                ('RIPv1 inside the trigger header', header(7, 1) + struct.pack('!HBB', 5, 1, 2) + v1_entry(), 6,
                 'RIPv1: 6 octet(s) on the wire, short of its 8-octet header', 'RIPv1'),
                ('RIPv1 inside an entry', V1_RESPONSE, 30,
                 'RIPv1: 26 octet(s) of entries on the wire, not a whole number of 20-octet entries', 'RIPv1'),
                ('RIPv2 inside the update header', header(11, 2) + struct.pack('!BBH', 1, 0, 1), 6,
                 'RIPv2: 6 octet(s) on the wire, short of its 8-octet header', 'RIPv2'),
                ('RIPv2 inside the authentication entry', header(2, 2) + PASSWORD + v2_entry(), 14,
                 'RIPv2: 14 octet(s) on the wire, short of its 24-octet header', 'RIPv2'),
                ('RIPv2 inside an entry', header(2, 2) + PASSWORD + v2_entry() * 2, 45,
                 'RIPv2: 21 octet(s) of entries on the wire, not a whole number of 20-octet entries', 'RIPv2'),
        ):
            for value in VALUES:
                with self.subTest(case=label, mimic=value):
                    with mimic(value), self.assertNoLogs('pcapkit', level='DEBUG'), \
                            collect_protocol_warnings() as messages:
                        layer = UDP(udp(520, 520, octets[:size]))
                    self.assertEqual((str(layer.protochain), layer.payload.info.error, messages),
                                     ('UDP:Raw', message, []))
            with self.subTest(case=label, captured=size):
                with collect_protocol_warnings() as messages:
                    layer = UDP(udp(520, 520, octets)[:8 + size])
                    rebuilt = type(layer.payload).from_data(layer.payload.info).data
                self.assertEqual(type(layer.payload).__name__, cut)
                self.assertEqual((layer.payload.data, rebuilt, messages), (octets[:size], octets[:size], []))

    def test_a_member_refuses_another_s_version(self) -> 'None':
        from pcapkit.protocols.application.ripv1.protocol import RIPv1
        from pcapkit.protocols.application.ripv2.protocol import RIPv2
        from pcapkit.utilities.exceptions import ProtocolError

        for member, octets, message in ((RIPv1, V2_RESPONSE, 'RIPv1: invalid version: 2'),
                                        (RIPv2, V1_RESPONSE, 'RIPv2: invalid version: 1'),
                                        (RIPv1, header(2, 0), 'RIPv1: invalid version: 0'),
                                        (RIPv2, header(2, 3), 'RIPv2: invalid version: 3')):
            with self.subTest(member=member.__name__, octets=octets.hex()):
                with self.assertRaises(ProtocolError) as context:
                    member(octets)
                self.assertEqual(str(context.exception), message)


class CutTests(unittest.TestCase):
    """Every cut of a message on its own reads as captured, quietly, and rebuilds byte-exactly (#2880)."""

    def test_every_cut_rebuilds_as_captured(self) -> 'None':
        from pcapkit.protocols.application.ripv1.protocol import RIPv1
        from pcapkit.protocols.application.ripv2.protocol import RIPv2

        for member, octets in (
                (RIPv1, V1_RESPONSE),
                (RIPv1, header(7, 1) + struct.pack('!HBB', 5, 1, 2) + v1_entry()),
                (RIPv1, header(9, 1) + bytes((1, 0, 0, 0))),
                (RIPv1, header(11, 1) + struct.pack('!BBH', 1, 0, 77)),
                (RIPv1, header(2, 1) + struct.pack('!H', 7) + bytes(range(18))),
                (RIPv2, header(2, 2) + PASSWORD + v2_entry()),
                (RIPv2, V2_MD5),
                (RIPv2, header(6, 2) + bytes(4)),
                (RIPv2, header(6, 2) + PASSWORD),
                (RIPv2, header(6, 2) + bytes(4) + PASSWORD),
                (RIPv2, header(7, 2) + struct.pack('!HBB', 1, 0, 1) + PASSWORD + v2_entry()),
                (RIPv2, header(10, 2) + struct.pack('!BBH', 1, 0, 3) + crypto(48) + v2_entry() + TRAILER + bytes(16)),
        ):
            for size in range(1, len(octets) + 1):
                cut = octets[:size]
                with self.subTest(member=member.__name__, octets=octets.hex(), size=size):
                    with collect_protocol_warnings() as messages:
                        rebuilt = member.from_data(member(cut).info).data
                    self.assertEqual((rebuilt, messages), (cut, []))

    def test_an_entry_held_before_the_cut_is_checked(self) -> 'None':
        """A cut inside a later entry leaves those before it whole, so their rules still apply (#3890)."""
        from pcapkit.protocols.application.rip.protocol import RIP

        with collect_protocol_warnings() as messages:
            layer = RIP(header(2, 1) + v1_entry(metric=17) + v1_entry()[:5])
        self.assertEqual(layer.info.__short_read__, ('entries', 25))
        self.assertEqual(messages, ['RIPv1: entry 0: invalid metric: 17'])

    def test_a_later_version_cut_past_it_rebuilds_it(self) -> 'None':
        """A later version read as RIPv1 rebuilds the Version captured where the data ends after it (#3890)."""
        from pcapkit.protocols.application.rip.protocol import RIP

        layer = RIP(header(2, 3)[:2])
        self.assertEqual((type(layer).__name__, layer.info.__short_read__), ('RIPv1', ('reserved', 0)))
        self.assertEqual(RIP.from_data(layer.info).data, header(2, 3)[:2])


class RuleTests(unittest.TestCase):
    """Each rule a parse warns of, under each mimic: Wireshark and Scapy read and build it silently.

    DPKT's ``UDP`` dispatches no port to its ``RIP``, so it is as unset; the Wireshark
    mimic warns of what ``dissect_rip`` flags in the message instead.

    """

    def test_each_rule_under_each_mimic(self) -> 'None':
        from pcapkit.protocols.application.rip.protocol import RIP
        from pcapkit.utilities.exceptions import ProtocolError

        for label, octets, message, flags in RULES:
            for value in VALUES:
                expected = {'wireshark': list(flags), 'scapy': []}.get(value, [message])  # type: ignore[arg-type]
                with self.subTest(case=label, mimic=value), mimic(value):
                    with collect_protocol_warnings() as parsed:
                        layer = RIP(octets)
                    self.assertEqual(parsed, expected)
                    with collect_protocol_warnings() as rebuilt:
                        self.assertEqual(RIP.from_data(layer.info).data, octets)
                    self.assertEqual(rebuilt, expected)
                    fields = type(layer)._make_data(layer.info)  # pylint: disable=protected-access
                    if value in ('wireshark', 'scapy'):
                        with collect_protocol_warnings() as made:
                            self.assertEqual(type(layer).from_fields(**fields).data, octets)
                        self.assertEqual(made, expected)
                    else:
                        with self.assertRaises(ProtocolError) as context:
                            type(layer).from_fields(**fields)
                        self.assertEqual(str(context.exception), message)

    def test_an_auth_data_len_over_the_trailer_on_the_wire(self) -> 'None':
        """Inside a frame the octets on the wire end the trailer; on its own and on a rebuild, fewer may be a cut."""
        from pcapkit.protocols.application.ripv2.protocol import RIPv2
        from pcapkit.protocols.transport.udp.protocol import UDP
        from pcapkit.utilities.exceptions import ProtocolError

        octets = header(2, 2) + crypto(44, 20) + v2_entry() + TRAILER + bytes(16)
        message = 'RIPv2: auth data len 20, not the 16 octet(s) of the trailer'
        for value in VALUES:
            accepted = value in ('wireshark', 'scapy')
            with self.subTest(mimic=value), mimic(value):
                with collect_protocol_warnings() as framed:
                    layer = UDP(udp(520, 520, octets)).payload
                self.assertEqual(framed, [] if accepted else [message])
                with collect_protocol_warnings() as alone:
                    self.assertEqual(RIPv2(octets).info, layer.info)
                    self.assertEqual(RIPv2.from_data(layer.info).data, octets)
                self.assertEqual(alone, [])
                fields = RIPv2._make_data(layer.info)  # pylint: disable=protected-access
                if accepted:
                    with collect_protocol_warnings() as made:
                        self.assertEqual(RIPv2.from_fields(**fields).data, octets)
                    self.assertEqual(made, [])
                else:
                    with self.assertRaises(ProtocolError) as context:
                        RIPv2.from_fields(**fields)
                    self.assertEqual(str(context.exception), message)


class WiresharkReplayTests(unittest.TestCase):
    """The Wireshark mimic warns of the flags tshark 5.0.0 gives each frame measured, behind UDP port 520.

    tshark flagged the families listed as ``Unknown address family``, and marked the
    frames listed malformed ``Malformed Packet``. A frame cut by the capture holds the
    whole datagram on the wire.

    """

    #: The message, its octets captured, the families flagged and whether it is malformed.
    READ = (
        ('Response', header(2, 2) + v2_entry() * 2, None, (), False),
        ('an entry of family 9', header(2, 2) + v2_entry(9) + v2_entry(), None, (9,), False),
        ('Keyed-MD5', header(2, 2) + crypto(44) + v2_entry() + TRAILER + bytes(16), None, (), False),
        ('Auth Data Len 20', header(2, 2) + crypto(44, 20) + v2_entry() + TRAILER + bytes(16), None, (), False),
        ('Auth Data Len 0', header(2, 2) + crypto(44, 0) + v2_entry() + TRAILER + bytes(16), None, (), False),
        ('Auth Data Len 12', header(2, 2) + crypto(44, 12) + v2_entry() + TRAILER + bytes(12), None, (), True),
        ('HMAC-SHA-256', header(2, 2) + crypto(44, 32) + v2_entry() + TRAILER + bytes(32), None, (65535,), False),
        ('cryptographic authentication alone', header(2, 2) + crypto(24) + TRAILER + bytes(16), None, (), False),
        ('password', header(2, 2) + PASSWORD + v2_entry(), None, (), False),
        ('password and family 9 last', header(2, 2) + BLANK_PASSWORD + v2_entry() + v2_entry(9), None, (9,), False),
        ('password and a trailer last', header(2, 2) + BLANK_PASSWORD + v2_entry() + TRAILER + bytes(16), None, (),
         False),
        ('a password second', header(2, 2) + v2_entry() + BLANK_PASSWORD + v2_entry(), None, (65535,), False),
        ('26 entries', header(2, 2) + v2_entry() * 26, None, (), False),
        ('metric 0', header(2, 2) + v2_entry(metric=0), None, (), False),
        ('Triggered Request', header(6, 2) + bytes(4), None, (), True),
        ('Triggered Request, bare', header(6, 2), None, (), False),
        ('Triggered Response', header(7, 2) + struct.pack('!HBB', 5, 0, 1) + v2_entry(), None, (5,), True),
        ('Triggered Acknowledgement', header(8, 2) + struct.pack('!HBB', 5, 0, 1), None, (5,), True),
        ('Update Request', header(9, 2) + bytes((1, 0, 0, 0)), None, (256,), True),
        ('Update Response', header(10, 2) + struct.pack('!BBH', 1, 0, 3) + v2_entry(), None, (256,), True),
        ('Update Acknowledge', header(11, 2) + struct.pack('!BBH', 1, 0, 3), None, (256,), True),
        ('RIPv1 Response', header(2, 1) + v1_entry() * 2, None, (), False),
        ('RIPv1 must-be-zero', header(2, 1) + v1_entry(mbz=(1, 0, 0)), None, (), False),
        ('RIPv1 header must-be-zero', header(2, 1, 1) + v1_entry(), None, (), False),
        ('RIPv1 metric 17', header(2, 1) + v1_entry(metric=17), None, (), False),
        ('version 3', header(1, 3) + v2_entry(), None, (), False),
        ('version 255 must-be-zero', header(2, 255, 1) + v1_entry(mbz=(1, 2, 3)), None, (), False),
        ('RIPv1 traceon', header(3, 1) + b'/tmp/trace-file-name-xx', None, (12148, 11640), True),
        ('RIPv1 command 5', header(5, 1) + b'abc', None, (24930,), True),
        ('RIPv1 command 5, an entry long', header(5, 1) + b'a' * 20, None, (24929,), False),
        ('Response cut at 30', header(2, 2) + v2_entry() * 2, 30, (), False),
        ('Response cut at 25', header(2, 2) + v2_entry() * 2, 25, (), False),
        ('family 9 cut at 30', header(2, 2) + v2_entry() + v2_entry(9), 30, (9,), False),
        ('Keyed-MD5 cut at 50', header(2, 2) + crypto(44) + v2_entry() + TRAILER + bytes(16), 50, (), False),
        ('Keyed-MD5 cut at 10', header(2, 2) + crypto(44) + v2_entry() + TRAILER + bytes(16), 10, (), False),
        ('password cut at 6', header(2, 2) + PASSWORD + v2_entry(), 6, (), False),
        ('password cut at 10', header(2, 2) + PASSWORD + v2_entry(), 10, (), False),
        ('Triggered Response cut at 20', header(7, 2) + struct.pack('!HBB', 5, 0, 1) + v2_entry(), 20, (5,), False),
    )

    #: Frames UDP keeps as ``Raw``, with the error each holds: tshark reads those
    #: before ``1 octet`` silently, as the Version, framing and Packet Length rows
    #: have it, and marks the rest malformed.
    REFUSED = (
        ('version 0', header(1, 0) + v2_entry(), 'RIP: invalid version: 0'),
        ('2 octets', bytes((2, 2)), 'RIPv2: 2 octet(s) on the wire, short of its 4-octet header'),
        ('3 octets', bytes((2, 2, 0)), 'RIPv2: 3 octet(s) on the wire, short of its 4-octet header'),
        ('RIPv1 Triggered Response of 4 octets', header(7, 1),
         'RIPv1: 4 octet(s) on the wire, short of its 8-octet header'),
        ('Update Request of 4 octets', header(9, 2), 'RIPv2: 4 octet(s) on the wire, short of its 8-octet header'),
        ('authentication type 4, its type alone', header(2, 2) + struct.pack('!HH', 0xFFFF, 4),
         'RIPv2: 8 octet(s) on the wire, short of its 24-octet header'),
        ('authentication type 1, its type alone', header(2, 2) + struct.pack('!HH', 0xFFFF, 1),
         'RIPv2: 8 octet(s) on the wire, short of its 24-octet header'),
        ('Packet Length 0', header(2, 2) + crypto(0) + v2_entry() + TRAILER + bytes(16),
         'RIPv2: invalid packet length: 0, not 24 octet(s) of headers and whole 20-octet entries'),
        ('1 octet', bytes((2,)), 'RIP: no version in a packet shorter than 2 octets'),
        ('5 octets', bytes((2, 2, 0, 0, 0)),
         'RIPv2: 1 octet(s) of entries on the wire, not a whole number of 20-octet entries'),
        ('6 octets', bytes((2, 2, 0, 0, 0, 2)),
         'RIPv2: 2 octet(s) of entries on the wire, not a whole number of 20-octet entries'),
        ('authentication type 2, its type alone', header(2, 2) + struct.pack('!HH', 0xFFFF, 2),
         'RIPv2: 8 octet(s) on the wire, short of its 24-octet header'),
        ('an entry and 2 octets', header(2, 2) + v2_entry() + b'xx',
         'RIPv2: 22 octet(s) of entries on the wire, not a whole number of 20-octet entries'),
        ('Packet Length 200', header(2, 2) + crypto(200) + v2_entry() + TRAILER + bytes(16),
         'RIPv2: invalid packet length: 200, not 24 octet(s) of headers and whole 20-octet entries'),
        ('Update Response of 6 octets', bytes((10, 2, 0, 0, 1, 0)),
         'RIPv2: 6 octet(s) on the wire, short of its 8-octet header'),
    )

    def test_each_flag_tshark_gives(self) -> 'None':
        from pcapkit.protocols.transport.udp.protocol import UDP

        for label, octets, captured, families, malformed in self.READ:
            datagram = udp(520, 520, octets)[:None if captured is None else 8 + captured]
            with self.subTest(case=label):
                with mimic('wireshark'), collect_protocol_warnings() as messages:
                    layer = UDP(datagram)
                self.assertIn(type(layer.payload).__name__, ('RIPv1', 'RIPv2'))
                flagged = [int(text.split('unknown address family ')[1].split(',')[0]) for text in messages
                           if 'unknown address family' in text]
                self.assertEqual(flagged, list(families), messages)
                self.assertEqual(any('Wireshark marks malformed' in text for text in messages), malformed, messages)
                self.assertEqual(len(messages), len(families) + malformed, messages)

    #: Messages parsed on their own, whose data is the message, and the read
    #: ``dissect_rip`` makes that runs past it: tshark marks each malformed as a
    #: frame of those octets alone.
    ALONE = (
        ('1 octet', bytes((2,)), (0, 1)),
        ('an authentication entry of its family alone', header(2, 2) + b'\xff\xff', (6, 7)),
        ('a password of 3 octets', header(2, 2) + struct.pack('!HH', 0xFFFF, 2) + b'abc', (8, 23)),
        ('cryptographic authentication to its Packet Length', header(2, 2) + struct.pack('!HHH', 0xFFFF, 3, 44),
         (10, 10)),
    )

    def test_a_message_on_its_own_ends_with_its_data(self) -> 'None':
        """A read past it is marked malformed, where inside a frame it is a capture cut, unflagged."""
        from pcapkit.protocols.application.ripv1.protocol import RIPv1
        from pcapkit.protocols.application.ripv2.protocol import RIPv2

        for label, octets, (start, end) in self.ALONE:
            member = RIPv1 if len(octets) < 2 else RIPv2
            message = (f'{member.__name__}: a read of octets {start} to {end} runs past the {len(octets)}-octet '
                       'message, which Wireshark marks malformed')
            with self.subTest(case=label):
                with mimic('wireshark'), collect_protocol_warnings() as messages:
                    layer = member(octets)
                with collect_protocol_warnings() as unset:
                    rebuilt = member.from_data(member(octets).info).data
                self.assertIs(type(layer), member)
                self.assertEqual((messages, unset, rebuilt), ([message], [], octets))

    def test_a_frame_the_members_refuse_stays_raw_quietly(self) -> 'None':
        from pcapkit.protocols.transport.udp.protocol import UDP

        for label, octets, error in self.REFUSED:
            with self.subTest(case=label):
                with mimic('wireshark'), self.assertNoLogs('pcapkit', level='DEBUG'), \
                        collect_protocol_warnings() as messages:
                    layer = UDP(udp(520, 520, octets))
                self.assertEqual((str(layer.protochain), layer.payload.info.error, messages),
                                 ('UDP:Raw', error, []))


@unittest.skipUnless(HAS_SCAPY, 'Scapy is not installed')
class TheInstalledScapyTests(unittest.TestCase):
    """Scapy 2.8.0 reads RIP as the ``scapy`` rows have it."""

    def setUp(self) -> 'None':
        from scapy import VERSION

        skip_unless_pinned(self, 'scapy', VERSION)

    @staticmethod
    def _layers(payload: 'bytes', sport: 'int' = 520, dport: 'int' = 520) -> 'list[object]':
        """The layers Scapy gives ``payload`` behind UDP."""
        from scapy.layers.inet import UDP

        layer, layers = UDP(udp(sport, dport, payload)).payload, []
        while type(layer).__name__ != 'NoPayload':
            layers.append(layer)
            layer = layer.payload
        return layers

    def test_scapy_binds_udp_port_520_either_way(self) -> 'None':
        from scapy.layers.rip import RIP

        for ports in ((520, 520), (50000, 520), (520, 50000)):
            with self.subTest(ports=ports):
                self.assertIsInstance(self._layers(V2_RESPONSE, *ports)[0], RIP)
        self.assertNotIsInstance(self._layers(V2_RESPONSE, 50000, 521)[0], RIP)

    def test_scapy_reads_any_version_s_entries_as_ripv2_s(self) -> 'None':
        """Its ``RIPEntry`` reads RIPv1's must-be-zero fields as a Route Tag, a mask and a Next Hop."""
        from scapy.layers.rip import RIPEntry

        for version in (0, 1, 3):
            with self.subTest(version=version):
                rip, entry = self._layers(header(2, version) + v1_entry(mbz=(5, 6, 7)))
                self.assertEqual(rip.version, version)
                self.assertIsInstance(entry, RIPEntry)
                self.assertEqual((entry.RouteTag, entry.mask, entry.nextHop), (5, '0.0.0.6', '0.0.0.7'))

    def test_scapy_reads_every_0xffff_entry_as_authentication(self) -> 'None':
        from scapy.layers.rip import RIPAuth, RIPEntry

        for version in (1, 2):
            with self.subTest(version=version):
                layers = self._layers(header(2, version) + v2_entry() + PASSWORD)
                self.assertEqual([type(layer) for layer in layers[1:]], [RIPEntry, RIPAuth])

    def test_scapy_knows_no_header_of_rfc_1582_or_rfc_2091(self) -> 'None':
        """It reads entries from octet 4, and keeps a remainder short of one as ``Raw``."""
        from scapy.layers.rip import RIPEntry

        _, entry, raw = self._layers(header(7, 2) + struct.pack('!HBB', 5, 0, 1) + v2_entry())
        self.assertIsInstance(entry, RIPEntry)
        self.assertEqual((entry.AF, entry.RouteTag), (5, 1))
        self.assertEqual(type(raw).__name__, 'Raw')
        _, raw = self._layers(header(9, 2) + bytes((2, 0, 0, 0)))
        self.assertEqual(raw.load, bytes((2, 0, 0, 0)))

    def test_scapy_reads_the_trailer_as_an_authentication_entry(self) -> 'None':
        from scapy.layers.rip import RIPAuth, RIPEntry

        _, auth, entry, trailer = self._layers(V2_MD5)
        self.assertEqual([type(layer) for layer in (auth, entry, trailer)], [RIPAuth, RIPEntry, RIPAuth])
        self.assertEqual((auth.digestoffset, auth.authdatalen, trailer.authtype, trailer.authdata),
                         (44, 16, 1, bytes(range(16))))

    def test_scapy_all_does_not_load_ripng(self) -> 'None':
        """Its ``RIPng`` is in ``scapy.contrib.ripng``, outside ``scapy.all``."""
        import importlib.util
        import sys

        from scapy import all as scapy

        self.assertIsNotNone(importlib.util.find_spec('scapy.contrib.ripng'))
        self.assertFalse(hasattr(scapy, 'RIPng'))
        if 'scapy.contrib.ripng' not in sys.modules:
            self.assertEqual(type(self._layers(bytes((1, 1, 0, 0)) + bytes(20), 521, 521)[0]).__name__, 'Raw')


if __name__ == '__main__':
    unittest.main()
