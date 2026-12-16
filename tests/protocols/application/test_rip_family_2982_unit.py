# -*- coding: utf-8 -*-
"""RIPv1, RIPv2 and RIPng are members of the RIP family, over UDP ports 520 and 521 (#2982).

``RIPv2`` and ``RIPng`` take the family's name plus a version, so they subclass
``RIP`` by Grouping by Name, as ``DHCPv6`` does ``DHCP`` (#3624), and ``RIPv1`` is
the member RFC 1058 names plain ``RIP``. ``RIP.id()`` lists the family, so
``'RIP' in`` selects any member, and each member's ``id()`` narrows to its own name.
UDP port 520 binds the base, which picks RIPv1 or RIPv2 by the Version octet, as a
sender's port or a receiver's (RFC 1058, section 3.1; RFC 2453, section 3.6), and
RIPv1 for a version over 2 (RFC 1058, section 3.4); port 521 binds RIPng, whose
version 1 the octet does not tell from RIPv1's (RFC 2080, section 2.1). A message no
member reads is left ``Raw`` behind UDP, quietly.

"""
from __future__ import annotations

import logging
import struct
import unittest

#: Test tier (#1958): hand-picked cases of one family's membership, and a round
#: trip of each member, not a sweep.
__tier__ = 'ALL'


def udp(sport: 'int', dport: 'int', payload: 'bytes', wire: 'int | None' = None) -> 'bytes':
    """A UDP datagram of ``payload``, its Length ``wire`` octets of it or all of them."""
    return struct.pack('!HHHH', sport, dport, 8 + (len(payload) if wire is None else wire), 0) + payload


#: A RIPv1 Response of one route (RFC 1058, section 3.1).
V1 = bytes((2, 1, 0, 0)) + struct.pack('!HH4sIII', 2, 0, bytes((10, 0, 0, 0)), 0, 0, 1)
#: A RIPv2 Response of one route (RFC 2453, section 4).
V2 = bytes((2, 2, 0, 0)) + struct.pack('!HH4s4s4sI', 2, 0, bytes((10, 0, 0, 0)), bytes((255, 255, 255, 0)),
                                       bytes(4), 1)
#: A RIPng Response of a next hop and a route through it (RFC 2080, sections 2.1 and 2.1.1).
NG = (bytes((2, 1, 0, 0)) + bytes.fromhex('fe80' + '00' * 13 + '01') + struct.pack('!HBB', 0, 0, 0xFF)
      + bytes.fromhex('20010db8' + '00' * 12) + struct.pack('!HBB', 9, 32, 1))


class RIPFamilyTests(unittest.TestCase):
    """The family's names, its members' bindings, and a round trip of each."""

    def test_ids_and_subclasses(self) -> 'None':
        from pcapkit.protocols.application.application import Application
        from pcapkit.protocols.application.rip.protocol import RIP
        from pcapkit.protocols.application.ripng.protocol import RIPng
        from pcapkit.protocols.application.ripv1.protocol import RIPv1
        from pcapkit.protocols.application.ripv2.protocol import RIPv2

        self.assertTrue(issubclass(RIP, Application))
        for member, name, ids, alias, info_name in ((RIPv1, 'Routing Information Protocol', ('RIP',), 'RIPv1', 'rip'),
                                                    (RIPv2, 'Routing Information Protocol version 2', ('RIPv2',),
                                                     'RIPv2', 'rip'),
                                                    (RIPng, 'RIPng for IPv6', ('RIPng',), 'RIPng', 'ripng')):
            layer = member({RIPv1: V1, RIPv2: V2, RIPng: NG}[member])
            with self.subTest(member=member.__name__):
                self.assertTrue(issubclass(member, RIP))
                self.assertEqual(member.id(), ids)
                self.assertEqual((layer.name, layer.alias, layer.info_name, layer.layer),
                                 (name, alias, info_name, 'Application'))
        self.assertEqual(RIP.id(), ('RIP', 'RIPv2', 'RIPng'))
        self.assertFalse(issubclass(RIPng, (RIPv1, RIPv2)))

    def test_udp_port_520_binds_the_base(self) -> 'None':
        """As the sender's port or the receiver's, under every mimic."""
        from pcapkit.const.reg.apptype.udp import UDP as AppType_UDP
        from pcapkit.protocols.application.rip.protocol import RIP
        from pcapkit.protocols.application.ripng.protocol import RIPng
        from pcapkit.protocols.application.ripv1.protocol import RIPv1
        from pcapkit.protocols.application.ripv2.protocol import RIPv2
        from pcapkit.protocols.transport.udp.protocol import UDP
        from tests._support import VALUES, mimic

        for klass, member in ((RIP, AppType_UDP.router), (RIPv1, AppType_UDP.router),
                              (RIPv2, AppType_UDP.router), (RIPng, AppType_UDP.ripng)):
            with self.subTest(index=klass.__name__):
                self.assertIs(klass.index_member(), member)
        for value in VALUES:
            for message, chain, selected in ((V1, 'UDP:RIPv1', 'RIPv1'), (V2, 'UDP:RIPv2', 'RIPv2'),
                                             (bytes((2, 3)) + V1[2:], 'UDP:RIPv1', 'RIPv1'),
                                             (bytes((2, 255)) + V1[2:], 'UDP:RIPv1', 'RIPv1')):
                for ports in ((520, 520), (50000, 520), (520, 50000)):
                    with self.subTest(mimic=value, chain=chain, ports=ports), mimic(value):
                        layer = UDP(udp(*ports, message))
                        self.assertEqual(str(layer.protochain), chain)
                        self.assertTrue('RIP' in layer and selected in layer)
                        self.assertNotIn('RIPng', layer)
                        self.assertEqual(layer.info.rip.entries[0].metric, 1)

    def test_udp_port_521_binds_ripng(self) -> 'None':
        from pcapkit.protocols.transport.udp.protocol import UDP
        from tests._support import VALUES, mimic

        for value in VALUES:
            for ports in ((521, 521), (50000, 521), (521, 50000)):
                with self.subTest(mimic=value, ports=ports), mimic(value):
                    layer = UDP(udp(*ports, NG))
                    self.assertEqual(str(layer.protochain), 'UDP:RIPng')
                    self.assertTrue('RIP' in layer and 'RIPng' in layer)
                    self.assertFalse('RIPv1' in layer or 'RIPv2' in layer)
                    self.assertEqual(str(layer.info.ripng.entries[1].prefix), '2001:db8::')

    def test_a_message_no_member_reads_is_raw_behind_udp_quietly(self) -> 'None':
        """Version 0 is RFC 1058's to ignore and IANA's to discard; a datagram ends inside its entry (#2588)."""
        from pcapkit.protocols.transport.udp.protocol import UDP
        from tests._support import VALUES, assert_no_logs, collect_protocol_warnings, mimic

        entries = 'octet(s) of entries on the wire, not a whole number of 20-octet entries'
        for value in VALUES:
            for label, port, message, wire, error in (
                    ('version 0', 520, bytes((2, 0)) + V1[2:], None, 'RIP: invalid version: 0'),
                    ('RIPng version 2', 521, bytes((2, 2)) + NG[2:], None, 'RIPng: invalid version: 2'),
                    ('RIPv2 ends inside an entry', 520, V2[:20], 20, f'RIPv2: 16 {entries}'),
                    ('RIPng ends inside an entry', 521, NG[:30], 30, f'RIPng: 26 {entries}')):
                with self.subTest(mimic=value, case=label):
                    with mimic(value), assert_no_logs(self, 'pcapkit', logging.DEBUG), \
                            collect_protocol_warnings() as messages:
                        layer = UDP(udp(port, port, message, wire))
                    self.assertEqual((str(layer.protochain), layer.payload.data, layer.payload.info.error, messages),
                                     ('UDP:Raw', message, error, []))

    def test_each_member_round_trips(self) -> 'None':
        """Parse then rebuild, through the base and the member, and build then parse."""
        from pcapkit.protocols.application.rip.protocol import RIP
        from pcapkit.protocols.application.ripng.protocol import RIPng
        from pcapkit.protocols.application.ripv1.protocol import RIPv1
        from pcapkit.protocols.application.ripv2.protocol import RIPv2
        from tests._support import collect_protocol_warnings

        with collect_protocol_warnings() as messages:
            for member, octets, fields in (
                    (RIPv1, V1, {'command': 2, 'entries': [{'address': '10.0.0.0', 'metric': 1}]}),
                    (RIPv2, V2, {'command': 2, 'entries': [{'address': '10.0.0.0', 'mask': '255.255.255.0',
                                                            'metric': 1}]}),
                    (RIPng, NG, {'command': 2, 'entries': [{'prefix': 'fe80::1', 'metric': 0xFF},
                                                           {'prefix': '2001:db8::', 'route_tag': 9,
                                                            'prefix_len': 32, 'metric': 1}]})):
                with self.subTest(member=member.__name__):
                    parsed = member(octets)
                    self.assertEqual(parsed.length, len(octets))
                    self.assertEqual(RIP.from_data(parsed.info).data, octets)
                    self.assertEqual(member.from_data(parsed.info).data, octets)
                    self.assertEqual(member.from_data(parsed.info.to_dict()).data, octets)
                    built = member.from_fields(**fields)
                    self.assertEqual(built.data, octets)
                    self.assertEqual(member(built.data).info, built.info)
        self.assertEqual(messages, [])


if __name__ == '__main__':
    unittest.main()
