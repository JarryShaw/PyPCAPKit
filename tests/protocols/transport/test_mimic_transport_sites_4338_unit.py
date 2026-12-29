# -*- coding: utf-8 -*-
"""TCP, UDP and the toolkit's SCTP adapters read each engine's layout through their ``mimic`` modules. C.f. #4338.

None of them names an engine: each asks a site of its package's ``MIMIC_RULES``
through :func:`~pcapkit.utilities.conformance.engine_verdict`. This pins every
engine's verdict at the sites the move added, Wireshark's port pick as
``_wireshark_port`` keeps it, and the readers that ask them: SCPS's escape, the
ExID's width, UDP's next layer and the chunk type that stops an SCTP adapter.

"""
import importlib
import unittest

from tests._support import VALUES, mimic

#: Test tier (#1958): a process variable's switch at each site, interpreter-independent
#: pure Python.
__tier__ = 'LATEST'

#: Each module's new sites, as ``{site: [(args, {engine: verdict})]}``.
EXPECTED = {
    'pcapkit.protocols.transport.tcp.mimic': {
        'scps_binding': [((), {'wireshark': 'octet'})],
        'exp_exid': [((), {'wireshark': 'two_octets'})],
    },
    'pcapkit.protocols.transport.udp.mimic': {
        'next_port': [((), {'wireshark': 'lower'})],
        'next_registry': [((), {'wireshark': 'either'})],
    },
    'pcapkit.toolkit.mimic': {
        'sctp_stops': [((0x00,), {'wireshark': 'read', 'dpkt': 'read', 'scapy': 'read'}),
                       ((0x3F,), {'wireshark': 'read', 'dpkt': 'read', 'scapy': 'stop'}),
                       ((0xFF,), {'wireshark': 'read', 'dpkt': 'read', 'scapy': 'stop'})],
    },
}


class TestTables(unittest.TestCase):
    """Each new site gives each engine's verdict, and none with no engine."""

    def test_sites(self) -> 'None':
        for module, sites in EXPECTED.items():
            table = importlib.import_module(module).MIMIC_RULES
            with self.subTest(module=module):
                self.assertLessEqual(set(sites), {rule.site for rule in table})

    def test_verdicts(self) -> 'None':
        from pcapkit.utilities.conformance import engine_verdict

        for module, sites in EXPECTED.items():
            table = importlib.import_module(module).MIMIC_RULES
            for site, calls in sites.items():
                for args, verdicts in calls:
                    for value in VALUES:
                        with self.subTest(module=module, site=site, args=args, value=value), mimic(value):
                            self.assertEqual(engine_verdict(table[site], *args),
                                             None if value is None else verdicts.get(value))

    def test_scapy_stops_where_it_has_no_class(self) -> 'None':
        from pcapkit.toolkit.mimic import _SCAPY_SCTP_CHUNKS, MIMIC_RULES

        stops = {code for code in range(256) if MIMIC_RULES.sctp_stops.verdict('scapy', code) == 'stop'}
        self.assertEqual(stops, set(range(256)) - _SCAPY_SCTP_CHUNKS)


class TestReaders(unittest.TestCase):
    """Each reader takes its layout from its site, and the specification's with none."""

    def test_wireshark_port(self) -> 'None':
        from pcapkit.protocols.transport.udp.mimic import _wireshark_port

        for ports, bound, port in (((53, 40000), set(), 53), ((40000, 53), set(), 53),
                                   ((53, 40000), {40000}, 40000), ((53, 40000), {53, 40000}, 53),
                                   ((7, 7), set(), 7)):
            with self.subTest(ports=ports, bound=bound):
                self.assertEqual(_wireshark_port(ports, bound), port)

    def test_udp_next_layer(self) -> 'None':
        from pcapkit.protocols.transport.udp.protocol import UDP

        # NOTE: 6635, MPLS-in-UDP, is bound by its destination port alone (#3763), and 53, DNS, by either.
        for value in VALUES:
            wireshark = value == 'wireshark'
            with self.subTest(value=value), mimic(value):
                port = UDP._next_layer_port((53, 6635))  # pylint: disable=protected-access
                registry = UDP._next_layer_registry(6635, (6635, 40000))  # pylint: disable=protected-access
                self.assertEqual(port, 53 if wireshark else 6635)
                self.assertIs(registry, UDP.__dstport__ if wireshark else UDP.__proto__)

    def test_sctp_stops(self) -> 'None':
        from pcapkit.toolkit.pcap import _sctp_stops

        for value, stops in ((None, True), ('wireshark', False), ('dpkt', False), ('scapy', True)):
            with self.subTest(value=value), mimic(value):
                self.assertIs(_sctp_stops(0x3F), stops)
                self.assertIs(_sctp_stops(0x00), False)

    def test_tcp_exid_width(self) -> 'None':
        from pcapkit.const.tcp.exid import ExID
        from pcapkit.protocols.transport.tcp.protocol import TCP

        wide = next(member for member in ExID if member.value > 0xFFFF)
        option = bytes((253, 8)) + wide.value.to_bytes(4, 'big') + b'\x00\x00'
        header = bytes(12) + bytes((0x70, 0x02)) + bytes(6) + option + b'\x00' * 4
        for value, exid in ((None, wide), ('wireshark', wide.value >> 16), ('dpkt', wide), ('scapy', wide)):
            with self.subTest(value=value), mimic(value):
                read = TCP(header).info.options[253].exid
                self.assertEqual(read, exid)
