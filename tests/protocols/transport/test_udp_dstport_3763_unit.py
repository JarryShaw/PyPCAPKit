# -*- coding: utf-8 -*-
"""UDP binds a protocol by its destination port alone, in ``UDP.__dstport__`` (#3763).

RFC 7510 section 3 sends MPLS-in-UDP to port 6635 from "a 16-bit entropy value", so a
datagram to 6635 is MPLS whatever its source port, and one from 6635 to another port
is looked up in ``UDP.__proto__``, under every ``PCAPKIT_MIMIC`` value but
``wireshark``, which looks either port up, the lower first, as Wireshark's
``decode_udp_ports`` does. ``UDP.register_dstport`` and its ``register_udp_dstport``
wrapper write the registry. :class:`TheInstalledScapyTests` and
:class:`TheInstalledDpktTests` check the UDP page's Mimic Mode rows against the
engines themselves.

Every datagram is built by hand, and each rebuilds byte-exactly.

"""
# Deferring these is the design: each test runs on the import live at the time.
# pylint: disable=import-outside-toplevel

import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import HAS_DPKT, HAS_SCAPY, VALUES, mimic, skip_unless_pinned
from tests.foundation import _roundtrip as wire

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): the next-layer lookup of one protocol, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: An MPLS label stack of one entry, label 16 with its S bit set and a TTL of 64,
#: then octets that, as no binding names label 16, stay raw (RFC 3032 section 2.1).
STACK = bytes.fromhex('00010140') + b'\x01\x02\x03\x04'

#: A port no registry holds, above 6635, and DNS's, a ``UDP.__proto__`` port below it.
HIGHER, LOWER = 40000, 53

#: ``(source port, destination port)`` of each datagram ``UDP.analyze`` is checked on.
PAIRS = ((6635, HIGHER), (LOWER, 6635), (HIGHER, 6635), (6635, LOWER), (6635, 6635))


def _udp(sport: 'int', dport: 'int', payload: 'bytes' = STACK, **kwargs: 'Any') -> 'Any':
    from pcapkit.protocols.transport.udp.protocol import UDP

    data = wire.udp(payload, sport=sport, dport=dport)
    return UDP(data, len(data), **kwargs)


class _Rebuild(unittest.TestCase):

    def _assert_rebuilds(self, layer: 'Any') -> None:
        """``layer`` rebuilds byte-exactly from its info, and from ``info.to_dict()``."""
        for data in (layer.info, layer.info.to_dict()):
            with self.subTest(data=type(data).__name__):
                rebuilt = type(layer).from_data(data)
                self.assertEqual(rebuilt.data.hex(), layer.data.hex())
                self.assertEqual(rebuilt.info, layer.info)


class LookupTests(_Rebuild):
    """A datagram to a port ``UDP.__dstport__`` holds is its protocol, whatever its source port."""

    def test_a_datagram_from_6635_to_an_unbound_higher_port_is_not_mpls(self) -> None:
        """Its source port is entropy; Wireshark reads it as MPLS, by its lower port."""
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                layer = _udp(6635, HIGHER)
                if value == 'wireshark':
                    self.assertEqual(layer.protochain.chain, 'UDP:MPLS:Raw')
                else:
                    self.assertEqual(layer.protochain.chain, 'UDP:Raw')
                    self.assertEqual(layer.payload.info.protocol, 6635)
                self._assert_rebuilds(layer)

    def test_a_datagram_to_6635_from_a_bound_lower_port_is_mpls(self) -> None:
        """Wireshark reads it by its lower port, as DNS, which refuses the stack."""
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                layer = _udp(LOWER, 6635)
                if value == 'wireshark':
                    self.assertEqual(layer.protochain.chain, 'UDP:Raw')
                    self.assertEqual(layer.payload.info.protocol, LOWER)
                else:
                    self.assertEqual(layer.protochain.chain, 'UDP:MPLS:Raw')
                self._assert_rebuilds(layer)

    def test_a_datagram_to_6635_from_an_unbound_port_is_mpls(self) -> None:
        for value in VALUES:
            for sport in (HIGHER, 6635):
                with self.subTest(mimic=value, sport=sport), mimic(value):
                    layer = _udp(sport, 6635)
                    self.assertEqual(layer.protochain.chain, 'UDP:MPLS:Raw')
                    self._assert_rebuilds(layer)

    def test_an_empty_payload_or_a_stop_keeps_it_from_mpls(self) -> None:
        from pcapkit.protocols.misc.no_payload.protocol import NoPayload
        from pcapkit.protocols.misc.raw.protocol import Raw

        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                self.assertIsInstance(_udp(HIGHER, 6635, b'').payload, NoPayload)
                stopped = _udp(HIGHER, 6635, protocol='UDP').payload
                self.assertIsInstance(stopped, Raw)
                self.assertEqual(stopped.info.protocol, 6635)

    def test_a_next_layer_given_no_length_reads_the_whole_payload(self) -> None:
        from pcapkit.protocols.link.mpls.protocol import MPLS

        layer = _udp(HIGHER, 6635)
        with mimic(None):
            nested = layer._import_next_layer(6635)  # pylint: disable=protected-access
        self.assertIsInstance(nested, MPLS)
        self.assertEqual(nested.data, STACK)

    def test_analyze_reads_each_pair_as_a_datagram_does(self) -> None:
        """By port numbers and by the ``AppType`` members UDP flow tracing hands it."""
        from pcapkit.const.reg.apptype import AppType, TransportProtocol
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.protocols.transport.udp.protocol import UDP

        for value in VALUES:
            for sport, dport in PAIRS:
                with mimic(value):
                    layer = _udp(sport, dport).payload
                    members = tuple(AppType.get(port, proto=TransportProtocol.udp) for port in (sport, dport))
                    for ports in ((sport, dport), members):
                        with self.subTest(mimic=value, ports=ports):
                            analyzed = UDP.analyze(ports, STACK)
                            self.assertIs(type(analyzed), type(layer))
                            if isinstance(layer, Raw):
                                self.assertEqual(analyzed.info.protocol, layer.info.protocol)

    def test_analyze_with_one_port_looks_it_up_as_a_datagram_would(self) -> None:
        """A destination port alone is a destination port; a source port alone is one only to Wireshark."""
        from pcapkit.protocols.link.mpls.protocol import MPLS
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.protocols.transport.udp.protocol import UDP

        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                self.assertIsInstance(UDP.analyze((None, 6635), STACK), MPLS)
                self.assertIsInstance(UDP.analyze((6635, None), STACK), MPLS if value == 'wireshark' else Raw)

    def test_a_miss_does_not_grow_the_registries(self) -> None:
        from pcapkit.protocols.transport.udp.protocol import UDP

        sizes = len(UDP.__dstport__), len(UDP.__proto__)
        for value in VALUES:
            with mimic(value):
                for sport, dport in PAIRS + ((HIGHER, HIGHER + 1),):
                    _udp(sport, dport)
                    UDP.analyze((sport, dport), STACK)
        self.assertEqual((len(UDP.__dstport__), len(UDP.__proto__)), sizes)


class RegistrationTests(unittest.TestCase):
    """``UDP.register_dstport`` and ``register_udp_dstport`` write ``UDP.__dstport__``."""

    def setUp(self) -> None:
        from pcapkit.protocols.transport.udp.protocol import UDP

        saved = dict(UDP.__dstport__)

        def restore() -> None:
            UDP.__dstport__.clear()
            UDP.__dstport__.update(saved)

        self.addCleanup(restore)

    def test_a_new_port_registers_without_a_warning(self) -> None:
        from pcapkit.const.reg.apptype import AppType, TransportProtocol
        from pcapkit.foundation.registry import register_udp_dstport
        from pcapkit.protocols.link.mpls.protocol import MPLS
        from pcapkit.protocols.transport.udp.protocol import UDP

        member = AppType.get(HIGHER + 1, proto=TransportProtocol.udp)
        with warnings.catch_warnings():
            warnings.simplefilter('error')
            register_udp_dstport(HIGHER, MPLS)
            register_udp_dstport(member, MPLS)
        self.assertIs(UDP.__dstport__[HIGHER], MPLS)
        self.assertEqual([type(code) for code in UDP.__dstport__ if code == HIGHER + 1], [int])
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                chain = _udp(LOWER, HIGHER).protochain.chain
                self.assertEqual(chain, 'UDP:Raw' if value == 'wireshark' else 'UDP:MPLS:Raw')

    def test_handing_back_the_shipped_entry_is_a_silent_no_op(self) -> None:
        from pcapkit.corekit.module import ModuleDescriptor
        from pcapkit.foundation.registry import register_udp_dstport
        from pcapkit.protocols.transport.udp.protocol import UDP

        shipped = UDP.__dstport__[6635]
        with warnings.catch_warnings():
            warnings.simplefilter('error')
            UDP.register_dstport(6635, shipped)
            register_udp_dstport(6635, ModuleDescriptor('pcapkit.protocols.link.mpls.protocol', 'MPLS'))
        self.assertIs(UDP.__dstport__[6635], shipped)

    def test_an_override_warns_and_the_shipped_entry_restores_it(self) -> None:
        from pcapkit.foundation.registry import register_udp_dstport
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.protocols.transport.udp.protocol import UDP
        from pcapkit.utilities.warnings import RegistryWarning

        shipped = UDP.__dstport__[6635]
        with self.assertWarns(RegistryWarning):
            register_udp_dstport(6635, Raw)
        self.assertIs(UDP.__dstport__[6635], Raw)
        with mimic(None):
            self.assertEqual(_udp(HIGHER, 6635).protochain.chain, 'UDP:Raw')
        with self.assertWarns(RegistryWarning):
            UDP.register_dstport(6635, shipped)
        self.assertIs(UDP.__dstport__[6635], shipped)
        with mimic(None):
            self.assertEqual(_udp(HIGHER, 6635).protochain.chain, 'UDP:MPLS:Raw')

    def test_the_registrars_refuse_a_bad_port_or_protocol(self) -> None:
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.corekit.module import ModuleDescriptor
        from pcapkit.foundation.registry import register_udp_dstport
        from pcapkit.protocols.link.mpls.protocol import MPLS
        from pcapkit.protocols.transport.udp.protocol import UDP
        from pcapkit.utilities.exceptions import RegistryError

        before = dict(UDP.__dstport__)
        cases = (
            lambda: register_udp_dstport(True, MPLS),
            lambda: register_udp_dstport(TransType.UDP, MPLS),  # type: ignore[arg-type]
            lambda: register_udp_dstport('6635', MPLS),  # type: ignore[arg-type]
            lambda: register_udp_dstport(HIGHER, int),  # type: ignore[arg-type]
            lambda: UDP.register_dstport(HIGHER, ModuleDescriptor('builtins', 'int')),
            lambda: UDP.register_dstport(HIGHER, 'MPLS'),  # type: ignore[arg-type]
        )
        for index, case in enumerate(cases):
            with self.subTest(case=index), self.assertRaises(RegistryError):
                case()
            self.assertEqual(UDP.__dstport__, before)


@unittest.skipUnless(HAS_SCAPY, 'Scapy is not installed')
class TheInstalledScapyTests(unittest.TestCase):
    """Scapy 2.8.0 binds MPLS to UDP destination port 6635 alone, as the ``scapy`` row has it."""

    def setUp(self) -> None:
        from scapy import VERSION

        skip_unless_pinned(self, 'scapy', VERSION)

    def test_scapy_reads_a_datagram_to_6635_and_not_one_from_it(self) -> None:
        from scapy.contrib.mpls import MPLS as ScapyMPLS
        from scapy.layers.inet import UDP as ScapyUDP

        self.assertIsInstance(ScapyUDP(wire.udp(STACK, sport=HIGHER, dport=6635)).payload, ScapyMPLS)
        self.assertNotIsInstance(ScapyUDP(wire.udp(STACK, sport=6635, dport=HIGHER)).payload, ScapyMPLS)

    def test_scapy_guesses_the_layer_it_bound_first_where_both_ports_are_bound(self) -> None:
        """The departure: MPLS reads a datagram to 6635 from port 53, whichever layer Scapy bound first."""
        from scapy.contrib.mpls import MPLS as ScapyMPLS
        from scapy.layers.dns import DNS
        from scapy.layers.inet import UDP as ScapyUDP

        packet = ScapyUDP(wire.udp(STACK, sport=LOWER, dport=6635))
        bound = [klass for fields, klass in ScapyUDP.payload_guess if klass in (DNS, ScapyMPLS)
                 and all(packet.getfieldval(name) == field for name, field in fields.items())]
        self.assertEqual(set(bound), {DNS, ScapyMPLS})
        self.assertIs(packet.guess_payload_class(STACK), bound[0])
        with mimic('scapy'):
            self.assertEqual(_udp(LOWER, 6635).protochain.chain, 'UDP:MPLS:Raw')


@unittest.skipUnless(HAS_DPKT, 'dpkt is not installed')
class TheInstalledDpktTests(unittest.TestCase):
    """dpkt binds no UDP port, as the ``dpkt`` row has it."""

    def test_dpkt_keeps_each_payload_as_octets(self) -> None:
        import dpkt

        for sport, dport in ((HIGHER, 6635), (6635, HIGHER), (LOWER, 6635)):
            with self.subTest(sport=sport, dport=dport):
                self.assertEqual(dpkt.udp.UDP(wire.udp(STACK, sport=sport, dport=dport)).data, STACK)


if __name__ == '__main__':
    unittest.main()
