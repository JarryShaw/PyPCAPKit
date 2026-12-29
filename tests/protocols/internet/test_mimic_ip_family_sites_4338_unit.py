# -*- coding: utf-8 -*-
"""The IP family reads each engine's layout through its ``mimic`` modules. C.f. #4338.

IPv4, IPv6, IPv6-Route, HIP, AH and ESP name no engine: each asks a site of its
package's ``MIMIC_RULES``, or of :data:`~pcapkit.protocols.internet.ipsec.mimic.MIMIC_RULES`
for the one AH and ESP share, through :func:`~pcapkit.utilities.conformance.engine_verdict`.
This pins every engine's verdict at the sites the move added, Wireshark's ESN arithmetic
as ``_wireshark_esn`` keeps it, and the ICMPv6 decider ``_scapy_carries_cut``.

"""
import importlib
import unittest
import unittest.mock
from typing import TYPE_CHECKING

from tests._support import VALUES, mimic

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a process variable's switch at each site, interpreter-independent
#: pure Python.
__tier__ = 'LATEST'


def _cipher(name: 'str') -> 'Any':
    """The ESP cipher of ``name``."""
    from pcapkit.const.esp.cipher import Cipher
    return Cipher[name]


#: Each module's new sites, as ``{site: [(args, {engine: verdict})]}``.
EXPECTED = {
    'pcapkit.protocols.internet.ipv4.mimic': {
        'short_total_length': [((), {'scapy': 'rest'})],
        'framing': [((), {'wireshark': 'framed'})],
        'ah_input': [((), {'scapy': 'zero_mutable_fields'})],
    },
    'pcapkit.protocols.internet.ipv6.mimic': {
        'framing': [((), {'wireshark': 'framed'})],
        'jumbo_cut': [((), {'wireshark': 'missing'})],
        'jumbo_fragment': [((), {'wireshark': 'sized'})],
        'ah_input': [((), {'scapy': 'zero_mutable_fields'})],
    },
    'pcapkit.protocols.internet.ipv6_route.mimic': {
        'tail': [((), {'scapy': 'payload'})],
        'held_rebuild': [((), {'scapy': 'held'})],
    },
    'pcapkit.protocols.internet.hip.mimic': {
        'id_list_kept': [((), {'wireshark': 'whole'})],
    },
    'pcapkit.protocols.internet.ipsec.mimic': {
        'esn': [((), {'scapy': 'as_is'})],
    },
    'pcapkit.protocols.internet.esp.mimic': {
        'esn_window': [((), {'wireshark': 'fixed'})],
        'first_valid': [((), {'wireshark': 'recorded'})],
        'aead_integrity': [(('ENCR_AES_GCM_16_IIV',), {'wireshark': 'none'}),
                           (('ENCR_CHACHA20_POLY1305_IIV',), {}), (('ENCR_AES_GCM_16',), {})],
        'iiv_nonce': [(('ENCR_AES_GCM_16_IIV',), {'wireshark': 'zeroed'}),
                      (('ENCR_CHACHA20_POLY1305_IIV',), {'wireshark': 'zeroed'}),
                      (('ENCR_AES_CCM_8_IIV',), {}), (('ENCR_AES_GCM_16',), {})],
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
                    values = tuple(_cipher(arg) for arg in args)
                    for value in VALUES:
                        with self.subTest(module=module, site=site, args=args, value=value), mimic(value):
                            self.assertEqual(engine_verdict(table[site], *values),
                                             None if value is None else verdicts.get(value))

    def test_esp_and_ah_share_the_esn_site(self) -> 'None':
        from pcapkit.protocols.internet.ah import protocol as ah
        from pcapkit.protocols.internet.esp import protocol as esp
        from pcapkit.protocols.internet.ipsec.mimic import MIMIC_RULES

        self.assertIs(ah.MIMIC_RULES, MIMIC_RULES)
        self.assertIs(esp.IPSEC_RULES, MIMIC_RULES)


class TestWiresharkESN(unittest.TestCase):
    """Wireshark moves the SA's ESN High Bits by at most one subspace against the first valid packet."""

    def test_arithmetic(self) -> 'None':
        from pcapkit.protocols.internet.esp.mimic import _wireshark_esn

        cases = (
            ((5, 0x9000, 0x0FFF), (6 << 32) | 0x0FFF),
            ((5, 0x9000, 0x1000), (5 << 32) | 0x1000),
            ((5, 0x10, 0xFFFF8010), (4 << 32) | 0xFFFF8010),
            ((5, 0x10, 0xFFFF800F), (5 << 32) | 0xFFFF800F),
            ((5, 0, 7), (5 << 32) | 7),
            # A first valid packet at 0x8000 moves the high bits under neither branch.
            ((5, 0x8000, 0), 5 << 32),
            ((5, 0x8000, 0xFFFFFFFF), (5 << 32) | 0xFFFFFFFF),
            ((5, 0x8001, 0), 6 << 32),
            ((0xFFFFFFFF, 0x9000, 0), 0),
            ((0, 0x10, 0xFFFFFFFF), (0xFFFFFFFF << 32) | 0xFFFFFFFF),
        )
        for args, full in cases:
            with self.subTest(args=args):
                self.assertEqual(_wireshark_esn(*args), full)

    def test_extend_reads_it_under_wireshark_alone(self) -> 'None':
        from pcapkit.corekit.ipsec import extend_sequence
        from pcapkit.protocols.internet.esp.protocol import SecurityAssociation

        association = SecurityAssociation(1, esn=True, seq=(7 << 32) | 0x1000, seqh=5)
        rfc = extend_sequence(0x0FFF, top=(7 << 32) | 0x1000, window=64)
        self.assertNotIn(rfc, ((6 << 32) | 0x0FFF, (5 << 32) | 0x0FFF))
        for value, full in ((None, rfc), ('wireshark', (6 << 32) | 0x0FFF), ('dpkt', rfc),
                            ('scapy', (5 << 32) | 0x0FFF)):
            with self.subTest(value=value), mimic(value):
                self.assertEqual(association.extend(0x0FFF, first=0x9000), full)


class TestICMPv6Deciders(unittest.TestCase):
    """An ND option of a frame reads as cut where the data ends only as Scapy 2.8.0 reads it."""

    def test_carries_cut(self) -> 'None':
        from pcapkit.protocols.internet.icmpv6 import mimic as module
        from pcapkit.utilities.compat import scoped_set
        from pcapkit.utilities.contextvars import (scapy_nd_cut_list, scapy_nd_option_reader,
                                                   scapy_reads_captured)

        self.assertIs(module._scapy_carries_cut({}, True, None), False)
        with scoped_set(scapy_nd_cut_list, True):
            self.assertIs(module._scapy_carries_cut({}, False, None), True)
        with scoped_set(scapy_nd_option_reader, print):
            self.assertIs(module._scapy_carries_cut({}, False, None), False)
            self.assertIs(module._scapy_carries_cut({}, False, {}), True)
        with unittest.mock.patch.object(module, '_capture_cut', return_value=True):
            self.assertIs(module._scapy_carries_cut({}, True, None), False)
            with scoped_set(scapy_reads_captured, False):
                self.assertIs(module._scapy_carries_cut({}, True, None), True)
                self.assertIs(module._scapy_carries_cut({}, False, None), False)
