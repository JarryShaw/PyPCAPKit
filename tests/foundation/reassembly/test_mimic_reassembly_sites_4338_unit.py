# -*- coding: utf-8 -*-
"""GitHub issue #4338: IP reassembly's engine choices read the reassembly ``mimic`` module.

Each choice :class:`~pcapkit.foundation.reassembly.ip.reassembly.IP` and
:class:`~pcapkit.foundation.reassembly.reassembly.ReassemblyBase` made by
``config.MIMIC`` is now a site of :mod:`pcapkit.foundation.reassembly.mimic`, and
Scapy's lining up of fragments and Wireshark's measures of a fragment, which only
those engines' sites reach, move there as ``_line_up``, ``_cut_short`` and
``_carries_no_data``. Each site must give what the old code gave under every
:envvar:`PCAPKIT_MIMIC` value: :data:`OLD` and :data:`FACTS` hold the base's
expressions, copied verbatim but for ``config.MIMIC``, which they take as
``engine``, and ``self``, which they take as ``reasm``. As the base's IPv6
overrides did, the deciders read a fragment as IPv6's for any subclass of IPv6's
reassembler, whatever its ``__protocol_name__``.

"""
import math
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import VALUES, mimic
from tests.foundation.reassembly.test_ip_fragment_cut_short_3288_unit import FIRST_CUT, cut
from tests.foundation.reassembly.test_ip_overlap_resolution_3227_3275_unit import summary

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a process variable's switch at each site, interpreter-independent
#: pure Python.
__tier__ = 'LATEST'

#: Each site, how the reader reads it, and the base's expression it replaces.
OLD = {
    'whole_datagram': (lambda verdict: verdict != 'keep',
                       lambda engine: engine not in ('wireshark', 'scapy')),
    'atomic_fragment': (lambda verdict: (verdict == 'ignore', verdict == 'join'),
                        lambda engine: (engine == 'wireshark', engine == 'scapy')),
    'below_header': (lambda verdict: verdict != 'line_up', lambda engine: engine != 'scapy'),
    'tail': (lambda verdict: verdict != 'first', lambda engine: not engine == 'wireshark'),
    'datagram_end': (lambda verdict: verdict == 'furthest', lambda engine: engine == 'scapy'),
    'overlap': (lambda verdict: verdict != 'keep', lambda engine: not engine == 'wireshark'),
    'join': (lambda verdict: verdict == 'line_up', lambda engine: engine == 'scapy'),
    'overwrite': (lambda verdict: verdict == 'earlier', lambda engine: engine == 'wireshark'),
    'header': (lambda verdict: verdict == 'first', lambda engine: engine == 'wireshark'),
    'expiry': (lambda verdict: math.inf if verdict == 'never' else 30.0,
               lambda engine: math.inf if engine in ('wireshark', 'scapy') else 30.0),
}


def old_cut_short(reasm: 'Any', info: 'Any') -> 'bool':
    """The base's ``IP._cut_short``, and ``IPv6._cut_short`` for an IPv6 reassembler."""
    from pcapkit.corekit.const.ip_header import IPV6_HEADER_LEN
    from pcapkit.foundation.reassembly.ipv6.reassembly import IPv6

    if isinstance(reasm, IPv6):
        if len(info.header) < IPV6_HEADER_LEN:
            return False
        declared = int.from_bytes(info.header[4:6], 'big') - reasm._header_overhead(info.ihl) - 8
        return len(info.payload) < declared
    return len(info.payload) < info.tl - info.ihl


def old_carries_no_data(reasm: 'Any', info: 'Any') -> 'bool':
    """The base's ``IP._carries_no_data``, and ``IPv6._carries_no_data`` for an IPv6 reassembler."""
    from pcapkit.corekit.const.ip_header import IPV6_HEADER_LEN
    from pcapkit.foundation.reassembly.ipv6.reassembly import IPv6

    if isinstance(reasm, IPv6):
        if len(info.header) < IPV6_HEADER_LEN:
            return not info.payload
        return int.from_bytes(info.header[4:6], 'big') <= reasm._header_overhead(info.ihl) + 8
    if info.tl:
        return info.tl == info.ihl
    return not info.payload


#: Each site deciding on a fragment, how the reader reads it, and the base's expression it replaces.
FACTS = {
    'cut_short': (lambda verdict: verdict == 'leave',
                  lambda engine, reasm, info: engine == 'wireshark' and old_cut_short(reasm, info)),
    'no_data': (lambda verdict: verdict == 'leave',
                lambda engine, reasm, info: engine == 'wireshark' and old_carries_no_data(reasm, info)),
}


def fragments() -> 'list[tuple[bool, Any]]':
    """IPv4 and IPv6 fragments either side of each length either decider compares."""
    from pcapkit.foundation.reassembly.ip.data import Packet

    extension = b'\x11\x00' + bytes(6)  # an 8-octet extension header, Hdr Ext Len 0
    found = []  # type: list[tuple[bool, Any]]
    for v6 in (False, True):
        for declared in (0, 1, 8, 16):
            for held in sorted({0, max(declared - 1, 0), declared, declared + 1}):
                for ext in ((b'', extension) if v6 else (b'',)):
                    found.append((v6, cut(v6=v6, num=1, fo=8, mf=True, payload=bytes(held), declared=declared,
                                          extension=ext)))
    whole = cut(v6=False, num=1, fo=8, mf=True, payload=b'', declared=0)
    for ihl, tl, held in ((20, 0, 0), (20, 0, 1), (20, 10, 0), (24, 24, 0), (20, 21, 1)):
        found.append((False, Packet(whole.bufid, 1, 8, ihl, True, tl, bytes(ihl), bytearray(held), whole.timestamp)))
    whole = cut(v6=True, num=1, fo=8, mf=True, payload=b'', declared=0)
    for size, held in ((4, 0), (4, 8), (39, 0), (39, 8)):
        found.append((True, Packet(whole.bufid, 1, 8, size, True, size + held, whole.header[:size], bytearray(held),
                                   whole.timestamp)))
    return found


def reassemblers(v6: 'bool') -> 'list[Any]':
    """IPv6's or IPv4's reassembler, and subclasses of it under another's name or a name of their own."""
    from pcapkit.foundation.reassembly.ipv4.reassembly import IPv4
    from pcapkit.foundation.reassembly.ipv6.reassembly import IPv6

    if v6:
        return [IPv6, type('MyIPv6', (IPv6,), {'__protocol_name__': 'MyIPv6'})]
    return [IPv4, type('MyIPv4', (IPv4,), {'__protocol_name__': 'IPv6'})]


class TestSites(unittest.TestCase):
    """Each site gives what the base's expression gave, under every value."""

    def test_sites(self) -> 'None':
        from pcapkit.foundation.reassembly.mimic import MIMIC_RULES
        from pcapkit.utilities.conformance import engine_verdict

        self.assertEqual(sorted(site.key for site in map(MIMIC_RULES.__getitem__, OLD)), sorted(OLD))
        for value in VALUES:
            with mimic(value):
                for site, (new, old) in OLD.items():
                    with self.subTest(value=value, site=site):
                        self.assertEqual(new(engine_verdict(MIMIC_RULES[site])), old(value))

    def test_the_table_holds_no_other_site(self) -> 'None':
        from pcapkit.foundation.reassembly.mimic import MIMIC_RULES

        # NOTE: ``udp_fragment`` is UDP FRAG reassembly's, which has no base expression (#4438).
        self.assertEqual({rule.site for rule in MIMIC_RULES}, set(OLD) | set(FACTS) | {'udp_fragment'})

    def test_facts(self) -> 'None':
        from pcapkit.foundation.reassembly.ipv4.reassembly import IPv4
        from pcapkit.foundation.reassembly.ipv6.reassembly import IPv6
        from pcapkit.foundation.reassembly.mimic import MIMIC_RULES
        from pcapkit.utilities.conformance import engine_verdict

        cases = fragments()
        for value in VALUES:
            with mimic(value):
                for site, (new, old) in FACTS.items():
                    for v6, info in cases:
                        for kind in reassemblers(v6):
                            reasm = kind()
                            with self.subTest(value=value, site=site, kind=kind.__name__, header=len(info.header),
                                              tl=info.tl, held=len(info.payload)):
                                self.assertEqual(new(engine_verdict(MIMIC_RULES[site], reasm, info)),
                                                 old(value, reasm, info))
        # NOTE: Each decider must take both sides of each of its comparisons.
        for site, (_, old) in FACTS.items():
            with self.subTest(site=site):
                seen = {(v6, old('wireshark', (IPv6 if v6 else IPv4)(), info)) for v6, info in cases}
                self.assertEqual(seen, {(False, False), (False, True), (True, False), (True, True)})

    def test_a_renamed_subclass_reassembles_as_its_base(self) -> 'None':
        for value in VALUES:
            for v6 in (False, True):
                got = []
                for kind in reassemblers(v6):
                    reasm = kind()
                    with mimic(value), warnings.catch_warnings():
                        warnings.simplefilter('ignore')
                        for num, (fo, mf, payload, declared) in enumerate(FIRST_CUT, 1):
                            reasm(cut(v6=v6, num=num, fo=fo, mf=mf, payload=payload, declared=declared))
                    got.append(summary(reasm))
                with self.subTest(value=value, v6=v6):
                    self.assertEqual(got[1], got[0])

    def test_timeout(self) -> 'None':
        from pcapkit.foundation.reassembly.ipv4.reassembly import IPv4

        for value in VALUES:
            with self.subTest(value=value), mimic(value):
                expected = math.inf if value in ('wireshark', 'scapy') else float(IPv4.__timeout__)
                self.assertEqual(IPv4()._timeout, expected)
                self.assertEqual(IPv4(timeout=5)._timeout, 5.0)


class TestLineUp(unittest.TestCase):
    """``_line_up`` joins fragments as ``_defrag_ip_pkt`` does, and lives in the ``mimic`` module alone."""

    def test_branches(self) -> 'None':
        from pcapkit.foundation.reassembly.mimic import _line_up

        self.assertEqual(_line_up([]), b'')
        self.assertEqual(_line_up([(8, 4, b'bbbb'), (0, 8, b'aaaaaaaa')]), b'aaaaaaaabbbb')
        # NOTE: The earliest-arrived first among equal offsets, then a gap and an overlap.
        self.assertIsNone(_line_up([(0, 8, b'aaaaaaaa'), (0, 8, b'cccccccc')]))
        self.assertIsNone(_line_up([(0, 8, b'aaaaaaaa'), (16, 8, b'bbbbbbbb')]))
        self.assertIsNone(_line_up([(8, 8, b'bbbbbbbb')]))
        self.assertEqual(_line_up([(0, 8, b'aaaa'), (8, 0, b'')]), b'aaaa')

    def test_old_home(self) -> 'None':
        from pcapkit.foundation.reassembly.ip.reassembly import IP
        from pcapkit.foundation.reassembly.ipv6.reassembly import IPv6

        for name in ('_line_up', '_cut_short', '_carries_no_data'):
            with self.subTest(name=name):
                self.assertFalse(hasattr(IP, name))
                self.assertFalse(hasattr(IPv6, name))


if __name__ == '__main__':
    unittest.main()
