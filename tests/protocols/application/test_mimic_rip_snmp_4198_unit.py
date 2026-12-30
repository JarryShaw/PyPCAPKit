# -*- coding: utf-8 -*-
"""RIP's and SNMP's Mimic Mode verdicts, read through ``engine_verdict`` (#4198).

Each site of the RIP family, RIPng, SNMPv1, SNMPv2c and SNMPv3 reads its verdict
from one table, SNMP's a ``{site: {engine: verdict}}`` mapping its member reads
as ``RuleSet``: :class:`TableTests` pins every
site's verdict under every engine and unset. SNMP's base checks a site of its
members with the member's own table, its ``_mimic``. :class:`VerdictTests` pins
what a verdict does on a parse, a rebuild and a construction: a refused value
warns unset, is read silently where accepted and refused on a parse where
refused, and a value Wireshark flags but its specification allows warns on every
path under ``wireshark`` alone.

"""
from __future__ import annotations

import importlib
import importlib.util
import re
import unittest
from typing import TYPE_CHECKING

from tests._support import collect_protocol_warnings, mimic
from tests.protocols.application import test_rip_unit as rip
from tests.protocols.application import test_ripng_unit as ripng
from tests.protocols.application import test_snmp_unit as snmpv1
from tests.protocols.application import test_snmpv2c_3688_unit as snmpv2c
from tests.protocols.application import test_snmpv3_3688_unit as snmpv3
from tests.protocols.application._snmp import ber

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): hand-picked round-trip cases, not a sweep.
__tier__ = 'ALL'

#: Each value of ``PCAPKIT_MIMIC``, unset first.
ENGINES = (None, 'wireshark', 'dpkt', 'scapy')

HAS_PYCRATE = importlib.util.find_spec('pycrate_asn1dir') is not None

#: Wireshark and Scapy read a value silently.
BOTH = {'wireshark': 'accept', 'scapy': 'accept'}
#: Wireshark alone reads it silently.
WIRESHARK = {'wireshark': 'accept'}
#: Scapy alone reads it silently.
SCAPY = {'scapy': 'accept'}
#: Scapy refuses it.
SCAPY_REFUSES = {'scapy': 'refuse'}
#: Wireshark flags it.
FLAG = {'wireshark': 'flag'}

#: Each table, by its module and name, and each site's verdicts.
TABLES = {
    ('rip.mimic', 'MIMIC_RULES'): {
        **dict.fromkeys(('update_reserved', 'flush', 'entries', 'reserved', 'payload', 'entry_reserved', 'metric',
                         'next_hop', 'auth_reserved', 'trailer', 'auth_data_len'), BOTH),
        'family': FLAG,
        'malformed': FLAG,
    },
    ('ripng.mimic', 'MIMIC_RULES'): dict.fromkeys(('reserved', 'prefix_len', 'metric', 'next_hop'), WIRESHARK),
    ('snmp.mimic', 'SNMP_MIMIC'): {
        'definite': SCAPY_REFUSES, 'primitive': SCAPY_REFUSES, 'integer': BOTH, 'integer_long': SCAPY,
        'bound': SCAPY, 'integer32': SCAPY, 'range': BOTH, 'range_long': SCAPY, 'string': BOTH,
        'address': {'wireshark': 'accept', 'scapy': 'refuse'}, 'oid': BOTH, 'oid_name': SCAPY,
    },
    ('snmpv1.mimic', 'SNMPV1_MIMIC'): {
        'definite': SCAPY_REFUSES, 'primitive': SCAPY_REFUSES, 'zero': BOTH, 'range': BOTH, 'range_long': SCAPY,
        'range_ts': BOTH, 'range_ts_sign': SCAPY, 'address': SCAPY_REFUSES,
    },
    ('snmpv3.mimic', '_SNMPV3_MIMIC'): {
        'definite': {}, 'primitive': {}, 'integer': WIRESHARK, 'integer_long': {}, 'bound': {}, 'integer32': {},
        'range': WIRESHARK, 'range_long': {}, 'string': WIRESHARK, 'address': WIRESHARK, 'oid': WIRESHARK,
        'oid_name': {}, 'flags_size': {}, 'reserved': WIRESHARK, 'level': WIRESHARK, 'privacy': WIRESHARK,
        'reportable': WIRESHARK, 'user_name': {}, 'user_name_empty': FLAG,
    },
}


def load(module: str, name: str) -> Any:
    """``name`` of :mod:`pcapkit.protocols.application` ``module``."""
    return getattr(importlib.import_module(f'pcapkit.protocols.application.{module}'), name)


class TableTests(unittest.TestCase):
    """Each site's verdict, under each engine and unset."""

    def test_each_site_under_each_engine(self) -> None:
        from pcapkit.protocols.application.snmp.mimic import _rules
        from pcapkit.utilities.conformance import RuleSet, engine_verdict

        for (module, name), sites in TABLES.items():
            table = load(module, name)
            # NOTE: a site whose record holds a decider, as each RIP replay does, is pinned by
            # test_mimic_rip_radius_cdp_sites_4338_unit, which gives it its arguments (#4338).
            held = {rule.site for rule in table if not callable(rule.verdict)} \
                if isinstance(table, RuleSet) else set(table)
            self.assertEqual(sorted(held), sorted(site for site, verdicts in sites.items()
                                                  if verdicts or not isinstance(table, RuleSet)), name)
            # NOTE: a released SNMP table is a mapping, which its member reads as a RuleSet.
            rules = table if isinstance(table, RuleSet) else _rules(table)
            for site, verdicts in sites.items():
                for value in ENGINES:
                    with self.subTest(table=name, site=site, mimic=value), mimic(value):
                        self.assertEqual(engine_verdict(rules.get(site)), verdicts.get(value) if value else None)

    def test_each_snmp_member_reads_its_own_table(self) -> None:
        """The base's sites read the member's ``_mimic``, its table's verdicts as
        a RuleSet; the base holds none (#4320)."""
        self.assertFalse(hasattr(load('snmp.protocol', 'SNMP'), '_mimic'))
        for member, (module, name) in (('snmpv1.protocol.SNMPv1', ('snmpv1.mimic', 'SNMPV1_MIMIC')),
                                       ('snmpv2c.protocol.SNMPv2c', ('snmp.mimic', 'SNMP_MIMIC')),
                                       ('snmpv3.protocol.SNMPv3', ('snmpv3.mimic', '_SNMPV3_MIMIC'))):
            path, cls = member.rsplit('.', 1)
            with self.subTest(member=cls):
                self.assertEqual([(rule.site, rule.engines, rule.verdict, rule.when) for rule in load(path, cls)._mimic],
                                 [(site, (engine,), verdict, None) for site, engines in load(module, name).items()
                                  for engine, verdict in engines.items()])


class VerdictTests(unittest.TestCase):
    """A message at each kind of site, read, rebuilt and built under each engine."""

    def assertVerdicts(self, cls: Any, raw: bytes, warned: str, verdicts: dict[str, str], *,
                       allowed: bool = False) -> None:
        """Pin what ``cls`` does with ``raw``, which ``warned`` reports, under each engine and unset.

        ``verdicts`` is the site's table entry; an ``allowed`` value is one its
        specification allows, reported only where its engine flags it.

        """
        from pcapkit.utilities.exceptions import ProtocolError

        for value in ENGINES:
            verdict = verdicts.get(value) if value else None  # type: Optional[str]
            silent = verdict == 'accept' or (allowed and verdict is None)
            expected = [] if silent else [warned]
            with self.subTest(protocol=cls.__name__, mimic=value):
                if verdict == 'refuse':
                    with mimic(value), self.assertRaisesRegex(ProtocolError, f'^{re.escape(warned)}$'):
                        cls(raw)
                    with mimic(None), collect_protocol_warnings():
                        layer = cls(raw)
                else:
                    with mimic(value), collect_protocol_warnings() as caught:
                        layer = cls(raw)
                    self.assertEqual(caught, expected)
                kind = type(layer)
                with mimic(value):
                    with collect_protocol_warnings() as caught:
                        self.assertEqual(kind.from_data(layer.info).data, raw)
                    self.assertEqual(caught, expected)
                    fields = kind._make_data(layer.info)
                    if silent or verdict == 'flag':
                        with collect_protocol_warnings() as caught:
                            self.assertEqual(kind.from_fields(**fields).data, raw)
                        self.assertEqual(caught, expected)
                    else:
                        with self.assertRaisesRegex(ProtocolError, f'^{re.escape(warned)}$'):
                            kind.from_fields(**fields)

    def test_rip(self) -> None:
        """A rule RIPv1, RIPv2 and RIPng check, and the family's Wireshark flags."""
        base, own = load('rip.protocol', 'RIP'), load('ripng.protocol', 'RIPng')
        self.assertVerdicts(base, rip.header(2, 1, 1) + rip.v1_entry(), 'RIPv1: must-be-zero field: 0x0001', BOTH)
        self.assertVerdicts(base, rip.header(2, 2) + rip.v2_entry(metric=0), 'RIPv2: entry 0: invalid metric: 0',
                            BOTH)
        self.assertVerdicts(base, rip.header(2, 1) + rip.v1_entry() * 26, 'RIPv1: 26 entries, over 25', BOTH)
        self.assertVerdicts(own, ripng.header(2) + ripng.rte(metric=17), 'RIPng: entry 0: invalid metric: 17',
                            WIRESHARK)
        self.assertVerdicts(base, rip.header(2, 1) + rip.v1_entry(5) + rip.v1_entry(),
                            'RIPv1: octet 4: unknown address family 5, which Wireshark flags', FLAG, allowed=True)
        self.assertVerdicts(own, ripng.header(3) + b'junk',
                            'RIPng: a read of octets 4 to 23 runs past the 8-octet message, which Wireshark '
                            'marks malformed', FLAG, allowed=True)

    @unittest.skipUnless(HAS_PYCRATE, 'pycrate is not installed')
    def test_snmp(self) -> None:
        """A site of SNMP's base, read by SNMPv2c's table, and SNMPv1's and SNMPv3's own."""
        base = load('snmp.protocol', 'SNMP')
        self.assertVerdicts(base, b'\x30\x80' + snmpv2c.GET[2:] + b'\x00\x00',
                            'SNMPv2c: invalid encoding: an indefinite length, where only the definite form is used',
                            SCAPY_REFUSES)
        self.assertVerdicts(base, snmpv2c.message(snmpv2c.pdu(0xA2, snmpv2c.binding(ber(0x04, b'a' * 65536)))),
                            'SNMPv2c: invalid OCTET STRING: 65536 octets, past 65535', BOTH)
        self.assertVerdicts(base, snmpv1.message(snmpv1.pdu(0xA2, snmpv1.binding(ber(0x40, b'\x01\x02')))),
                            'SNMPv1: invalid IpAddress: 2 octet(s), not 4', SCAPY_REFUSES)
        self.assertVerdicts(base, snmpv1.message(snmpv1.pdu(0xA0, snmpv1.binding(ber(0x05)), index=b'\x02')),
                            'SNMPv1: invalid error-index: 2, where a GetRequest_PDU always has 0', BOTH)
        self.assertVerdicts(base, snmpv3.message(head=snmpv3.header(b'\x0c')),
                            'SNMPv3: invalid msgFlags: reserved bits 0x1 set', WIRESHARK)
        self.assertVerdicts(base, snmpv3.message(params=snmpv3.usm(user=b'')),
                            'SNMPv3: msgUserName: empty, which Wireshark flags', FLAG, allowed=True)


@unittest.skipUnless(HAS_PYCRATE, 'pycrate is not installed')
class VersionRefusalTests(unittest.TestCase):
    """SNMP's base refuses octets with no version before any member's table is read, under every engine."""

    def test_no_version(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        base = load('snmp.protocol', 'SNMP')
        refusal = 'SNMP: no version: the message does not open with a SEQUENCE whose first component is an INTEGER'
        for value in ENGINES:
            # a SEQUENCE cut before its length, and one opening with an OCTET STRING
            for head in (b'\x30', b'\x30\x03\x04\x01\x00'):
                with self.subTest(mimic=value, head=head), mimic(value), \
                        self.assertRaisesRegex(ProtocolError, f'^{re.escape(refusal)}$'):
                    base._version_of(head, None)


if __name__ == '__main__':
    unittest.main()
