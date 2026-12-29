# -*- coding: utf-8 -*-
"""Each EAP Mimic Mode verdict ``MIMIC_RULES`` gives, under every engine and unset (#4198).

A Length below 4, and a Request or a Response of no Type, are refused under
Wireshark and Scapy where they read a Type past the packet's end, and otherwise as
unset or read silently, as each callable works out from the octets. A Success
carrying data, a Nak in a Request and a Nak's invalid types are read and built
silently under both. A text Type-Data breaking its rules warns, as unset, under
Wireshark for an Identity; and an Identity breaking none of them that is not
printable ASCII is flagged under Wireshark alone, but for an Encrypted IMSI.

"""
from __future__ import annotations

import re
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import collect_protocol_warnings, mimic
from tests.protocols.link.test_eap_unit import eap

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): hand-picked round-trip cases, not a sweep.
__tier__ = 'ALL'

#: Each value of ``PCAPKIT_MIMIC``, unset first.
ENGINES = (None, 'wireshark', 'dpkt', 'scapy')


class EAPVerdictTests(unittest.TestCase):
    """A packet breaking a rule, read and built under each engine."""

    def assertVerdicts(self, raw: bytes, message: str, verdicts: dict[Any, str]) -> None:
        """Pin the verdict on ``raw`` under each engine: ``refuse``, ``warn``, ``flag`` or ``accept``.

        ``warn`` warns on a parse and a rebuild and refuses a construction, and ``flag``
        warns on all three and builds; an engine ``verdicts`` leaves out warns.

        """
        from pcapkit.protocols.link.eap.protocol import EAP
        from pcapkit.utilities.exceptions import ProtocolError

        exact = f'^{re.escape(message)}$'
        for value in ENGINES:
            verdict = verdicts.get(value, 'warn')
            expected = [] if verdict == 'accept' else [message]
            with self.subTest(raw=raw.hex(), mimic=value, verdict=verdict), mimic(value):
                if verdict == 'refuse':
                    with self.assertRaisesRegex(ProtocolError, exact):
                        EAP(raw, len(raw))
                    continue
                with collect_protocol_warnings() as caught:
                    layer = EAP(raw, len(raw))
                self.assertEqual(caught, expected)
                with collect_protocol_warnings() as caught:
                    self.assertEqual(EAP.from_data(layer.info).data, raw)
                self.assertEqual(caught, expected)
                # NOTE: ``from_data`` hands on the trailer, which ``_make_data`` leaves to it (#4323).
                fields = {**EAP._make_data(layer.info), 'trailer': layer.info.get('trailer', b'')}  # pylint: disable=protected-access
                if verdict == 'warn':
                    with self.assertRaisesRegex(ProtocolError, exact):
                        EAP.from_fields(**fields)
                    continue
                with collect_protocol_warnings() as caught:
                    self.assertEqual(EAP.from_fields(**fields).data, raw)
                self.assertEqual(caught, expected)

    def test_length(self) -> None:
        """Worked out from the Code and whether the packet ends after the Length."""
        self.assertVerdicts(eap(1, 1, length=3), 'EAP: invalid length: 3', {'wireshark': 'refuse', 'scapy': 'refuse'})
        self.assertVerdicts(eap(1, 1, 1, length=3), 'EAP: invalid length: 3', {'scapy': 'accept'})
        self.assertVerdicts(eap(3, 1, length=3), 'EAP: invalid length: 3', {'scapy': 'accept'})

    def test_type(self) -> None:
        """Worked out from whether the packet ends after the Length."""
        self.assertVerdicts(eap(1, 1), 'EAP: <Code.Request: 1> has no Type',
                            {'wireshark': 'refuse', 'scapy': 'refuse'})
        self.assertVerdicts(eap(1, 1, trailer=b'\x00'), 'EAP: <Code.Request: 1> has no Type',
                            {'wireshark': 'accept', 'scapy': 'accept'})

    def test_eap(self) -> None:
        accepting = {'wireshark': 'accept', 'scapy': 'accept'}
        self.assertVerdicts(eap(3, 1, data=b'xy'), 'EAP: <Code.Success: 3> carries 2 octet(s) of data', accepting)
        self.assertVerdicts(eap(1, 1, 3, b'\x04'), 'EAP: a Nak in a Request', accepting)
        self.assertVerdicts(eap(2, 1, 3, b'\x01'), "EAP: [Type 3] invalid desired types: b'\\x01'",
                            accepting)
        self.assertVerdicts(eap(2, 1, 254, bytes(6) + b'\x03'),
                            "EAP: [Type 254] invalid Expanded Nak types: b''", accepting)

    def test_text(self) -> None:
        """Worked out from whether the Type is an Identity."""
        self.assertVerdicts(eap(2, 1, 1, b'alice\x00'),
                            "EAP: [Type 1] null-terminated text: b'alice\\x00'", {'scapy': 'accept'})
        self.assertVerdicts(eap(2, 1, 2, b'x'), "EAP: [Type 2] data in a Response: b'x'",
                            {'wireshark': 'accept', 'scapy': 'accept'})

    def test_identity(self) -> None:
        """Worked out from the Type-Data: an Encrypted IMSI identity is spared."""
        self.assertVerdicts(eap(2, 1, 1, b'al\x01ce'), "EAP: [Type 1] identity not printable ASCII: "
                            "b'al\\x01ce'", {None: 'accept', 'wireshark': 'flag', 'dpkt': 'accept', 'scapy': 'accept'})
        for data in (b'alice', b'\x00abc,CertificateSerialNumber=1'):
            self.assertVerdicts(eap(2, 1, 1, data), '', dict.fromkeys(ENGINES, 'accept'))

    def test_callables_run_under_their_engine_alone(self) -> None:
        from pcapkit.protocols.link.eap import protocol
        from pcapkit.utilities.conformance import Rule, RuleSet, engine_verdict

        table = protocol.MIMIC_RULES  # pylint: disable=protected-access
        for site, args in (('length', (True, False, True)), ('type', (True,)), ('text', (True,)),
                           ('identity', (b'\x01',))):
            for index, entry in enumerate(table):
                if entry.site != site or entry.when is None:
                    continue
                spy = mock.Mock(wraps=entry.when)
                rules = RuleSet(*(Rule(rule.site, rule.engines, rule.verdict, spy) if rule is entry else rule
                                for rule in table))
                with mock.patch.object(protocol, 'MIMIC_RULES', rules):
                    for value in ENGINES:
                        with self.subTest(site=site, engines=entry.engines, mimic=value), mimic(value):
                            spy.reset_mock()
                            verdict = engine_verdict(rules[site], *args)
                            self.assertEqual(spy.call_args_list,
                                             [mock.call(*args)] if value in entry.engines else [])
                            if value in entry.engines and entry.when(*args):
                                self.assertEqual(verdict, entry.verdict)

if __name__ == '__main__':
    unittest.main()
