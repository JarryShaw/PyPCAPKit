# -*- coding: utf-8 -*-
"""Each RSVP Mimic Mode verdict ``MIMIC_RULES`` gives, under every engine and unset (#4198).

A header's Vers and RSVP Length, and an Integrated Services construction's version,
are refused under every value but those of the engines reading them, on a parse, a
rebuild and a construction alike. A message breaking a rule warns, as unset, but
under Wireshark and Scapy, which read and build it silently. Contents breaking their
format take Wireshark's verdict from ``rsvp.mimic._mimic_rsvp_contents``, called under
Wireshark alone. A NUL in a Session Name and a parameter number Wireshark gives no
format are flagged under Wireshark alone, and built.

"""
from __future__ import annotations

import re
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import collect_protocol_warnings, mimic
from tests.protocols.application.test_rsvp_intserv_objects_2985_unit import fragment, intserv, tspec
from tests.protocols.application.test_rsvp_unit import HOP, SESSION, TIME_VALUES, obj, rsvp

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): hand-picked round-trip cases, not a sweep.
__tier__ = 'ALL'

#: Each value of ``PCAPKIT_MIMIC``, unset first.
ENGINES = (None, 'wireshark', 'dpkt', 'scapy')


class RSVPVerdictTests(unittest.TestCase):
    """A message breaking a rule, read and built under each engine."""

    def assertVerdicts(self, raw: bytes, message: str, verdicts: dict[Any, str]) -> None:
        """Pin the verdict on ``raw`` under each engine: ``refuse``, ``warn``, ``flag`` or ``accept``.

        ``warn`` warns on a parse and a rebuild and refuses a construction, and ``flag``
        warns on all three and builds; an engine ``verdicts`` leaves out warns.

        """
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError

        exact = f'^{re.escape(message)}$'
        for value in ENGINES:
            verdict = verdicts.get(value, 'warn')
            expected = [] if verdict == 'accept' else [message]
            with self.subTest(mimic=value, verdict=verdict), mimic(value):
                if verdict == 'refuse':
                    with self.assertRaisesRegex(ProtocolError, exact):
                        RSVP(raw, len(raw))
                    continue
                with collect_protocol_warnings() as caught:
                    layer = RSVP(raw, len(raw))
                self.assertEqual(caught, expected)
                with collect_protocol_warnings() as caught:
                    self.assertEqual(RSVP.from_data(layer.info).data, raw)
                self.assertEqual(caught, expected)
                fields = RSVP._make_data(layer.info)  # pylint: disable=protected-access
                if verdict == 'warn':
                    with self.assertRaisesRegex(ProtocolError, exact):
                        RSVP.from_fields(**fields)
                    continue
                with collect_protocol_warnings() as caught:
                    self.assertEqual(RSVP.from_fields(**fields).data, raw)
                self.assertEqual(caught, expected)

    def test_header_version(self) -> None:
        self.assertVerdicts(rsvp(1, SESSION, version=2), 'RSVP: unsupported version: 2',
                            {None: 'refuse', 'wireshark': 'accept', 'dpkt': 'refuse', 'scapy': 'accept'})

    def test_header_length(self) -> None:
        self.assertVerdicts(rsvp(1, length=4), 'RSVP: invalid length: 4',
                            {None: 'refuse', 'wireshark': 'accept', 'dpkt': 'refuse', 'scapy': 'refuse'})

    def test_rule(self) -> None:
        self.assertVerdicts(rsvp(1, obj(1, 1, bytes(4) + bytes((17, 0)) + bytes(2))),
                            'RSVP: [Class-Num 1] zero DestAddress or Protocol Id',
                            {'wireshark': 'accept', 'scapy': 'accept'})

    def test_session_name_padding(self) -> None:
        self.assertVerdicts(rsvp(1, obj(207, 7, bytes((0, 0, 0, 1)) + b'a\x00\x00\x01')),
                            "RSVP: [Class-Num 207] Session Name: invalid padding: b'\\x00\\x00\\x01', not zeros",
                            {'wireshark': 'accept', 'scapy': 'accept'})

    def test_contents(self) -> None:
        """A short SESSION, whose fields Wireshark reads past the message, and a short RSVP_HOP, whose it does not."""
        self.assertVerdicts(rsvp(1, obj(1, 1, bytes((198, 51, 100, 1)))), 'RSVP: [Class-Num 1] invalid length: 8',
                            {'wireshark': 'refuse', 'scapy': 'accept'})
        self.assertVerdicts(rsvp(1, obj(3, 1, bytes((192, 0, 2, 1))), TIME_VALUES),
                            'RSVP: [Class-Num 3] invalid length: 8', {'wireshark': 'accept', 'scapy': 'accept'})

    def test_contents_callable_runs_under_wireshark_alone(self) -> None:
        from pcapkit.const.rsvp.class_num import ClassNum
        from pcapkit.protocols.application.rsvp import mimic as rsvp_mimic
        from pcapkit.protocols.application.rsvp import protocol
        from pcapkit.utilities.conformance import Rule, RuleSet, engine_verdict

        args = (ClassNum.SESSION, 1, 4, 0, 0, bytes(4))
        decider = rsvp_mimic._mimic_rsvp_contents  # pylint: disable=protected-access
        spy = mock.Mock(wraps=decider)
        rules = RuleSet(*(Rule(rule.site, rule.engines, spy, rule.when) if rule.verdict is decider else rule
                        for rule in rsvp_mimic.MIMIC_RULES))
        with mock.patch.object(protocol, 'MIMIC_RULES', rules):
            for value, expected in zip(ENGINES, (None, 'refuse', None, 'accept')):
                with self.subTest(mimic=value), mimic(value):
                    spy.reset_mock()
                    self.assertEqual(engine_verdict(rules.contents, *args), expected)
                    self.assertEqual(spy.call_args_list, [mock.call(*args)] if value == 'wireshark' else [])

    def test_session_name_nul(self) -> None:
        self.assertVerdicts(rsvp(1, obj(207, 7, bytes((0, 0, 0, 3)) + b'a\x00b\x00')),
                            "RSVP: [Class-Num 207] Session Name holds a NUL: b'a\\x00b'",
                            {None: 'accept', 'wireshark': 'flag', 'dpkt': 'accept', 'scapy': 'accept'})

    def test_unknown_parameter(self) -> None:
        self.assertVerdicts(rsvp(1, SESSION, HOP, obj(9, 2, intserv(fragment(1, bytes((4, 0, 0, 1)) + bytes(4))))),
                            'RSVP: [Class-Num 9] parameter 4 unknown to Wireshark',
                            {None: 'accept', 'wireshark': 'flag', 'dpkt': 'accept', 'scapy': 'accept'})

    def test_parameter_read_past_the_message(self) -> None:
        """Wireshark's ``'refuse'`` on a value its RFC allows: a parse and a construction refuse it, a rebuild warns."""
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError

        raw = rsvp(1, SESSION, HOP, obj(9, 2, intserv(fragment(1, bytes((130, 0, 0, 0))))))
        message = 'RSVP: [Class-Num 9] read past the message by Wireshark'
        info = RSVP(raw, len(raw)).info
        for value in ENGINES:
            with self.subTest(mimic=value), mimic(value):
                with collect_protocol_warnings() as caught:
                    self.assertEqual(RSVP.from_data(info).data, raw)
                self.assertEqual(caught, [message] if value == 'wireshark' else [])
                if value == 'wireshark':
                    for build in (lambda: RSVP(raw, len(raw)), lambda: RSVP.from_fields(type=1, body=raw[8:])):
                        with self.assertRaisesRegex(ProtocolError, f'^{re.escape(message)}$'):
                            build()
                    continue
                with collect_protocol_warnings() as caught:
                    RSVP(raw, len(raw))
                    self.assertEqual(RSVP.from_fields(type=1, body=raw[8:]).data[8:], raw[8:])
                self.assertEqual(caught, [])

    def test_intserv_version_construction(self) -> None:
        """Refused but under Wireshark, which builds it by version 0's layout."""
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError

        contents = {'version': 1, 'fragments': [{'service': 5, 'parameters': [{
            'rate': 1000.0, 'bucket_size': 2000.0, 'peak_rate': float('inf'), 'min_policed_unit': 64,
            'max_packet_size': 1500}]}]}
        body = [{'class_num': 9, 'c_type': 2, 'contents': contents}]
        for value in ENGINES:
            with self.subTest(mimic=value), mimic(value):
                if value == 'wireshark':
                    self.assertEqual(RSVP.from_fields(type=1, body=body).data[8:],
                                     obj(9, 2, bytes((0x10,)) + intserv(fragment(5, tspec()))[1:]))
                    continue
                with self.assertRaisesRegex(ProtocolError, r'^RSVP: \[Class-Num 9\] no format for version 1$'):
                    RSVP.from_fields(type=1, body=body)

    def test_policy_data_option_construction(self) -> None:
        """A POLICY_DATA option of octets is built under the engines reading a message silently."""
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError

        body = [{'class_num': 14, 'c_type': 1, 'contents': {'options': [{'class_num': 14, 'c_type': 1,
                                                                          'contents': bytes(4)}]}}]
        for value in ENGINES:
            with self.subTest(mimic=value), mimic(value):
                if value in ('wireshark', 'scapy'):
                    with collect_protocol_warnings():
                        RSVP.from_fields(type=1, body=body)
                    continue
                with self.assertRaisesRegex(ProtocolError, r'^RSVP: \[Class-Num 14\] invalid option: '
                                                           r'\[Class-Num 14\]$'):
                    RSVP.from_fields(type=1, body=body)


if __name__ == '__main__':
    unittest.main()
