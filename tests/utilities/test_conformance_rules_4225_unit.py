# -*- coding: utf-8 -*-
"""GitHub issue #4225: the Mimic Mode verdict tables are ``Rule`` records of a ``Rules`` table.

:class:`pcapkit.utilities.conformance.Rules` indexes its
:class:`~pcapkit.utilities.conformance.Rule` records by site and engine when it is
made, refusing an engine :envvar:`PCAPKIT_MIMIC` does not name and a record an
earlier unconditional one hides. :func:`~pcapkit.utilities.conformance.engine_verdict`
reads the first record for the site and the engine set whose ``when`` holds, and
calls a decider ``verdict`` with the octets it is given.

* :class:`RulesTests` -- what a table gives and what it refuses.
* :class:`EngineVerdictTests` -- what ``engine_verdict`` reads from one.

"""

import unittest

from tests._support import mimic

#: Test tier (#1958): plain values through the conformance helpers.
__tier__ = 'ALL'


class RulesTests(unittest.TestCase):
    """A table's records, by site and engine."""

    def setUp(self) -> 'None':
        from pcapkit.utilities.conformance import Rule, Rules

        self.Rule, self.Rules = Rule, Rules

    def test_first_match_wins(self) -> 'None':
        table = self.Rules(self.Rule('site', 'wireshark', 'refuse', when=lambda size: size > 4),
                           self.Rule('site', ('wireshark', 'scapy'), 'flag'))
        self.assertEqual(table.verdict('site', 'wireshark', 8), 'refuse')
        self.assertEqual(table.verdict('site', 'wireshark', 2), 'flag')
        self.assertEqual(table.verdict('site', 'scapy', 8), 'flag')

    def test_when_that_fails_leaves_no_verdict(self) -> 'None':
        table = self.Rules(self.Rule('site', 'wireshark', 'refuse', when=lambda beyond: beyond))
        self.assertEqual(table.verdict('site', 'wireshark', True), 'refuse')
        self.assertIsNone(table.verdict('site', 'wireshark', False))

    def test_no_rule_gives_none(self) -> 'None':
        table = self.Rules(self.Rule('site', 'wireshark', 'accept'))
        self.assertIsNone(table.verdict('site', 'dpkt'))
        self.assertIsNone(table.verdict('other', 'wireshark'))

    def test_decider_is_called_with_the_octets(self) -> 'None':
        table = self.Rules(self.Rule('site', 'scapy', lambda size: 'refuse' if size else 'accept'))
        self.assertEqual(table.verdict('site', 'scapy', 1), 'refuse')
        self.assertEqual(table.verdict('site', 'scapy', 0), 'accept')

    def test_any_value_is_a_verdict(self) -> 'None':
        # NOTE: a Length rule or a set of codes is what its reader takes.
        table = self.Rules(self.Rule('site', 'wireshark', (6, True)), self.Rule('codes', 'dpkt', frozenset({1})))
        self.assertEqual(table.verdict('site', 'wireshark'), (6, True))
        self.assertEqual(table.verdict('codes', 'dpkt'), frozenset({1}))

    def test_unknown_engine_is_refused(self) -> 'None':
        with self.assertRaisesRegex(ValueError, "unknown engine 'tshark'"):
            self.Rules(self.Rule('site', ('wireshark', 'tshark'), 'accept'))
        with self.assertRaisesRegex(ValueError, "unknown engine 'w'"):
            self.Rules(self.Rule('site', ['w'], 'accept'))

    def test_shadowed_rule_is_refused(self) -> 'None':
        with self.assertRaisesRegex(ValueError, "site 'site': a rule for 'scapy' is hidden"):
            self.Rules(self.Rule('site', ('wireshark', 'scapy'), 'accept'),
                       self.Rule('site', 'scapy', 'flag', when=lambda size: size))

    def test_rule_after_a_conditional_one_is_kept(self) -> 'None':
        table = self.Rules(self.Rule('site', 'scapy', 'flag', when=lambda size: size),
                           self.Rule('site', 'scapy', 'accept'))
        self.assertEqual(table.verdict('site', 'scapy', 0), 'accept')

    def test_iterates_its_rules_in_order(self) -> 'None':
        rules = (self.Rule('a', 'wireshark', 'accept'), self.Rule('b', 'dpkt', 'flag'))
        self.assertEqual(tuple(self.Rules(*rules)), rules)
        self.assertEqual(tuple(self.Rules(*self.Rules(*rules[:1]), rules[1])), rules)
        self.assertEqual(repr(self.Rules(rules[0])),
                         "Rules(Rule(site='a', engines=('wireshark',), verdict='accept', when=None))")

    def test_no_engine_is_refused(self) -> 'None':
        for engines in ((), [], frozenset()):
            with self.subTest(engines=engines), self.assertRaisesRegex(ValueError, "site 'site': no engine given"):
                self.Rule('site', engines, 'accept')

    def test_engines_not_a_collection_is_refused(self) -> 'None':
        # NOTE: a mapping would give its keys, and bytes their octets as ints.
        for engines, name in ((None, 'NoneType'), (1, 'int'), ({'wireshark': 'accept'}, 'dict'),
                              (b'wireshark', 'bytes'), (bytearray(b'dpkt'), 'bytearray')):
            with self.subTest(engines=engines), \
                    self.assertRaisesRegex(TypeError, f'engines must be a str or a collection of str, not {name}'):
                self.Rule('site', engines, 'accept')

    def test_engines_are_held_as_a_tuple(self) -> 'None':
        # NOTE: a generator would be left exhausted by the table that read it.
        rule = self.Rule('site', (engine for engine in ('wireshark', 'scapy')), 'accept')
        self.assertEqual(rule.engines, ('wireshark', 'scapy'))
        self.assertEqual(self.Rule('site', 'dpkt', 'accept').engines, ('dpkt',))
        self.Rules(rule)
        self.assertEqual(self.Rules(rule).verdict('site', 'scapy'), 'accept')

    def test_decider_answer_is_final(self) -> 'None':
        # NOTE: a decider's None is its verdict, so the later rule is not tried; a reader falling
        # through past it, to the next rule, fails here.
        table = self.Rules(self.Rule('site', 'scapy', lambda size: None, when=lambda size: size > 4),
                           self.Rule('site', 'scapy', 'accept'))
        self.assertIsNone(table.verdict('site', 'scapy', 8))
        self.assertEqual(table.verdict('site', 'scapy', 2), 'accept')

    def test_rule_is_frozen(self) -> 'None':
        rule = self.Rule('site', 'wireshark', 'accept')
        with self.assertRaises(AttributeError):
            rule.verdict = 'flag'  # type: ignore[misc]


class EngineVerdictTests(unittest.TestCase):
    """``engine_verdict`` reads a table under the engine set."""

    def setUp(self) -> 'None':
        from pcapkit.utilities.conformance import Rule, Rules, engine_verdict

        self.engine_verdict = engine_verdict
        self.table = Rules(Rule('site', 'wireshark', 'refuse', when=lambda size: size > 4),
                           Rule('site', 'wireshark', 'flag'), Rule('site', 'scapy', 'accept'))

    def test_unset_gives_none(self) -> 'None':
        with mimic(None):
            self.assertIsNone(self.engine_verdict(self.table, 'site', 8))

    def test_each_engine(self) -> 'None':
        for engine, size, expected in (('wireshark', 8, 'refuse'), ('wireshark', 2, 'flag'),
                                       ('scapy', 8, 'accept'), ('dpkt', 8, None)):
            with self.subTest(engine=engine, size=size), mimic(engine):
                self.assertEqual(self.engine_verdict(self.table, 'site', size), expected)

    def test_unknown_site_gives_none(self) -> 'None':
        with mimic('wireshark'):
            self.assertIsNone(self.engine_verdict(self.table, 'other'))


if __name__ == '__main__':
    unittest.main()
