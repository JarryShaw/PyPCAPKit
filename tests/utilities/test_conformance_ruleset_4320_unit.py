# -*- coding: utf-8 -*-
"""GitHub issue #4320: a reader names a Mimic Mode site through its ``RuleSet`` table.

:class:`pcapkit.utilities.conformance.RuleSet` holds each site as a
:class:`~pcapkit.utilities.conformance.Site`: an attribute where an identifier names
it, and an item in any case, both raising where the table holds no such site, with
:meth:`~pcapkit.utilities.conformance.RuleSet.get` the lenient form for a key read off
the wire. :func:`~pcapkit.utilities.conformance.engine_verdict` takes that site, and
refuses a :class:`str` or a table whether Mimic Mode is set or not.

* :class:`AccessTests` -- how a site is read, and how a misspelt one fails.
* :class:`DeclarationTests` -- what a table refuses as it is made.
* :class:`EngineVerdictTests` -- what ``engine_verdict`` takes.
* :class:`ReprTests` -- iteration, ``repr`` and copies.

"""

import copy
import pickle
import unittest

from tests._support import mimic

#: Test tier (#1958): plain values through the conformance helpers.
__tier__ = 'ALL'


class _Case(unittest.TestCase):

    def setUp(self) -> 'None':
        from pcapkit.utilities.conformance import Rule, RuleSet, Site, engine_verdict

        self.Rule, self.RuleSet, self.Site, self.engine_verdict = Rule, RuleSet, Site, engine_verdict
        self.rules = (Rule('tlv_type', 'wireshark', 'flag', when=lambda code: code > 4),
                      Rule('tlv_type', 'scapy', 'accept'), Rule('4rd_pmtu', 'dpkt', 'refuse'),
                      Rule((1, 2), 'wireshark', 'accept'))
        self.table = RuleSet(*self.rules, empty=('fid',))


class AccessTests(_Case):
    """A site is an attribute, an item, or what ``get`` finds."""

    def test_attribute_and_item_are_one_site(self) -> 'None':
        site = self.table.tlv_type
        self.assertIsInstance(site, self.Site)
        self.assertIs(self.table['tlv_type'], site)
        self.assertIs(self.table.get('tlv_type'), site)
        self.assertEqual(site.key, 'tlv_type')
        self.assertEqual(tuple(site), self.rules[:2])
        self.assertEqual(self.table['4rd_pmtu'].key, '4rd_pmtu')
        self.assertEqual(self.table.get((1, 2)).verdict('wireshark'), 'accept')

    def test_site_verdict(self) -> 'None':
        site = self.table.tlv_type
        self.assertEqual(site.verdict('wireshark', 8), 'flag')
        self.assertIsNone(site.verdict('wireshark', 2))
        self.assertEqual(site.verdict('scapy', 2), 'accept')
        self.assertIsNone(site.verdict('dpkt'))

    def test_misspelt_attribute_raises_with_a_suggestion(self) -> 'None':
        with self.assertRaisesRegex(AttributeError, "RuleSet has no site 'tlv_tpye'") as caught:
            self.table.tlv_tpye  # pylint: disable=pointless-statement
        self.assertEqual(caught.exception.name, 'tlv_tpye')
        self.assertIs(caught.exception.obj, self.table)

    def test_private_name_is_no_site(self) -> 'None':
        with self.assertRaisesRegex(AttributeError, "no site '_tlv_type'"):
            self.table._tlv_type  # pylint: disable=pointless-statement,protected-access

    def test_misspelt_item_raises(self) -> 'None':
        with self.assertRaises(KeyError) as caught:
            self.table['tlv_tpye']  # pylint: disable=pointless-statement
        self.assertEqual(caught.exception.args, ('tlv_tpye',))
        self.assertIsNone(self.table.get('tlv_tpye'))
        self.assertIsNone(self.table.get((2, 1)))

    def test_empty_site_gives_none(self) -> 'None':
        site = self.table.fid
        self.assertEqual(tuple(site), ())
        for engine in ('wireshark', 'dpkt', 'scapy'):
            self.assertIsNone(site.verdict(engine))

    def test_contains_and_dir(self) -> 'None':
        self.assertIn('tlv_type', self.table)
        self.assertIn('fid', self.table)
        self.assertIn((1, 2), self.table)
        self.assertNotIn('tlv_tpye', self.table)
        names = dir(self.table)
        self.assertIn('tlv_type', names)
        self.assertIn('fid', names)
        self.assertIn('get', names)
        self.assertNotIn('4rd_pmtu', names)


class DeclarationTests(_Case):
    """A table refuses what would make a site unreadable or a record unreachable."""

    def test_empty_site_holding_a_record_is_refused(self) -> 'None':
        with self.assertRaisesRegex(ValueError, "site 'fid': declared empty but a rule names it"):
            self.RuleSet(self.Rule('fid', 'wireshark', 'accept'), empty=('fid',))

    def test_site_naming_an_attribute_is_refused(self) -> 'None':
        for name in ('get', '__init__'):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, f"site '{name}': names an attribute"):
                self.RuleSet(self.Rule(name, 'wireshark', 'accept'))
            with self.subTest(name=name, empty=True), self.assertRaisesRegex(ValueError, 'names an attribute'):
                self.RuleSet(empty=(name,))

    def test_only_rules_are_taken(self) -> 'None':
        for value in (self.table, self.table.tlv_type, ('tlv_type', 'wireshark', 'flag')):
            with self.subTest(value=type(value).__name__), \
                    self.assertRaisesRegex(TypeError, f'RuleSet takes Rule records, not {type(value).__name__}'):
                self.RuleSet(value)  # type: ignore[arg-type]

    def test_site_refuses_another_sites_record(self) -> 'None':
        with self.assertRaisesRegex(ValueError, "site 'a': holds a rule for site 'b'"):
            self.Site('a', (self.Rule('b', 'wireshark', 'accept'),))

    def test_site_keeps_the_table_checks(self) -> 'None':
        with self.assertRaisesRegex(ValueError, "site 'a': unknown engine 'tshark'"):
            self.Site('a', (self.Rule('a', 'tshark', 'accept'),))
        with self.assertRaisesRegex(ValueError, "site 'a': a rule for 'dpkt' is hidden"):
            self.Site('a', (self.Rule('a', 'dpkt', 'accept'), self.Rule('a', 'dpkt', 'flag')))

    def test_empty_duplicates_are_one_site(self) -> 'None':
        table = self.RuleSet(empty=('fid', 'fid'))
        self.assertEqual(repr(table), "RuleSet(empty=('fid',))")


class EngineVerdictTests(_Case):
    """``engine_verdict`` takes a site, or None, and nothing else."""

    def test_site(self) -> 'None':
        for engine, expected in (('wireshark', 'flag'), ('scapy', 'accept'), ('dpkt', None), (None, None)):
            with self.subTest(engine=engine), mimic(engine):
                self.assertEqual(self.engine_verdict(self.table.tlv_type, 8), expected)

    def test_none_gives_none(self) -> 'None':
        for engine in (None, 'wireshark'):
            with self.subTest(engine=engine), mimic(engine):
                self.assertIsNone(self.engine_verdict(None))
                self.assertIsNone(self.engine_verdict(self.table.get('tlv_tpye')))

    def test_old_forms_raise_set_or_not(self) -> 'None':
        for engine in (None, 'wireshark'):
            for args, name in ((('tlv_type',), 'str'), ((self.table, 'tlv_type'), 'RuleSet'),
                               ((self.table,), 'RuleSet'), ((('tlv_type',),), 'tuple')):
                with self.subTest(engine=engine, args=name), mimic(engine), \
                        self.assertRaisesRegex(TypeError, f'engine_verdict takes a Site, .* not {name}$'):
                    self.engine_verdict(*args)


class ReprTests(_Case):
    """A table iterates its records, and both read back as written."""

    def test_iterates_records_so_a_table_extends_another(self) -> 'None':
        self.assertEqual(tuple(self.table), self.rules)
        extended = self.RuleSet(*self.table, self.Rule('other', 'dpkt', 'accept'))
        self.assertEqual(extended.other.verdict('dpkt'), 'accept')
        # NOTE: a record holds a ``Verdict`` member, which equals its string (#4368).
        self.assertIs(extended.tlv_type.verdict('scapy'), self.table.tlv_type.verdict('scapy'))

    def test_repr(self) -> 'None':
        rule = self.Rule('a', 'wireshark', 'accept')
        text = ("Rule(site='a', engines=(<MimicEngine.WIRESHARK: 'wireshark'>,), verdict=<Verdict.ACCEPT: 'accept'>, "
                'when=None)')
        self.assertEqual(repr(self.RuleSet(rule, empty=('fid',))), f"RuleSet({text}, empty=('fid',))")
        self.assertEqual(repr(self.RuleSet(rule)), f'RuleSet({text})')
        self.assertEqual(repr(self.RuleSet(rule).a), f"Site('a', {text})")
        self.assertEqual(repr(self.Site('fid')), "Site('fid')")

    def test_copy_and_pickle(self) -> 'None':
        table = self.RuleSet(self.Rule('a', 'wireshark', 'accept'), empty=('fid',))
        for clone in (copy.copy(table), copy.deepcopy(table), pickle.loads(pickle.dumps(table))):
            with self.subTest(clone=clone):
                self.assertEqual(clone.a.verdict('wireshark'), 'accept')
                self.assertEqual(tuple(clone.fid), ())
                self.assertEqual(repr(clone), repr(table))


if __name__ == '__main__':
    unittest.main()
