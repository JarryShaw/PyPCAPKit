# -*- coding: utf-8 -*-
"""GitHub issue #4368: Mimic Mode's verdicts and engine names are ``StrEnum`` members.

The owner asked for :mod:`pcapkit` to pass members rather than strings, with the
released string inputs still taken. These checks pin:

* :class:`~pcapkit.utilities.config.MimicEngine`, which :data:`~pcapkit.utilities.config.MIMIC`
  holds, read from :envvar:`PCAPKIT_MIMIC` in any case;
* :class:`~pcapkit.utilities.conformance.Verdict`, which a ``Rule`` converts a
  :class:`str` verdict to, refusing one it has no member for, while its engines become
  ``MimicEngine`` members and the messages it raises keep their text;
* that every record of every ``RuleSet`` in :mod:`pcapkit` holds members, and that its
  ``mimic`` modules write them rather than strings;
* that a member and the :class:`str` it equals read alike: a ``Site`` looked up by
  either, ``report`` and ``nonconforming`` given either;
* :class:`~pcapkit.foundation.engines.engine.ExtractorEngine`, which keys
  :attr:`Extractor.__engine__ <pcapkit.foundation.extraction.Extractor.__engine__>`, reads
  a name in any case, and grows a member for an engine registered under a new name.

"""
from __future__ import annotations

import ast
import enum
import importlib
import os
import pathlib
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import mimic

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): enumeration members and plain values through the conformance
#: helpers, the same on every interpreter.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]


class TestMimicEngine(unittest.TestCase):
    """``MimicEngine`` is what ``MIMIC`` holds, read in any case, equal to its string."""

    def test_members(self) -> 'None':
        from pcapkit.utilities.config import MimicEngine

        self.assertTrue(issubclass(MimicEngine, enum.StrEnum))
        self.assertEqual([str(engine) for engine in MimicEngine], ['wireshark', 'dpkt', 'scapy'])
        for engine in MimicEngine:
            with self.subTest(engine=engine.name):
                self.assertIs(MimicEngine(str(engine)), engine)
                self.assertEqual(engine, str(engine))
                self.assertEqual(hash(engine), hash(str(engine)))
                self.assertEqual({str(engine): 1}[engine], 1)

    def test_read(self) -> 'None':
        from pcapkit.utilities import config
        from pcapkit.utilities.warnings import ConfigWarning

        for text, want in ((' Scapy ', 'scapy'), ('WIRESHARK', 'wireshark'), ('dpkt', 'dpkt')):
            with self.subTest(text=text), mock.patch.dict(os.environ, {'PCAPKIT_MIMIC': text}):
                read = config._read_mimic()  # pylint: disable=protected-access
                self.assertIs(type(read), config.MimicEngine)
                self.assertIs(read, config.MimicEngine(want))
        with mock.patch.dict(os.environ, {'PCAPKIT_MIMIC': 'tshark'}), \
                self.assertWarnsRegex(ConfigWarning, "PCAPKIT_MIMIC='tshark' is not one of wireshark, dpkt, scapy"):
            self.assertIsNone(config._read_mimic())  # pylint: disable=protected-access
        with mock.patch.dict(os.environ, clear=True):
            self.assertIsNone(config._read_mimic())  # pylint: disable=protected-access

    def test_mimic_is_a_member_or_none(self) -> 'None':
        from pcapkit.utilities import config

        self.assertTrue(config.MIMIC is None or type(config.MIMIC) is config.MimicEngine)
        self.assertIn('MimicEngine', config.__all__)


class TestVerdict(unittest.TestCase):
    """A ``Rule`` holds members, refuses an unknown verdict, and keeps its messages."""

    def test_members(self) -> 'None':
        from pcapkit.utilities.conformance import Verdict

        self.assertTrue(issubclass(Verdict, enum.StrEnum))
        self.assertEqual([str(Verdict.ACCEPT), str(Verdict.FLAG), str(Verdict.REFUSE)], ['accept', 'flag', 'refuse'])
        for verdict in Verdict:
            with self.subTest(verdict=verdict.name):
                self.assertEqual(verdict.name, str(verdict).upper().replace('-', '_'))
                self.assertIs(Verdict(str(verdict)), verdict)

    def test_rule_converts(self) -> 'None':
        from pcapkit.utilities.config import MimicEngine
        from pcapkit.utilities.conformance import Rule, Verdict

        rule = Rule('x', ('wireshark', MimicEngine.DPKT), 'fields-flagged')
        self.assertEqual(rule.engines, (MimicEngine.WIRESHARK, MimicEngine.DPKT))
        self.assertTrue(all(type(engine) is MimicEngine for engine in rule.engines))
        self.assertIs(rule.verdict, Verdict.FIELDS_FLAGGED)
        self.assertIs(Rule('x', 'scapy', Verdict.FLAG).verdict, Verdict.FLAG)
        decider = lambda data: 'flag'  # noqa: E731
        for verdict in (None, (3, True, ()), 128, decider):
            with self.subTest(verdict=verdict):
                self.assertIs(Rule('x', 'scapy', verdict).verdict, verdict)

    def test_rule_refuses_an_unknown_verdict(self) -> 'None':
        from pcapkit.utilities.conformance import Rule

        with self.assertRaisesRegex(ValueError, r"^site 'x': verdict 'Flag' is no Verdict member; add one$"):
            Rule('x', 'scapy', 'Flag')

    def test_messages_keep_their_text(self) -> 'None':
        from pcapkit.utilities.conformance import Rule, RuleSet

        with self.assertRaisesRegex(ValueError, r"^site 'x': unknown engine 'Wireshark', not one of "
                                                r"'wireshark', 'dpkt', 'scapy'$"):
            RuleSet(Rule('x', 'Wireshark', 'flag'))
        with self.assertRaisesRegex(ValueError, r"^site 'x': a rule for 'dpkt' is hidden by an earlier one "
                                                r"that always holds$"):
            RuleSet(Rule('x', 'dpkt', 'flag'), Rule('x', 'dpkt', 'accept'))

    def test_a_string_reads_as_its_member(self) -> 'None':
        from pcapkit.utilities.config import MimicEngine
        from pcapkit.utilities.conformance import (Rule, RuleSet, Verdict, engine_verdict,
                                                   nonconforming, report)
        from pcapkit.utilities.exceptions import ProtocolError

        table = RuleSet(Rule('x', MimicEngine.SCAPY, Verdict.REFUSE))
        for engine in ('scapy', MimicEngine.SCAPY):
            with self.subTest(engine=engine), mimic(engine):
                self.assertIs(engine_verdict(table.x), Verdict.REFUSE)
        for verdict in ('accept', Verdict.ACCEPT):
            with self.subTest(verdict=verdict), warnings.catch_warnings():
                warnings.simplefilter('error')
                report('x', verdict=verdict)
                nonconforming('x', mimic=verdict)
        for verdict in ('refuse', Verdict.REFUSE):
            with self.subTest(verdict=verdict):
                with self.assertRaisesRegex(ProtocolError, '^x$'):
                    report('x', verdict=verdict, structural=True)
                with self.assertRaisesRegex(ProtocolError, '^x$'):
                    nonconforming('x', mimic=verdict)


def rule_tables() -> 'list[tuple[str, Any]]':
    """Every ``RuleSet`` a ``mimic`` module of :mod:`pcapkit` binds, with its module's name."""
    from pcapkit.utilities.conformance import RuleSet

    found = []
    for path in sorted((ROOT / 'pcapkit').rglob('mimic.py')):
        name = '.'.join(path.relative_to(ROOT).with_suffix('').parts)
        module = importlib.import_module(name)
        found.extend((f'{name}.{attr}', value) for attr, value in vars(module).items() if isinstance(value, RuleSet))
    return found


def string_sites(tree: 'ast.Module') -> 'dict[str, int]':
    """Each site whose ``Rule`` calls give a :class:`str` engine or verdict, with how many."""
    found = {}  # type: dict[str, int]
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'Rule'):
            continue
        site = node.args[0].value if node.args and isinstance(node.args[0], ast.Constant) else ast.dump(node.args[0])
        for arg in node.args[1:3]:
            count = sum(isinstance(sub, ast.Constant) and isinstance(sub.value, str) for sub in ast.walk(arg))
            if count:
                found[site] = found.get(site, 0) + count
    return found


class TestCallVerdicts(unittest.TestCase):
    """``report(verdict=)`` takes a ``ReportVerdict`` and ``mimic=`` a ``MimicVerdict``, converting a string."""

    def test_members(self) -> 'None':
        from pcapkit.utilities import conformance
        from pcapkit.utilities.conformance import MimicVerdict, ReportVerdict, Verdict

        self.assertEqual([str(member) for member in ReportVerdict], ['accept', 'flag', 'refuse'])
        self.assertEqual([str(member) for member in MimicVerdict], ['accept', 'refuse'])
        for enum_type in (ReportVerdict, MimicVerdict):
            with self.subTest(enum=enum_type.__name__):
                self.assertTrue(issubclass(enum_type, enum.StrEnum))
                self.assertIn(enum_type.__name__, conformance.__all__)
                self.assertEqual({member.name for member in enum_type} - {member.name for member in Verdict}, set())

    def test_report_converts(self) -> 'None':
        from pcapkit.utilities import conformance
        from pcapkit.utilities.conformance import MimicVerdict, ReportVerdict, Verdict

        for given in ('refuse', Verdict.REFUSE, ReportVerdict.REFUSE):
            with self.subTest(given=given), mock.patch.object(conformance, '_report') as hook:
                conformance.report('x', verdict=given)
                self.assertIs(type(hook.call_args.args[1]), MimicVerdict)
                self.assertIs(hook.call_args.args[1], MimicVerdict.REFUSE)
        for given in ('flag', Verdict.FLAG, 'nope'):
            with self.subTest(given=given), mock.patch.object(conformance, '_report') as hook:
                conformance.report('x', verdict=given)
                self.assertIsNone(hook.call_args.args[1])

    def test_mimic_converts(self) -> 'None':
        from pcapkit.utilities import conformance
        from pcapkit.utilities.conformance import MimicVerdict, Verdict

        for function in (conformance.nonconforming, conformance.anomalous):
            for given, wanted in (('accept', MimicVerdict.ACCEPT), (Verdict.REFUSE, MimicVerdict.REFUSE),
                                  (MimicVerdict.REFUSE, MimicVerdict.REFUSE)):
                with self.subTest(function=function.__name__, given=given), \
                        mock.patch.object(conformance, '_report') as hook:
                    function('x', mimic=given)
                    self.assertIs(hook.call_args.args[1], wanted)
            # NOTE: any other value stays as given, and reads as no mimic setting, as None does.
            for given in ('flag', 'nope', 3, None):
                with self.subTest(function=function.__name__, given=given), \
                        mock.patch.object(conformance, '_report') as hook:
                    function('x', mimic=given)
                    self.assertIs(hook.call_args.args[1], given)

    def test_unknown_mimic_reads_as_none(self) -> 'None':
        from pcapkit.utilities.conformance import nonconforming

        for given in ('flag', 'nope', None):
            with self.subTest(given=given), warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                nonconforming('x', mimic=given)
                self.assertEqual([str(warning.message) for warning in caught], ['x'])


class TestTablesHoldMembers(unittest.TestCase):
    """Every record holds members at run time, and every ``mimic`` module writes them."""

    def test_records(self) -> 'None':
        from pcapkit.utilities.config import MimicEngine
        from pcapkit.utilities.conformance import Verdict

        tables = rule_tables()
        self.assertGreater(len(tables), 50)
        strings = [f'{name}: {rule.site!r}' for name, table in tables for rule in table
                   if not all(type(engine) is MimicEngine for engine in rule.engines)
                   or isinstance(rule.verdict, str) and type(rule.verdict) is not Verdict]
        self.assertEqual(strings, [])

    def test_sources(self) -> 'None':
        found = {}
        for path in sorted((ROOT / 'pcapkit').rglob('mimic.py')):
            for site, count in string_sites(ast.parse(path.read_text(encoding='utf-8'))).items():
                found[path.relative_to(ROOT).as_posix(), site] = count
        self.assertEqual(found, {})

    def test_string_sites_finds_strings(self) -> 'None':
        tree = ast.parse("Rule('a', 'scapy', 'flag'), Rule('b', (MimicEngine.DPKT, 'dpkt'), Verdict.FLAG), "
                         "Rule('c', MimicEngine.DPKT, Verdict.FLAG, when=lambda x: x == 'y')")
        self.assertEqual(string_sites(tree), {'a': 2, 'b': 1})


class TestExtractorEngine(unittest.TestCase):
    """``ExtractorEngine`` keys the engine registry, reads a name in any case, and grows."""

    def test_members(self) -> 'None':
        from pcapkit.foundation.engines.engine import ExtractorEngine
        from pcapkit.foundation.extraction import Extractor
        from pcapkit.interface import core

        self.assertTrue(issubclass(ExtractorEngine, enum.StrEnum))
        self.assertIs(ExtractorEngine('DpKt'), ExtractorEngine.DPKT)
        with self.assertRaises(ValueError):
            ExtractorEngine(1)
        with self.assertRaises(ValueError):
            ExtractorEngine('nope')
        self.assertIs(ExtractorEngine.lookup('PCAP_CT'), ExtractorEngine.PCAP_CT)
        self.assertEqual(ExtractorEngine.lookup('NoSuchEngine'), 'nosuchengine')
        self.assertIs(type(ExtractorEngine.lookup('NoSuchEngine')), str)
        self.assertTrue(all(type(key) is ExtractorEngine for key in Extractor.__engine__))
        for macro, member in ((core.DPKT, ExtractorEngine.DPKT), (core.Scapy, ExtractorEngine.SCAPY),
                              (core.PCAPKit, ExtractorEngine.DEFAULT), (core.PyShark, ExtractorEngine.PYSHARK),
                              (core.PyPCAP, ExtractorEngine.PYPCAP), (core.PCAP_CT, ExtractorEngine.PCAP_CT),
                              (core.PyPCAPFile, ExtractorEngine.PYPCAPFILE)):
            with self.subTest(macro=member.name):
                self.assertIs(macro, member)

    def test_registering_adds_a_member(self) -> 'None':
        from pcapkit.foundation.engines.engine import Engine, ExtractorEngine
        from pcapkit.foundation.extraction import Extractor

        class Probe(Engine):
            def run(self) -> 'None': ...

            def read_frame(self) -> 'None': ...

        name = 'probe_engine_4368'
        try:
            Extractor.register_engine(name.upper(), Probe)
            member = ExtractorEngine.lookup(name)
            self.assertIs(type(member), ExtractorEngine)
            self.assertEqual(member.name, name.upper())
            self.assertIs(next(key for key in Extractor.__engine__ if key == name), member)
            Extractor.register_engine(name, Probe)
            self.assertIs(ExtractorEngine.extend(name), member)
        finally:
            Extractor.__engine__.pop(name, None)

    def test_a_name_no_member_holds_stays_a_string(self) -> 'None':
        from pcapkit.foundation.engines.engine import ExtractorEngine

        with mock.patch('pcapkit.foundation.engines.engine.aenum.extend_enum', side_effect=TypeError):
            self.assertIs(type(ExtractorEngine.extend('unholdable_4368')), str)
        self.assertIs(type(ExtractorEngine.lookup('unholdable_4368')), str)

    def test_fallback_keeps_its_warning(self) -> 'None':
        from pcapkit.foundation.engines.engine import ExtractorEngine
        from pcapkit.foundation.extraction import Extractor
        from pcapkit.utilities.warnings import EngineWarning

        extractor = Extractor.__new__(Extractor)
        extractor._exnam = ExtractorEngine.DPKT  # pylint: disable=protected-access
        with mock.patch.dict(Extractor.__engine__, clear=True), \
                self.assertWarnsRegex(EngineWarning, r"^unsupported extraction engine: 'dpkt'; using default engine"):
            self.assertIsNone(extractor._select_engine())  # pylint: disable=protected-access
        self.assertIs(extractor._exnam, ExtractorEngine.DEFAULT)  # pylint: disable=protected-access


if __name__ == '__main__':
    unittest.main()
