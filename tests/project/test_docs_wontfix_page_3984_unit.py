# -*- coding: utf-8 -*-
"""Holds :file:`docs/source/wontfix.rst` to the code ledgers' ``WONTFIX`` tables (#3984).

The page holds no table of its own: its ``wontfix-ledger`` directive, in
:file:`docs/source/conf.py`, parses what :file:`util/wontfix_ledger.py` renders from the
ledgers under :file:`tests/protocols/undissected/codes/` as the page builds. The script
reads the tables with :mod:`ast`; these tests read them from the ledger classes, and
fail when the two disagree.

* :class:`EntryTests` -- each entry has one row, each row an entry, with the entry's
  issue and reason, and the reader refuses an entry in another form.
* :class:`NumberTests` -- each row's number is its code's value, written as its
  registry writes numbers, in the enumeration the ledger's own registry is keyed by,
  and the summary groups the rows by reason. It needs the runtime dependencies.
* :class:`PageTests` -- the page renders the directive, conf.py registers it, and the
  root document's toctree lists the page.

"""
from __future__ import annotations

import importlib
import pathlib
import re
import runpy
import shutil
import tempfile
import unittest

from tests.protocols.undissected import _ledger

ROOT = pathlib.Path(__file__).resolve().parents[2]
DOCS = ROOT / 'docs' / 'source'
SCRIPT = ROOT / 'util' / 'wontfix_ledger.py'

#: How a family writing its numbers in hexadecimal writes them, at its field's width:
#: 32 bits for a PCAP-NG block type, 16 for a PPP protocol number. The rest are decimal.
HEXADECIMAL = {'pcapng-block': '0x{:08x}', 'ppp-control': '0x{:04x}'}


def script() -> 'dict':
    """:file:`util/wontfix_ledger.py`, run by its path as conf.py runs it."""
    return runpy.run_path(str(SCRIPT))


def ledgers() -> 'dict[tuple[str, str], tuple[str, type[_ledger.CodesLedger]]]':
    """Every ``WONTFIX`` entry, as the ledger classes hold it, with its class."""
    found = {}  # type: dict[tuple[str, str], tuple[str, type[_ledger.CodesLedger]]]
    for path in sorted((ROOT / 'tests' / 'protocols' / 'undissected' / 'codes').glob('test_*_unit.py')):
        module = importlib.import_module(f'tests.protocols.undissected.codes.{path.stem}')
        for obj in vars(module).values():
            if isinstance(obj, type) and issubclass(obj, _ledger.CodesLedger) and obj.__module__ == module.__name__:
                for family, codes in obj.WONTFIX.items():
                    for name, value in codes.items():
                        found[(family, name)] = (value, obj)
    return found


class EntryTests(unittest.TestCase):
    """Each ``WONTFIX`` entry has exactly one row, with its issue and a reason."""

    def setUp(self) -> 'None':
        self.script = script()
        self.rows = self.script['entries']()
        self.ledgers = ledgers()

    def test_the_ledgers_have_entries(self) -> 'None':
        """The ledgers file codes as ``WONTFIX``, so the comparison below has something to compare."""
        self.assertTrue(self.ledgers, 'no ledger has a WONTFIX entry, so the page is empty')

    def test_each_entry_has_one_row_and_each_row_an_entry(self) -> 'None':
        """The rows are exactly the ledgers' entries, each once."""
        keys = [(row.family, row.name) for row in self.rows]
        self.assertEqual(sorted({key for key in keys if keys.count(key) > 1}), [], 'rows given twice')
        self.assertEqual(sorted(set(self.ledgers) - set(keys)), [], 'ledger entries with no row')
        self.assertEqual(sorted(set(keys) - set(self.ledgers)), [], 'rows with no ledger entry')

    def test_each_row_gives_its_entrys_issue(self) -> 'None':
        """A row cites the issue its entry names, and its ledger."""
        for row in self.rows:
            with self.subTest(family=row.family, code=row.name):
                value, cls = self.ledgers[(row.family, row.name)]
                self.assertEqual(f'#{row.issue}', _ledger.ISSUE.search(value).group(), 'the row cites another issue')
                self.assertEqual(row.ledger, f'{cls.__module__.replace(".", "/")}.py', 'another ledger')

    def test_each_entry_is_its_issue_then_its_reason(self) -> 'None':
        """An entry is ``#NNN: reason``, the form the page reads."""
        for (family, name), (value, cls) in self.ledgers.items():
            with self.subTest(family=family, code=name):
                self.assertRegex(value, r'^#[1-9][0-9]*: \S', f'{cls.__module__}: write {name} as #NNN: reason')

    def test_each_row_gives_its_entrys_reason(self) -> 'None':
        """A row gives the reason its entry records."""
        for row in self.rows:
            with self.subTest(family=row.family, code=row.name):
                value, _ = self.ledgers[(row.family, row.name)]
                self.assertEqual(row.reason, value.partition(': ')[2])

    def test_an_entry_in_another_form_is_refused(self) -> 'None':
        """The reader reads ``#NNN: reason`` from a ledger, and refuses an entry in any other form."""
        def read(value: 'str') -> 'list':
            """The entries of a tree whose one ledger files TCP option Skeeter as ``value``."""
            with tempfile.TemporaryDirectory() as tmp:
                (pathlib.Path(tmp) / 'util').mkdir()
                shutil.copy(SCRIPT, pathlib.Path(tmp) / 'util')
                codes = pathlib.Path(tmp) / 'tests' / 'protocols' / 'undissected' / 'codes'
                codes.mkdir(parents=True)
                (codes / 'test_tcp_unit.py').write_text(f'WONTFIX = {{"tcp-option": {{"Skeeter": {value!r}}}}}\n',
                                                        encoding='utf-8')
                return runpy.run_path(str(pathlib.Path(tmp) / 'util' / SCRIPT.name))['entries']()

        self.assertEqual([(row.family, row.name, row.issue, row.reason) for row in read('#3042: no published format')],
                         [('tcp-option', 'Skeeter', 3042, 'no published format')])
        for value in ('#3042', '#3042: ', '#3042 no published format', '3042: no published format',
                      '#03042: no published format'):
            with self.subTest(entry=value):
                with self.assertRaisesRegex(ValueError, r'^test_tcp_unit\.py: tcp-option/Skeeter is not #NNN: reason$'):
                    read(value)

    def test_each_family_has_a_registry(self) -> 'None':
        """Each family filing an entry has a title, an enumeration and a number format."""
        self.assertEqual(sorted({row.family for row in self.rows} - set(self.script['REGISTRIES'])), [],
                         f'add these families to REGISTRIES in {SCRIPT.relative_to(ROOT)}')


@unittest.skipUnless(_ledger.HAS_RUNTIME, 'runtime dependencies not installed')
class NumberTests(unittest.TestCase):
    """Each row's number is its code's value, in the enumeration its ledger reads."""

    def test_each_registry_is_the_ledgers_enumeration(self) -> 'None':
        """``REGISTRIES`` names the enumeration the ledger's own registry is keyed by."""
        found = script()
        for family, (_, cls) in {family: entry for (family, _), entry in ledgers().items()}.items():
            with self.subTest(family=family):
                kinds = {type(key) for key in cls('test_every_family_is_pinned').registry(family)}
                self.assertEqual(kinds, {found['enumeration'](family)}, 'another enumeration')

    def test_each_number_is_its_codes_value(self) -> 'None':
        """The page writes each code's own value, in its registry's format."""
        found = script()
        for family, table in found['rows']().items():
            enum = found['enumeration'](family)
            for number, entry in table:
                with self.subTest(family=family, code=entry.name):
                    self.assertEqual(number, HEXADECIMAL.get(family, '{}').format(enum[entry.name].value))

    def test_each_registry_has_one_table_with_each_of_its_rows(self) -> 'None':
        """:func:`rst` gives one table per registry, holding a row per entry."""
        found = script()
        lines = found['rst']()
        titles = {title for title, _, _ in found['REGISTRIES'].values()}
        starts = [index for index, line in enumerate(lines) if line in titles] + [len(lines)]
        for family, table in found['rows']().items():
            title = found['REGISTRIES'][family][0]
            with self.subTest(family=family):
                self.assertEqual(lines.count(title), 1, 'one table per registry')
                start = lines.index(title)
                body = lines[start:starts[starts.index(start) + 1]]
                self.assertEqual(body.count('.. list-table::'), 1, 'one table per registry')
                self.assertEqual([line for line in body if line.startswith('   * - ``')],
                                 [f'   * - ``{number}``' for number, _ in table])
                self.assertEqual([line for line in body if line.startswith('     - :issue:')],
                                 [f'     - :issue:`{entry.issue}`' for _, entry in table])

    def test_the_summary_groups_the_rows_by_reason(self) -> 'None':
        """``By Reason`` gives each reason once, with its rows' registries and rulings."""
        found = script()
        expected = {}  # type: dict[str, tuple[set[str], set[int]]]
        for family, table in found['rows']().items():
            for _, entry in table:
                titles, issues = expected.setdefault(entry.reason, (set(), set()))
                titles.add(found['REGISTRIES'][family][0])
                issues.add(entry.issue)
        lines = found['rst']()
        first = min(lines.index(title) for title, _, _ in found['REGISTRIES'].values() if title in lines)
        cells = [line[7:] for line in lines[lines.index('By Reason'):first] if line[:7] in ('   * - ', '     - ')]
        self.assertEqual(cells[:3], ['Reason', 'Registries', 'Rulings'])
        summary = {cells[i]: (set(cells[i + 1].split(', ')), {int(n) for n in re.findall(r':issue:`(\d+)`', cells[i + 2])})
                   for i in range(3, len(cells), 3)}
        self.assertEqual(len(cells) // 3 - 1, len(summary), 'a reason given twice')
        self.assertEqual(summary, expected)


class PageTests(unittest.TestCase):
    """The page renders the directive, and is reachable."""

    def test_the_page_renders_the_directive_rather_than_a_copy(self) -> 'None':
        """:file:`wontfix.rst` holds the directive and no table of its own."""
        page = (DOCS / 'wontfix.rst').read_text(encoding='utf-8')
        self.assertIn('\n.. wontfix-ledger::\n', page)
        self.assertNotIn('list-table', page)

    def test_conf_registers_the_directive(self) -> 'None':
        """conf.py registers ``wontfix-ledger`` and runs the script by its path."""
        conf = (DOCS / 'conf.py').read_text(encoding='utf-8')
        self.assertIn("app.add_directive('wontfix-ledger', WontfixLedger)", conf)
        self.assertIn("WONTFIX_LEDGER = PAGES_VERSIONS.with_name('wontfix_ledger.py')", conf)

    def test_the_page_is_in_the_guides_toctree(self) -> 'None':
        """The root document's toctree lists the page beside the engine comparison."""
        self.assertIn('\n   engines\n   wontfix\n', (DOCS / 'index.rst').read_text(encoding='utf-8'))


if __name__ == '__main__':
    unittest.main()
