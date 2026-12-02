# -*- coding: utf-8 -*-
"""GitHub issue #3337: each Mimic Mode row lives on the page owning its site.

:ref:`mimic-mode`, on :file:`docs/source/pcapkit/foundation/engines/index.rst`,
keeps the rules and indexes the pages. Each page tabulates its own sites in a
*Mimic Mode* section, under a label of ``mimic-mode-`` and a name for the page.

* :class:`CentralTests` -- the central section holds no row, and its index links
  each page's section, and no other.
* :class:`PageTests` -- each label sits on a *Mimic Mode* heading over a Site,
  Value and Behaviour table that takes ``:merge-leading:``, every such table sits
  under one, and each site has a row for each value, unset first.

Read from the markup, so it runs without Sphinx.

"""

from __future__ import annotations

import pathlib
import re
import unittest
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Iterator

#: Test tier (#1958): reads the docs pages, which do not differ by interpreter.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]

#: The pages, and the one holding the rules and the index.
DOCS = ROOT / 'docs' / 'source'
CENTRAL = DOCS / 'pcapkit' / 'foundation' / 'engines' / 'index.rst'

#: A page's label for its section.
LABEL = re.compile(r'^\.\. _(mimic-mode-[\w-]+):$')

#: A reference to a page's section.
REF = re.compile(r':ref:`[^`<]*<(mimic-mode-[\w-]+)>`')

#: A ``list-table`` directive, and its indent.
LIST_TABLE = re.compile(r'^(?P<indent> *)\.\. list-table::')

#: A directive option.
OPTION = re.compile(r'^ +:(?P<name>[\w-]+):')

#: A section underline.
UNDERLINE = re.compile(r'^([=\-~^"])\1*$')

#: A Mimic Mode table's header row, and the values each site has a row for.
HEADER = ['Site', 'Value', 'Behaviour']
VALUES = ['unset', '``wireshark``', '``dpkt``', '``scapy``']


def _tables(lines: 'list[str]') -> 'Iterator[tuple[int, set[str], list[list[str]]]]':
    """Each ``list-table`` in ``lines``: its line, its options, and its rows' cell texts."""
    for number, line in enumerate(lines):
        match = LIST_TABLE.match(line)
        if match is None:
            continue
        indent = match['indent']
        options = set()  # type: set[str]
        rows = []  # type: list[list[str]]
        for following in lines[number + 1:]:
            if following.strip() and not following.startswith(indent + ' '):
                break
            body = following[len(indent):]
            option = OPTION.match(body)
            if option is not None and not rows:
                options.add(option['name'])
            elif body.startswith('   * -'):
                rows.append([body[6:].strip()])
            elif body.startswith('     -') and rows:
                rows[-1].append(body[6:].strip())
            elif body.strip() and rows:
                rows[-1][-1] = f'{rows[-1][-1]} {body.strip()}'.strip()
        yield number, options, rows


def _heading(lines: 'list[str]', number: 'int') -> 'int | None':
    """The line of the nearest section heading above ``lines[number]``."""
    for index in range(number - 1, 0, -1):
        title, underline = lines[index - 1], lines[index]
        if UNDERLINE.match(underline) and title.strip() and not title.startswith(' ') \
                and len(underline) >= len(title) and not UNDERLINE.match(title):
            return index - 1
    return None


def _pages() -> 'list[pathlib.Path]':
    return sorted(DOCS.rglob('*.rst'))


def _mimic_tables() -> 'Iterator[tuple[pathlib.Path, list[str], int, set[str], list[list[str]]]]':
    """Each Site, Value and Behaviour table under :file:`docs/source/`."""
    for page in _pages():
        lines = page.read_text(encoding='utf-8').split('\n')
        for number, options, rows in _tables(lines):
            if rows and rows[0] == HEADER:
                yield page, lines, number, options, rows


def _labels() -> 'dict[str, list[str]]':
    """Each ``mimic-mode-`` label, and the pages defining it."""
    labels = {}  # type: dict[str, list[str]]
    for page in _pages():
        for line in page.read_text(encoding='utf-8').split('\n'):
            match = LABEL.match(line)
            if match is not None:
                labels.setdefault(match[1], []).append(page.relative_to(ROOT).as_posix())
    return labels


def _central_section() -> 'str':
    """The text of :ref:`mimic-mode`, up to the next section."""
    lines = CENTRAL.read_text(encoding='utf-8').split('\n')
    start = lines.index('.. _mimic-mode:')
    end = next(index for index in range(start + 4, len(lines))
               if UNDERLINE.match(lines[index]) and lines[index - 1].strip())
    return '\n'.join(lines[start:end - 1])


class CentralTests(unittest.TestCase):
    """:ref:`mimic-mode` holds the rules and the index, and no row."""

    def test_the_central_page_holds_no_row(self) -> 'None':
        found = [f'line {number + 1}' for page, _, number, _, _ in _mimic_tables() if page == CENTRAL]
        self.assertEqual(found, [], 'move the rows to the Mimic Mode section of the page owning each site')

    def test_the_index_links_every_page_and_no_other(self) -> 'None':
        linked = REF.findall(_central_section())
        self.assertEqual(len(linked), len(set(linked)), 'a page is indexed twice')
        self.assertEqual(sorted(linked), sorted(_labels()))

    def test_each_label_is_defined_once_off_the_central_page(self) -> 'None':
        labels = _labels()
        self.assertTrue(labels, 'no mimic-mode- label found, so this test read nothing')
        central = CENTRAL.relative_to(ROOT).as_posix()
        for label, pages in labels.items():
            with self.subTest(label=label):
                self.assertEqual(len(pages), 1, pages)
                self.assertNotEqual(pages[0], central)


class PageTests(unittest.TestCase):
    """Each page's section has its label, its heading and its table."""

    def test_each_label_heads_a_mimic_mode_table(self) -> 'None':
        for page in _pages():
            lines = page.read_text(encoding='utf-8').split('\n')
            for number, line in enumerate(lines):
                match = LABEL.match(line)
                if match is None:
                    continue
                with self.subTest(label=match[1]):
                    self.assertEqual(lines[number + 1:number + 3], ['', 'Mimic Mode'])
                    self.assertRegex(lines[number + 3], r'^([=\-~^"])\1{9}$')
                    tables = [(start, options, rows) for start, options, rows in _tables(lines)
                              if start > number and _heading(lines, start) == number + 2]
                    self.assertTrue(tables, 'no table under the heading')
                    self.assertEqual(tables[0][2][:1], [HEADER])

    def test_every_table_sits_under_a_labelled_section(self) -> 'None':
        found = []
        for page, lines, number, options, _ in _mimic_tables():
            found.append(page)
            where = f'{page.relative_to(ROOT)}:{number + 1}'
            with self.subTest(table=where):
                self.assertIn('merge-leading', options)
                heading = _heading(lines, number)
                self.assertIsNotNone(heading)
                assert heading is not None
                self.assertEqual(lines[heading], 'Mimic Mode')
                self.assertRegex(lines[heading - 2], LABEL)
        self.assertTrue(found, 'no Mimic Mode table found, so this test read nothing')

    def test_each_site_has_a_row_for_each_value(self) -> 'None':
        for page, _, number, _, rows in _mimic_tables():
            sites = []  # type: list[list[list[str]]]
            for row in rows[1:]:
                if row[0] or not sites:
                    sites.append([])
                sites[-1].append(row)
            for site in sites:
                with self.subTest(page=page.relative_to(ROOT).as_posix(), site=site[0][0]):
                    self.assertTrue(site[0][0], f'line {number + 1}: a table opens on a continued site')
                    self.assertEqual([row[1] for row in site], VALUES)
                    self.assertEqual([row[0] for row in site[1:]], [''] * (len(VALUES) - 1))

    def test_the_parser_reads_a_continued_cell(self) -> 'None':
        """A cell's later lines join its first, and an empty first cell stays empty."""
        text = ('.. list-table::\n   :merge-leading:\n\n   * - Site\n     - Value\n   * - A,\n'
                '       b\n     - unset\n   * -\n     - x\n')
        self.assertEqual(list(_tables(text.split('\n'))),
                         [(0, {'merge-leading'}, [['Site', 'Value'], ['A, b', 'unset'], ['', 'x']])])


if __name__ == '__main__':
    unittest.main()
