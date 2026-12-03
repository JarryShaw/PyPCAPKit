# -*- coding: utf-8 -*-
"""Pins the ``:merge-leading:`` flag of ``list-table`` in :file:`docs/source/conf.py` (#3321).

``list-table`` cannot span a cell over rows, so a leading cell left empty to mean
*as above* renders as an empty cell. ``MergingListTable`` replaces the directive:
under the flag, each such cell joins the one above it, which spans one row more.

* :class:`SourceTests` -- every ``list-table`` under :file:`docs/` that leaves a
  body row's leading cell empty takes the flag. Read from the markup, so it runs
  without Sphinx.
* :class:`MergeTests` -- under the flag a group becomes one spanning cell, and
  without it the table is what the stock directive builds. These need Sphinx and
  the pinned sphinx-autodoc-typehints, and skip without them.

"""

from __future__ import annotations

import io
import pathlib
import re
import tempfile
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests.project.test_docs_ambiguous_xrefs_1775_unit import HAS_SPHINX, SPHINX_SKIP_REASON, load_conf

if TYPE_CHECKING:
    from typing import Any, Iterator

#: Test tier (#1958): drives a directive of docs/source/conf.py, which the docs build
#: runs on one interpreter.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]

#: A ``list-table`` directive, and its indent.
LIST_TABLE = re.compile(r'^(?P<indent> *)\.\. list-table::')

#: A row's first cell, and what follows its marker on the line.
ROW = re.compile(r'^(?P<indent> *)\* -(?P<rest>.*)$')

#: A directive option.
OPTION = re.compile(r'^ +:(?P<name>[\w-]+):(?P<value>.*)$')


def _tables(text: 'str') -> 'Iterator[tuple[int, dict[str, str], list[bool]]]':
    """Each ``list-table`` in ``text``: its line, its options, and which body rows open on an empty cell."""
    lines = text.splitlines()
    for number, line in enumerate(lines):
        match = LIST_TABLE.match(line)
        if match is None:
            continue
        indent = len(match['indent'])
        block = []  # type: list[str]
        for following in lines[number + 1:]:
            if following.strip() and len(following) - len(following.lstrip()) <= indent:
                break
            block.append(following)
        options = {}  # type: dict[str, str]
        for following in block:
            option = OPTION.match(following)
            if option is None:
                break
            options[option['name']] = option['value'].strip()
        rows = [(index, ROW.match(following)) for index, following in enumerate(block)]
        rows = [(index, row) for index, row in rows if row is not None]
        if not rows:
            continue
        # NB: the outer table's rows alone, not a table nested in a cell.
        outer = len(rows[0][1]['indent'])
        empty = []  # type: list[bool]
        for index, row in rows:
            if len(row['indent']) != outer:
                continue
            following = next((rest for rest in block[index + 1:] if rest.strip()), '')
            empty.append(not row['rest'].strip() and following.startswith(' ' * (outer + 2) + '-'))
        yield number + 1, options, empty[int(options.get('header-rows') or 0):]


class SourceTests(unittest.TestCase):
    """A table that leaves a leading body cell empty opts into the merge."""

    def test_every_such_table_takes_the_flag(self) -> 'None':
        pages = sorted((ROOT / 'docs').rglob('*.rst'))
        found, missing = [], []
        for page in pages:
            for line, options, empty in _tables(page.read_text(encoding='utf-8')):
                if any(empty):
                    found.append(page)
                    if 'merge-leading' not in options:
                        missing.append(f'{page.relative_to(ROOT)}:{line}')
        self.assertTrue(found, 'no table with an empty leading cell found, so this test read nothing')
        self.assertEqual(missing, [], 'an empty leading cell renders as an empty cell without :merge-leading:')

    def test_the_parser_reads_a_continued_first_cell(self) -> 'None':
        """A first cell whose content starts on the next line is not empty."""
        text = '.. list-table::\n\n   * -\n       A\n     - 1\n   * -\n     - 2\n'
        self.assertEqual(list(_tables(text)), [(1, {}, [False, True])])


#: A table under the flag: two sites, the first with a nested group, the second
#: with an empty cell after its site, which is not a leading one, then a row with
#: no content.
FLAGGED = '''\
.. list-table::
   :header-rows: 1
   :merge-leading:

   * -
     - Value
     - Behaviour
   * - A
     - unset
     - one
   * -
     - x
     - two
   * -
     -
     - three
   * - B
     -
     - four
   * -
     -
     -
'''

#: A table with empty leading cells and no flag.
PLAIN = '''\
.. list-table::
   :header-rows: 1

   * - Site
     - Value
   * - A
     - unset
   * -
     - x
'''


@unittest.skipUnless(HAS_SPHINX, SPHINX_SKIP_REASON)
class MergeTests(unittest.TestCase):
    """``MergingListTable``, as ``setup`` in :file:`conf.py` registers it."""

    conf = None  # type: Any

    @classmethod
    def setUpClass(cls) -> 'None':
        cls.conf = load_conf()

    def doctree(self, source: 'str', directive: 'Any') -> 'Any':
        """``source`` parsed with ``directive`` as ``list-table``."""
        # pylint: disable=import-outside-toplevel
        from docutils.core import publish_doctree
        from docutils.parsers.rst import directives
        from sphinx.util.docutils import docutils_namespace
        with docutils_namespace():
            directives.register_directive('list-table', directive)
            return publish_doctree(source, settings_overrides={'report_level': 5})

    def rows(self, source: 'str') -> 'list[list[tuple[str, int]]]':
        """Each body row of the merged table, as each cell's text and its ``morerows``."""
        from docutils import nodes  # pylint: disable=import-outside-toplevel
        tbody = next(iter(self.doctree(source, self.conf.MergingListTable).findall(nodes.tbody)))
        return [[(entry.astext(), entry.get('morerows', 0)) for entry in row.children]
                for row in tbody.children]

    def test_a_group_becomes_one_spanning_cell(self) -> 'None':
        """A site and a nested value each span their rows; an empty cell after content stays."""
        self.assertEqual(self.rows(FLAGGED), [
            [('A', 2), ('unset', 0), ('one', 0)],
            [('x', 1), ('two', 0)],
            [('three', 0)],
            [('B', 0), ('', 0), ('four', 0)],
            [('', 0), ('', 0), ('', 0)],
        ])

    def test_the_header_row_is_left_as_written(self) -> 'None':
        from docutils import nodes  # pylint: disable=import-outside-toplevel
        thead = next(iter(self.doctree(FLAGGED, self.conf.MergingListTable).findall(nodes.thead)))
        self.assertEqual([entry.astext() for entry in thead.findall(nodes.entry)], ['', 'Value', 'Behaviour'])

    def test_the_first_body_row_keeps_its_cells(self) -> 'None':
        """With no row above, its empty cell stays, and the rows below join it."""
        source = FLAGGED.replace('   * - A\n', '   * -\n', 1)
        self.assertEqual(self.rows(source)[0], [('', 2), ('unset', 0), ('one', 0)])

    def test_without_the_flag_the_table_is_untouched(self) -> 'None':
        from docutils.parsers.rst.directives.tables import ListTable  # pylint: disable=import-outside-toplevel
        self.assertEqual(self.doctree(PLAIN, self.conf.MergingListTable).pformat(),
                         self.doctree(PLAIN, ListTable).pformat())

    def test_stub_columns_are_refused(self) -> 'None':
        """The HTML writer finds a stub by its cell's position, which a merge shifts."""
        from docutils import nodes  # pylint: disable=import-outside-toplevel
        source = FLAGGED.replace(':merge-leading:', ':merge-leading:\n   :stub-columns: 1')
        document = self.doctree(source, self.conf.MergingListTable)
        self.assertEqual(list(document.findall(nodes.table)), [])
        self.assertIn(':stub-columns:', ''.join(message.astext() for message in document.findall(nodes.system_message)))

    def test_a_malformed_table_reports_as_list_table_does(self) -> 'None':
        """A row short of a cell is ``list-table``'s error, with nothing to merge."""
        from docutils import nodes  # pylint: disable=import-outside-toplevel
        document = self.doctree(FLAGGED.replace('     - one\n', '', 1), self.conf.MergingListTable)
        self.assertEqual(list(document.findall(nodes.table)), [])
        self.assertIn('uniform two-level bullet list expected',
                      ''.join(message.astext() for message in document.findall(nodes.system_message)))

    def test_setup_registers_it_for_list_table(self) -> 'None':
        from sphinx.application import Sphinx  # pylint: disable=import-outside-toplevel
        app = mock.create_autospec(Sphinx, instance=True)
        self.conf.setup(app)
        app.add_directive.assert_any_call('list-table', self.conf.MergingListTable, override=True)

    def test_the_html_spans_the_rows(self) -> 'None':
        """A site's cell renders once, spanning its rows, and the merged rows hold no empty cell."""
        # pylint: disable=import-outside-toplevel
        from sphinx.application import Sphinx
        from sphinx.util.docutils import docutils_namespace
        tmp = tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name)
        (root / 'src').mkdir()
        page = FLAGGED.split('   * - B\n')[0]
        (root / 'src' / 'index.rst').write_text(f'Index\n=====\n\n{page}', encoding='utf-8')
        warnings = io.StringIO()
        with docutils_namespace():
            app = Sphinx(str(root / 'src'), None, str(root / 'out'), str(root / 'doctrees'), 'html',
                         confoverrides={'project': 'x'}, status=None, warning=warnings, freshenv=True)
            app.add_directive('list-table', self.conf.MergingListTable, override=True)
            app.build()
        self.assertEqual(warnings.getvalue(), '')
        html = (root / 'out' / 'index.html').read_text(encoding='utf-8')
        body = html[html.index('<tbody>'):html.index('</tbody>')]
        self.assertIn('<td rowspan="3"><p>A</p></td>', body)
        self.assertIn('<td rowspan="2"><p>x</p></td>', body)
        self.assertEqual(body.count('<tr'), 3)
        self.assertNotIn('<td></td>', body)


if __name__ == '__main__':
    unittest.main()
