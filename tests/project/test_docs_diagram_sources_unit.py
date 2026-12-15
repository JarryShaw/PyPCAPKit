# -*- coding: utf-8 -*-
"""Pins that every draw.io diagram's source and SVG export are committed together.

The *Diagrams* section of :file:`docs/source/contributing/conventions/documentation.rst`
rules that a draw.io diagram is committed as
:file:`docs/source/_static/diagrams/<name>.drawio` beside its SVG export
:file:`<name>.svg`, which the page embeds and which is re-exported after every edit.

* :class:`DiagramSourceTests` -- each ``.svg`` there has its ``.drawio``, and each
  ``.drawio`` its ``.svg``. An empty or absent directory passes.

The check reads file names and imports nothing.

"""

from __future__ import annotations

import pathlib
import tempfile
import unittest

#: Test tier (#1958): reads the docs tree, and imports nothing.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]

#: The directory holding each diagram's source beside its export.
DIAGRAMS = ROOT / 'docs' / 'source' / '_static' / 'diagrams'

#: The suffix of a diagram's source, and that of the export a page embeds.
SOURCE, EXPORT = '.drawio', '.svg'


def _unpaired(directory: 'pathlib.Path') -> 'tuple[list[str], list[str]]':
    """The names in ``directory`` of each export without its source, and the reverse."""
    if not directory.is_dir():
        return [], []
    sources = {path.stem for path in directory.glob(f'*{SOURCE}') if path.is_file()}
    exports = {path.stem for path in directory.glob(f'*{EXPORT}') if path.is_file()}
    return sorted(exports - sources), sorted(sources - exports)


class DiagramSourceTests(unittest.TestCase):
    """Each diagram's ``.drawio`` and ``.svg`` sit side by side."""

    def test_the_static_directory_exists(self) -> 'None':
        """A moved ``_static`` would leave the pairing below passing vacuously."""
        self.assertTrue(DIAGRAMS.parent.is_dir(), f'{DIAGRAMS.parent} does not exist')

    def test_every_export_has_its_source(self) -> 'None':
        """An SVG without its ``.drawio`` cannot be edited and re-exported."""
        self.assertEqual(_unpaired(DIAGRAMS)[0], [],
                         f'commit the {SOURCE} source beside each of these {EXPORT} exports')

    def test_every_source_has_its_export(self) -> 'None':
        """A ``.drawio`` without its SVG is a diagram no page can embed."""
        self.assertEqual(_unpaired(DIAGRAMS)[1], [],
                         f'export each of these {SOURCE} sources to {EXPORT} beside it')

    def test_the_pairing_reports_each_side(self) -> 'None':
        """Absent and empty directories pass, and an unpaired file is named."""
        with tempfile.TemporaryDirectory() as scratch:
            directory = pathlib.Path(scratch) / 'diagrams'
            self.assertEqual(_unpaired(directory), ([], []))
            directory.mkdir()
            self.assertEqual(_unpaired(directory), ([], []))
            for name in ('paired.drawio', 'paired.svg', 'export.svg', 'source.drawio'):
                (directory / name).write_text('', encoding='utf-8')
            self.assertEqual(_unpaired(directory), (['export'], ['source']))


if __name__ == '__main__':
    unittest.main()
