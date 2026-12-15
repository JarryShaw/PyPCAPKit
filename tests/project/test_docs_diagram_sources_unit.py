# -*- coding: utf-8 -*-
"""Pins that every draw.io diagram's source and SVG export are committed together.

The *Diagrams* section of :file:`docs/source/contributing/conventions/documentation.rst`
rules that a draw.io diagram is committed as
:file:`docs/source/_static/diagrams/<name>.drawio` beside its SVG export
:file:`<name>.svg`, which the page embeds with an ``:alt:`` and which is re-exported
after every edit.

* :class:`DiagramSourceTests` -- each ``.svg`` there has its ``.drawio``, and each
  ``.drawio`` its ``.svg``. An empty or absent directory passes.
* :class:`DiagramExportTests` -- each export carries a copy of the diagram it was
  exported from, the same as its ``.drawio`` (#3721), and both are uncompressed, so a
  source edited without a re-export fails.
* :class:`DiagramEmbedTests` -- each page's image of a diagram names an export that
  exists and gives it ``:alt:`` text, and each export is embedded somewhere.
* :class:`DiagramThemeTests` -- each cell of each ``.drawio`` is styled in the docs'
  Mermaid theme, so the two kinds of diagram look alike (#3721), bar the ``classDef``
  overrides its Mermaid source carried.

The checks read the docs tree and import nothing from pcapkit.

"""

from __future__ import annotations

import pathlib
import re
import tempfile
import unittest
import xml.etree.ElementTree as ET
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Optional

#: Test tier (#1958): reads the docs tree, and imports nothing.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]

#: The docs source tree, and the directory holding each diagram's source beside its export.
DOCS = ROOT / 'docs' / 'source'
DIAGRAMS = DOCS / '_static' / 'diagrams'

#: The suffix of a diagram's source, and that of the export a page embeds.
SOURCE, EXPORT = '.drawio', '.svg'

#: An image or figure directive, its target, and the option lines indented below it.
DIRECTIVE = re.compile(r'^(?P<indent> *)\.\. (?:image|figure):: (?P<target>\S+)\s*$')
#: One option of a directive, as ``:name: body``.
OPTION = re.compile(r'^:(?P<name>[\w-]+):\s*(?P<body>.*)$')

#: How to re-export a diagram so it passes, named in each failure.
REEXPORT = ('export it again from its .drawio with the diagram included and uncompressed '
            '(draw.io: --embed-diagram --uncompressed)')

# The docs render Mermaid 12.4.1 in its default theme, as conf.py sets none, with the
# classic look. Each value below is the computed style of a rendered flowchart.
#: Every label: ``"trebuchet ms",verdana,arial,sans-serif`` at 16px in ``#333``.
FONT = {'fontFamily': 'Trebuchet MS,Verdana,Arial,sans-serif', 'fontSize': '16', 'fontColor': '#333333'}
#: A node (``.node rect``, ``.node polygon``) and a subgraph (``.cluster rect``), 1px.
NODE = {'fillColor': '#ECECFF', 'strokeColor': '#9370DB', 'strokeWidth': '1', 'dashPattern': None}
CLUSTER = {'fillColor': '#FFFFDE', 'strokeColor': '#AAAA33', 'strokeWidth': '1', 'dashPattern': None}
#: A link (``.flowchart-link``) and its label's background (``.edgeLabel``).
EDGE = {'strokeColor': '#333333', 'labelBackgroundColor': '#E8E8E8', 'endArrow': 'block', 'endFill': '1'}
#: Each link's stroke width and dash, and the ``endSize`` that draws Mermaid's 8px
#: arrowhead at that width: draw.io strokes the head at the line's width.
LINKS = {
    '-->': {'strokeWidth': '1', 'dashPattern': None, 'endSize': '7'},
    '==>': {'strokeWidth': '3.5', 'dashPattern': None, 'endSize': '2'},
    '-.->': {'strokeWidth': '1', 'dashPattern': '2 2', 'endSize': '7'},
}

#: The ``classDef`` each Mermaid source applied, by diagram and draw.io cell id.
GATE = {'strokeWidth': '2', 'dashPattern': '6 3'}
TRIGGER = {'fillColor': 'none', 'dashPattern': '2 2'}
OFF = {'dashPattern': '4 2'}
OVERRIDES = {
    'release-pipeline': {'n_GH': GATE},
    'unit-tests-needs': dict.fromkeys(('n_K', 'n_UO'), OFF),
    'workflow-triggers': dict.fromkeys((
        'PUSH', 'PUSHMAIN', 'PR', 'SAT02', 'SAT04', 'SAT06', 'SAT10', 'SAT18', 'MON0541',
        'MON0617', 'MON0723', 'WED', 'DAILY', 'DISPATCH', 'ISSUES', 'PRT', 'TAG', 'RELEASE'), TRIGGER),
}


def _unpaired(directory: 'pathlib.Path') -> 'tuple[list[str], list[str]]':
    """The names in ``directory`` of each export without its source, and the reverse."""
    if not directory.is_dir():
        return [], []
    sources = {path.stem for path in directory.glob(f'*{SOURCE}') if path.is_file()}
    exports = {path.stem for path in directory.glob(f'*{EXPORT}') if path.is_file()}
    return sorted(exports - sources), sorted(sources - exports)


def _model(mxfile: 'str') -> 'Optional[list[tuple]]':
    """Each page's ``<root>`` in a draw.io file, attributes sorted; :data:`None` if compressed."""

    def canon(element: 'ET.Element') -> 'tuple':
        return element.tag, tuple(sorted(element.attrib.items())), tuple(canon(child) for child in element)

    pages = ET.fromstring(mxfile).findall('diagram')
    roots = [page.find('mxGraphModel/root') for page in pages]
    if not pages or any(root is None for root in roots):
        return None
    return [canon(root) for root in roots if root is not None]


def _stale(directory: 'pathlib.Path') -> 'list[str]':
    """Why each export in ``directory`` does not carry the diagram its ``.drawio`` holds."""
    found = []
    for source in sorted(directory.glob(f'*{SOURCE}')):
        export = source.with_suffix(EXPORT)
        if not export.is_file():
            continue
        model = _model(source.read_text(encoding='utf-8'))
        if model is None:
            found.append(f'{source.name}: compressed, so save it uncompressed')
            continue
        embedded = ET.parse(export).getroot().get('content')
        if embedded is None:
            found.append(f'{export.name}: carries no copy of its diagram, so {REEXPORT}')
        elif _model(embedded) is None:
            found.append(f'{export.name}: carries a compressed copy, so {REEXPORT}')
        elif _model(embedded) != model:
            found.append(f'{export.name}: exported from another version of {source.name}, so {REEXPORT}')
    return found


def _embeds(docs: 'pathlib.Path') -> 'list[tuple[str, str, str]]':
    """Each page's image of a diagram: its ``path:line``, the file it names and its ``:alt:`` text."""
    found = []
    for path in sorted(docs.rglob('*.rst')):
        lines = path.read_text(encoding='utf-8').splitlines()
        for index, line in enumerate(lines):
            match = DIRECTIVE.match(line)
            if match is None or not match['target'].startswith('/_static/diagrams/'):
                continue
            indent = len(match['indent'])
            option = None  # type: Optional[str]
            alt = []  # type: list[str]
            for text in lines[index + 1:]:
                if not text.strip() or len(text) - len(text.lstrip()) <= indent:
                    break
                field = OPTION.match(text.strip())
                if field is not None:
                    option = field['name']
                if option == 'alt':
                    alt.append(field['body'] if field is not None else text.strip())
            found.append((f'{path.relative_to(docs)}:{index + 1}', match['target'][len('/_static/diagrams/'):],
                          ' '.join(alt).strip()))
    return found


def _embed_faults(docs: 'pathlib.Path', directory: 'pathlib.Path') -> 'list[str]':
    """Each image naming no export or giving no ``:alt:``, and each export no page embeds."""
    embeds = _embeds(docs)
    found = [f'{where}: {name} is not an export in {directory.name}/' for where, name, _ in embeds
             if not name.endswith(EXPORT) or not (directory / name).is_file()]
    found += [f'{where}: {name} has no :alt: text saying what it shows' for where, name, alt in embeds if not alt]
    used = {name for _, name, _ in embeds}
    found += [f'{path.name} is embedded by no page' for path in sorted(directory.glob(f'*{EXPORT}'))
              if path.name not in used]
    return found


def _look(style: 'str') -> 'dict[str, Optional[str]]':
    """The themed keys of a draw.io ``style``, as it renders: a default is filled in.

    A dash pattern counts only on a dashed cell, and only fixed, since draw.io otherwise
    scales it by the stroke width; an unfixed one reads as ``"<pattern> scaled"``.
    """
    keys = dict(token.partition('=')[::2] for token in style.split(';') if token)
    dash = None
    if keys.get('dashed') == '1':
        dash = keys.get('dashPattern', '3 3') + ('' if keys.get('fixDash') == '1' else ' scaled')
    look = {key: keys.get(key) for key in (*FONT, *EDGE, 'fillColor', 'endSize')}
    return {**look, 'strokeWidth': keys.get('strokeWidth', '1'), 'dashPattern': dash,
            'container': keys.get('container')}


def _off_theme(directory: 'pathlib.Path',
               overrides: 'dict[str, dict[str, dict[str, str]]]') -> 'list[str]':
    """Each cell of each ``.drawio`` styled off the theme, and each override naming no cell."""
    found = []
    for path in sorted(directory.glob(f'*{SOURCE}')):
        extra = dict(overrides.get(path.stem, {}))
        for cell in ET.parse(path).getroot().iter('mxCell'):
            look = _look(cell.get('style', ''))
            if cell.get('edge') == '1':
                kind = next((link for link, stroke in LINKS.items() if all(
                    look[key] == value for key, value in stroke.items() if key != 'endSize')), None)
                if kind is None:
                    found.append(f'{path.name}: {cell.get("id")} is no Mermaid link, at strokeWidth='
                                 f'{look["strokeWidth"]} and dashPattern={look["dashPattern"]}')
                    continue
                want = {**EDGE, **FONT, **LINKS[kind]}
            elif cell.get('vertex') == '1':
                want = {**(CLUSTER if look['container'] == '1' else NODE), **FONT,
                        **extra.pop(cell.get('id'), {})}
            else:
                continue
            found += [f'{path.name}: {cell.get("id")} has {key}={look[key]}, not {value}'
                      for key, value in want.items() if look[key] != value]
        found += [f'{path.name}: the override for {name} names no cell' for name in extra]
    return found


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


class DiagramExportTests(unittest.TestCase):
    """Each export was made from the ``.drawio`` committed beside it."""

    def test_every_export_carries_its_source(self) -> 'None':
        self.assertEqual(_stale(DIAGRAMS), [])

    def test_a_stale_export_is_named(self) -> 'None':
        """An edited source, a missing or compressed copy and a compressed source each fail."""
        page = ('<mxfile><diagram id="p"><mxGraphModel><root><mxCell id="0"/>'
                '<mxCell id="a" value="{}" vertex="1" parent="0"/></root></mxGraphModel></diagram></mxfile>')
        compressed = '<mxfile><diagram id="p">7ZRNb4MwDIZ/jY+TCKFbe1wZ3S6Teuh5CsQFpICjEArbr18YoS3Kpm3SduAk</diagram></mxfile>'
        with tempfile.TemporaryDirectory() as scratch:
            directory = pathlib.Path(scratch)

            def pair(name: 'str', source: 'str', content: 'Optional[str]') -> 'None':
                (directory / f'{name}{SOURCE}').write_text(source, encoding='utf-8')
                svg = ET.Element('svg', {} if content is None else {'content': content})
                ET.ElementTree(svg).write(directory / f'{name}{EXPORT}', encoding='unicode')

            pair('fresh', page.format('label'), page.format('label'))
            self.assertEqual(_stale(directory), [])
            pair('edited', page.format('new label'), page.format('label'))
            pair('bare', page.format('label'), None)
            pair('packed', page.format('label'), compressed)
            pair('zipped', compressed, compressed)
            self.assertEqual([fault.split(':', 1)[0] for fault in _stale(directory)],
                             ['bare.svg', 'edited.svg', 'packed.svg', 'zipped.drawio'])


class DiagramEmbedTests(unittest.TestCase):
    """Each page's image of a diagram says what it shows, and no export is orphaned."""

    def test_every_embed_names_an_export_with_alt_text(self) -> 'None':
        self.assertEqual(_embed_faults(DOCS, DIAGRAMS), [])

    def test_the_embeds_are_read(self) -> 'None':
        """A diagram's directive under ``docs/source`` is found, or the check above guards nothing."""
        if any(DIAGRAMS.glob(f'*{EXPORT}')):
            self.assertTrue(_embeds(DOCS), 'no page embeds a diagram, so the alt check reads nothing')

    def test_a_faulty_embed_is_named(self) -> 'None':
        """A missing ``:alt:``, a missing export and an orphaned export each fail."""
        with tempfile.TemporaryDirectory() as scratch:
            docs = pathlib.Path(scratch)
            directory = docs / '_static' / 'diagrams'
            directory.mkdir(parents=True)
            for name in ('shown', 'bare', 'orphan'):
                (directory / f'{name}{EXPORT}').write_text('', encoding='utf-8')
            (docs / 'page.rst').write_text(
                'Text.\n\n'
                '.. image:: /_static/diagrams/shown.svg\n   :alt: what it shows,\n      over two lines\n\n'
                '.. figure:: /_static/diagrams/bare.svg\n   :align: center\n\n'
                '   A caption is not alt text.\n\n'
                '.. image:: /_static/diagrams/gone.svg\n   :alt: an export never made\n', encoding='utf-8')
            self.assertEqual(_embeds(docs)[0], ('page.rst:3', 'shown.svg', 'what it shows, over two lines'))
            self.assertEqual(_embed_faults(docs, directory), [
                'page.rst:12: gone.svg is not an export in diagrams/',
                'page.rst:7: bare.svg has no :alt: text saying what it shows',
                'orphan.svg is embedded by no page',
            ])


class DiagramThemeTests(unittest.TestCase):
    """Each draw.io diagram takes the docs' Mermaid theme, so the two kinds look alike."""

    def test_every_cell_is_in_the_theme(self) -> 'None':
        self.assertEqual(_off_theme(DIAGRAMS, OVERRIDES), [])

    def test_an_off_theme_cell_is_named(self) -> 'None':
        """A changed colour, a missing font, an unknown link and a stale override each fail."""
        font = 'fontFamily=Trebuchet MS,Verdana,Arial,sans-serif;fontSize=16;fontColor=#333333;'
        node = f'rounded=0;fillColor=#ECECFF;strokeColor=#9370DB;{font}'
        link = f'strokeColor=#333333;labelBackgroundColor=#E8E8E8;endArrow=block;endFill=1;{font}'
        cells = {
            'node': node,
            'box': f'container=1;fillColor=#FFFFDE;strokeColor=#AAAA33;{font}',
            'plain': f'{link}endSize=7;',
            'thick': f'{link}strokeWidth=3.5;endSize=2;',
            'dotted': f'{link}dashed=1;dashPattern=2 2;fixDash=1;endSize=7;',
            'gate': f'{node}dashed=1;dashPattern=6 3;fixDash=1;strokeWidth=2;',
            'pink': node.replace('#ECECFF', '#FFC0CB'),
            'helvetica': 'fillColor=#ECECFF;strokeColor=#9370DB;fontSize=16;fontColor=#333333;',
            'wide': f'{link}strokeWidth=2.5;endSize=7;',
            'scaled': f'{node}dashed=1;dashPattern=6 3;strokeWidth=2;',
        }
        body = ''.join(
            f'<mxCell id="{name}" style="{style}" {"edge" if "endArrow" in style else "vertex"}="1"/>'
            for name, style in cells.items())
        with tempfile.TemporaryDirectory() as scratch:
            directory = pathlib.Path(scratch)
            (directory / f'page{SOURCE}').write_text(
                f'<mxfile><diagram><mxGraphModel><root>{body}</root></mxGraphModel></diagram></mxfile>',
                encoding='utf-8')
            self.assertEqual(_off_theme(directory, {'page': {'gate': GATE, 'scaled': GATE}}), [
                'page.drawio: pink has fillColor=#FFC0CB, not #ECECFF',
                'page.drawio: helvetica has fontFamily=None, not Trebuchet MS,Verdana,Arial,sans-serif',
                'page.drawio: wide is no Mermaid link, at strokeWidth=2.5 and dashPattern=None',
                'page.drawio: scaled has dashPattern=6 3 scaled, not 6 3',
            ])
            self.assertEqual(_off_theme(directory, {'page': {'gate': GATE, 'scaled': GATE, 'gone': OFF}})[-1],
                             'page.drawio: the override for gone names no cell')


if __name__ == '__main__':
    unittest.main()
