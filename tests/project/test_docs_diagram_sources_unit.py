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
  overrides its Mermaid source carried. Each diagram ships a light export and a
  ``<name>-dark`` twin in Mermaid's dark theme, which only recolours the light
  ``.drawio``, and each page shows the two as furo's ``only-light`` and ``only-dark``
  pair. The drawn body of each export, beside its ``content`` copy, paints only in its
  palette and fades only the strokes its source fades, and the dark body only recolours
  the light one.

The checks read the docs tree and import nothing from pcapkit.

"""

from __future__ import annotations

import collections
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
DIRECTIVE = re.compile(r'^(?P<indent> *)\.\. (?P<kind>image|figure):: (?P<target>\S+)\s*$')
#: One option of a directive, as ``:name: body``.
OPTION = re.compile(r'^:(?P<name>[\w-]+):\s*(?P<body>.*)$')

#: How to re-export a diagram so it passes, named in each failure.
REEXPORT = ('export it again from its .drawio with the diagram included and uncompressed '
            '(draw.io: --embed-diagram --uncompressed)')

#: The suffix of a dark export's name: ``<name>-dark.svg`` beside ``<name>.svg``.
DARK = '-dark'

# The docs render Mermaid 12.4.1 with the classic look, in its default theme under furo's
# light mode, as conf.py sets none, and in its dark theme under furo's dark mode, as
# sphinxcontrib-mermaid's mermaid_dark_theme defaults to it. Each value below is the
# computed style of a rendered flowchart, in the light and then the dark theme.
#: Every label: ``"trebuchet ms",verdana,arial,sans-serif`` at 16px.
FONT = {'fontFamily': 'Trebuchet MS,Verdana,Arial,sans-serif', 'fontSize': '16'}
#: A node (``.node rect``, ``.node polygon``) and a subgraph (``.cluster rect``), 1px.
SHAPE = {'strokeWidth': '1', 'dashPattern': None}
#: A link's arrowhead (``flowchart-v2-pointEnd``), filled in the link's colour.
ARROW = {'endArrow': 'block', 'endFill': '1'}
#: The colours of a node, a subgraph and its title, and a link and its label
#: (``.flowchart-link``, ``.edgeLabel``). The dark theme's subgraph border is white at
#: a quarter opacity.
PALETTES = {
    '': {
        'node': {'fillColor': '#ECECFF', 'strokeColor': '#9370DB', 'strokeOpacity': None,
                 'fontColor': '#333333'},
        'cluster': {'fillColor': '#FFFFDE', 'strokeColor': '#AAAA33', 'strokeOpacity': None,
                    'fontColor': '#333333'},
        'edge': {'strokeColor': '#333333', 'strokeOpacity': None, 'labelBackgroundColor': '#E8E8E8',
                 'fontColor': '#333333'},
    },
    DARK: {
        'node': {'fillColor': '#1F2020', 'strokeColor': '#CCCCCC', 'strokeOpacity': None,
                 'fontColor': '#CCCCCC'},
        'cluster': {'fillColor': '#474949', 'strokeColor': '#FFFFFF', 'strokeOpacity': '25',
                    'fontColor': '#F9FFFE'},
        'edge': {'strokeColor': '#D3D3D3', 'strokeOpacity': None, 'labelBackgroundColor': '#585858',
                 'fontColor': '#CCCCCC'},
    },
}
#: The style keys a palette sets, which alone may differ between a diagram's two exports.
COLOURS = frozenset(key for palette in PALETTES.values() for role in palette.values() for key in role)
#: The SVG properties an export paints a colour with, as an attribute or inside a ``style``,
#: and the one it writes a palette's ``strokeOpacity`` as.
PAINTS = frozenset(('fill', 'stroke', 'color', 'background-color', 'stop-color'))
OPACITY = 'stroke-opacity'
#: Each light colour and the dark one that replaces it in the same role; ``none`` paints nothing.
SWAPS = frozenset({('none', 'none')} | {
    (role[key], PALETTES[DARK][name][key]) for name, role in PALETTES[''].items()
    for key in role if key != 'strokeOpacity' and role[key] is not None})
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


def _directives(docs: 'pathlib.Path') -> 'list[tuple[str, str, str, dict[str, str]]]':
    """Each page's image or figure of a diagram, in page order.

    Each is its ``path:line``, ``image`` or ``figure``, the file it names and its options,
    a continued option's lines joined.
    """
    found = []
    for path in sorted(docs.rglob('*.rst')):
        lines = path.read_text(encoding='utf-8').splitlines()
        for index, line in enumerate(lines):
            match = DIRECTIVE.match(line)
            if match is None or not match['target'].startswith('/_static/diagrams/'):
                continue
            indent = len(match['indent'])
            option = None  # type: Optional[str]
            options = {}  # type: dict[str, list[str]]
            for text in lines[index + 1:]:
                if not text.strip() or len(text) - len(text.lstrip()) <= indent:
                    break
                field = OPTION.match(text.strip())
                if field is not None:
                    option = field['name']
                if option is not None:
                    options.setdefault(option, []).append(field['body'] if field is not None else text.strip())
            found.append((f'{path.relative_to(docs)}:{index + 1}', match['kind'],
                          match['target'][len('/_static/diagrams/'):],
                          {name: ' '.join(body).strip() for name, body in options.items()}))
    return found


def _embeds(docs: 'pathlib.Path') -> 'list[tuple[str, str, str]]':
    """Each page's image of a diagram: its ``path:line``, the file it names and its ``:alt:`` text."""
    return [(where, name, options.get('alt', '')) for where, _, name, options in _directives(docs)]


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
    keys = _style(style)
    dash = None
    if keys.get('dashed') == '1':
        dash = keys.get('dashPattern', '3 3') + ('' if keys.get('fixDash') == '1' else ' scaled')
    look = {key: keys.get(key) for key in (*FONT, *ARROW, *COLOURS, 'endSize')}
    return {**look, 'strokeWidth': keys.get('strokeWidth', '1'), 'dashPattern': dash,
            'container': keys.get('container')}


def _style(style: 'str') -> 'dict[str, str]':
    """A draw.io ``style`` as its keys and values; a bare shape name maps to ``''``."""
    return dict(token.partition('=')[::2] for token in style.split(';') if token)


def _palette(path: 'pathlib.Path') -> 'tuple[str, dict[str, dict[str, Optional[str]]]]':
    """The light diagram a file belongs to, and the palette its name puts it in."""
    if path.stem.endswith(DARK):
        return path.stem[:-len(DARK)], PALETTES[DARK]
    return path.stem, PALETTES['']


def _off_theme(directory: 'pathlib.Path',
               overrides: 'dict[str, dict[str, dict[str, str]]]') -> 'list[str]':
    """Each cell of each ``.drawio`` styled off its palette, and each override naming no cell.

    A ``<name>-dark.drawio`` takes the dark palette and any other the light one; both take
    the overrides listed for ``<name>``.
    """
    found = []
    for path in sorted(directory.glob(f'*{SOURCE}')):
        name, palette = _palette(path)
        extra = dict(overrides.get(name, {}))
        for cell in ET.parse(path).getroot().iter('mxCell'):
            look = _look(cell.get('style', ''))
            if cell.get('edge') == '1':
                kind = next((link for link, stroke in LINKS.items() if all(
                    look[key] == value for key, value in stroke.items() if key != 'endSize')), None)
                if kind is None:
                    found.append(f'{path.name}: {cell.get("id")} is no Mermaid link, at strokeWidth='
                                 f'{look["strokeWidth"]} and dashPattern={look["dashPattern"]}')
                    continue
                want = {**palette['edge'], **ARROW, **FONT, **LINKS[kind]}
            elif cell.get('vertex') == '1':
                role = 'cluster' if look['container'] == '1' else 'node'
                want = {**palette[role], **SHAPE, **FONT, **extra.pop(cell.get('id'), {})}
            else:
                continue
            found += [f'{path.name}: {cell.get("id")} has {key}={look[key]}, not {value}'
                      for key, value in want.items() if look[key] != value]
        found += [f'{path.name}: the override for {cell} names no cell' for cell in extra]
    return found


def _twinless(directory: 'pathlib.Path') -> 'list[str]':
    """Each light export in ``directory`` without its dark twin, and each dark one without its light."""
    exports = {path.stem for path in directory.glob(f'*{EXPORT}')} if directory.is_dir() else set()
    found = [f'{name}{EXPORT} has no dark twin {name}{DARK}{EXPORT}'
             for name in sorted(exports) if not name.endswith(DARK) and f'{name}{DARK}' not in exports]
    found += [f'{name}{EXPORT} has no light export {name[:-len(DARK)]}{EXPORT}'
              for name in sorted(exports) if name.endswith(DARK) and name[:-len(DARK)] not in exports]
    return found


def _drift(directory: 'pathlib.Path') -> 'list[str]':
    """Each cell of a ``<name>-dark.drawio`` that differs from ``<name>.drawio`` beyond its colours.

    Ids, values, geometry and every style key but a palette's must match, so the light file
    is the one source of the diagram and the dark one only recolours it.
    """

    def canon(element: 'ET.Element') -> 'tuple':
        attrib = dict(element.attrib)
        if 'style' in attrib:
            attrib['style'] = repr(sorted(item for item in _style(attrib['style']).items() if item[0] not in COLOURS))
        return element.tag, tuple(sorted(attrib.items())), tuple(canon(child) for child in element)

    def cells(path: 'pathlib.Path') -> 'dict[str, tuple]':
        return {str(cell.get('id')): canon(cell) for cell in ET.parse(path).getroot().iter('mxCell')}

    found = []
    for dark in sorted(directory.glob(f'*{DARK}{SOURCE}')):
        light = dark.with_name(dark.name[:-len(DARK + SOURCE)] + SOURCE)
        if not light.is_file():
            continue
        ours, theirs = cells(dark), cells(light)
        found += [f'{dark.name}: {cell} differs from {light.name} beyond its colours'
                  for cell in sorted(ours.keys() | theirs.keys()) if ours.get(cell) != theirs.get(cell)]
    return found


def _colour(value: 'str') -> 'str':
    """A colour as a palette writes it: ``#333`` is ``#333333``, in upper case."""
    value = value.strip()
    if re.fullmatch(r'#[0-9a-fA-F]{3}', value):
        value = '#' + ''.join(digit * 2 for digit in value[1:])
    return value.upper() if value.startswith('#') else value.lower()


def _paints(element: 'ET.Element') -> 'list[tuple[str, str]]':
    """Each colour and opacity an element of an export's drawn body sets, in document order.

    Both its attributes and its ``style`` declarations count; the ``content`` copy of the
    diagram is no paint.
    """
    found = [(key, value.strip()) for key, value in element.attrib.items() if key in PAINTS or key == OPACITY]
    for declaration in element.get('style', '').split(';'):
        name, _, value = declaration.partition(':')
        name = name.strip().lower()
        if name in PAINTS or name == OPACITY:
            found.append((name, value.strip()))
    return found


def _off_palette(directory: 'pathlib.Path') -> 'list[str]':
    """Each colour or opacity an export's drawn body paints with off its palette.

    A ``<name>-dark.svg`` takes the dark palette and any other the light one, as its
    ``.drawio`` does.
    """
    found = []
    for path in sorted(directory.glob(f'*{EXPORT}')):
        palette = _palette(path)[1]
        colours = {'none'} | {_colour(value) for role in palette.values()
                              for key, value in role.items() if key != 'strokeOpacity' and value is not None}
        opacities = {f'{int(role["strokeOpacity"]) / 100:g}' for role in palette.values() if role['strokeOpacity']}
        off = {(key, value) for element in ET.parse(path).getroot().iter() for key, value in _paints(element)
               if (value not in opacities if key == OPACITY else _colour(value) not in colours)}
        variant = 'dark' if path.stem.endswith(DARK) else 'light'
        found += [f'{path.name}: paints {key}={value}, off the {variant} palette' for key, value in sorted(off)]
    return found


def _level(value: 'str', scale: 'int' = 1) -> 'str':
    """An opacity as SVG writes it, ``0.25`` for ``.25`` or for draw.io's ``25`` at a scale of 100.

    A value that is no number is kept as it is.
    """
    try:
        return f'{float(value) / scale:g}'
    except ValueError:
        return value


def _faded(directory: 'pathlib.Path') -> 'list[str]':
    """Each export whose drawn body fades a shape's stroke other than as its ``.drawio`` does.

    The body carries ``stroke-opacity``, as an attribute or inside a ``style``, once for
    each cell of its source at the matching ``strokeOpacity``, so a light export carries
    none.
    """
    found = []
    for path in sorted(directory.glob(f'*{EXPORT}')):
        source = path.with_suffix(SOURCE)
        if not source.is_file():
            continue
        cells = ET.parse(source).getroot().iter('mxCell')
        levels = (_style(cell.get('style', '')).get('strokeOpacity') for cell in cells)
        wanted = collections.Counter(_level(level, 100) for level in levels if level is not None)
        painted = collections.Counter(_level(value) for element in ET.parse(path).getroot().iter()
                                      for key, value in _paints(element) if key == OPACITY)
        found += [f'{path.name}: paints {OPACITY}={value} on {painted[value]} shape(s), not the '
                  f'{wanted[value]} its {source.name} sets' for value in sorted(wanted | painted)
                  if wanted[value] != painted[value]]
    return found


def _redrawn(directory: 'pathlib.Path') -> 'list[str]':
    """Each ``<name>-dark.svg`` whose drawn body differs from ``<name>.svg`` beyond its colours.

    Every element, attribute and text must match once each colour is masked and the
    opacity dropped, and each dark colour must replace the light one in its palette role,
    so the dark export is the light one recoloured, as its ``.drawio`` is.
    """

    def body(path: 'pathlib.Path') -> 'list[tuple[tuple, list[str]]]':
        drawn = []

        def walk(element: 'ET.Element', depth: 'int') -> 'None':
            attrib = {key: '*' if key in PAINTS else value for key, value in element.attrib.items()
                      if key not in ('content', OPACITY)}
            if 'style' in attrib:
                kept = []
                for declaration in attrib['style'].split(';'):
                    name = declaration.partition(':')[0].strip().lower()
                    if name != OPACITY:
                        kept.append(f'{name}:*' if name in PAINTS else declaration)
                attrib['style'] = ';'.join(kept)
            colours = [_colour(value) for key, value in _paints(element) if key != OPACITY]
            drawn.append(((depth, element.tag, tuple(sorted(attrib.items())), element.text, element.tail), colours))
            for child in element:
                walk(child, depth + 1)

        walk(ET.parse(path).getroot(), 0)
        return drawn

    found = []
    for dark in sorted(directory.glob(f'*{DARK}{EXPORT}')):
        light = dark.with_name(dark.name[:-len(DARK + EXPORT)] + EXPORT)
        if not light.is_file():
            continue
        ours, theirs = body(dark), body(light)
        index = next((index for index, (mine, its) in enumerate(zip(ours, theirs)) if mine[0] != its[0]),
                     None if len(ours) == len(theirs) else min(len(ours), len(theirs)))
        if index is not None:
            tag = (ours if index < len(ours) else theirs)[index][0][1].rpartition('}')[2]
            found.append(f'{dark.name}: element {index} (<{tag}>) differs from {light.name} beyond its colours')
            continue
        swaps = {(its, mine) for (_, mine_colours), (_, its_colours) in zip(ours, theirs)
                 for mine, its in zip(mine_colours, its_colours)}
        found += [f'{dark.name}: paints {mine} where {light.name} paints {its}, in no palette role'
                  for its, mine in sorted(swaps - SWAPS)]
    return found


def _unpaired_embeds(docs: 'pathlib.Path') -> 'list[str]':
    """Each image of a diagram not shown as a light and dark pair.

    A light export is an ``only-light`` image, followed by its dark twin as an ``only-dark``
    one with the same ``:alt:``. A figure carries the class as ``:figclass:``, so its whole
    figure hides and only one caption is ever shown.
    """
    directives = _directives(docs)
    found = []
    for index, (where, kind, name, options) in enumerate(directives):
        stem = name[:-len(EXPORT)]
        option = 'figclass' if kind == 'figure' else 'class'
        mode = 'only-dark' if stem.endswith(DARK) else 'only-light'
        if mode not in options.get(option, '').split():
            found.append(f'{where}: {name} has no :{option}: {mode}')
        page = where.rsplit(':', 1)[0]
        if stem.endswith(DARK):
            last = directives[index - 1] if index else None
            if last is None or last[0].rsplit(':', 1)[0] != page or last[2] != stem[:-len(DARK)] + EXPORT:
                found.append(f'{where}: {name} follows no {stem[:-len(DARK)]}{EXPORT}')
            continue
        twin = directives[index + 1] if index + 1 < len(directives) else None
        if (twin is None or twin[0].rsplit(':', 1)[0] != page or twin[1] != kind
                or twin[2] != f'{stem}{DARK}{EXPORT}' or twin[3].get('alt') != options.get('alt')):
            found.append(f'{where}: {name} is not followed by its dark twin, the {kind} '
                         f'{stem}{DARK}{EXPORT} with the same :alt:')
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

    def test_a_dark_cell_takes_the_dark_palette(self) -> 'None':
        """A dark file passes on the dark palette and fails on a light colour or a lost opacity."""
        font = 'fontFamily=Trebuchet MS,Verdana,Arial,sans-serif;fontSize=16;'
        node = f'fillColor=#1F2020;strokeColor=#CCCCCC;fontColor=#CCCCCC;{font}'
        cells = {
            'node': node,
            'box': f'container=1;fillColor=#474949;strokeColor=#FFFFFF;strokeOpacity=25;fontColor=#F9FFFE;{font}',
            'link': f'strokeColor=#D3D3D3;labelBackgroundColor=#585858;fontColor=#CCCCCC;endArrow=block;'
                    f'endFill=1;endSize=7;{font}',
            'trigger': f'{node}dashed=1;dashPattern=2 2;fixDash=1;'.replace('#1F2020', 'none'),
            'light': node.replace('#1F2020', '#ECECFF'),
            'opaque': f'container=1;fillColor=#474949;strokeColor=#FFFFFF;fontColor=#F9FFFE;{font}',
        }
        body = ''.join(
            f'<mxCell id="{name}" style="{style}" {"edge" if "endArrow" in style else "vertex"}="1"/>'
            for name, style in cells.items())
        with tempfile.TemporaryDirectory() as scratch:
            directory = pathlib.Path(scratch)
            (directory / f'page{DARK}{SOURCE}').write_text(
                f'<mxfile><diagram><mxGraphModel><root>{body}</root></mxGraphModel></diagram></mxfile>',
                encoding='utf-8')
            self.assertEqual(_off_theme(directory, {'page': {'trigger': TRIGGER}}), [
                'page-dark.drawio: light has fillColor=#ECECFF, not #1F2020',
                'page-dark.drawio: opaque has strokeOpacity=None, not 25',
            ])

    def test_every_light_export_has_a_dark_twin(self) -> 'None':
        self.assertEqual(_twinless(DIAGRAMS), [])

    def test_a_missing_twin_is_named(self) -> 'None':
        """A light export without its dark twin and a dark one without its light each fail."""
        with tempfile.TemporaryDirectory() as scratch:
            directory = pathlib.Path(scratch)
            self.assertEqual(_twinless(directory / 'absent'), [])
            for name in ('both', f'both{DARK}', 'light', f'orphan{DARK}'):
                (directory / f'{name}{EXPORT}').write_text('', encoding='utf-8')
            self.assertEqual(_twinless(directory), ['light.svg has no dark twin light-dark.svg',
                                                    'orphan-dark.svg has no light export orphan.svg'])

    def test_every_dark_twin_only_recolours_its_light_diagram(self) -> 'None':
        self.assertEqual(_drift(DIAGRAMS), [])

    def test_a_drifted_twin_is_named(self) -> 'None':
        """A moved cell, a changed label, a changed style key and a missing cell each fail."""

        def page(cells: 'str') -> 'str':
            return f'<mxfile><diagram><mxGraphModel><root>{cells}</root></mxGraphModel></diagram></mxfile>'

        def cell(name: 'str', style: 'str', value: 'str' = 'label', x: 'str' = '0') -> 'str':
            return (f'<mxCell id="{name}" value="{value}" style="{style}" vertex="1">'
                    f'<mxGeometry x="{x}" y="0" width="80" height="40" as="geometry"/></mxCell>')

        light, dark = 'rounded=0;fillColor=#ECECFF;fontColor=#333333;', 'rounded=0;fillColor=#1F2020;fontColor=#CCCCCC;'
        with tempfile.TemporaryDirectory() as scratch:
            directory = pathlib.Path(scratch)
            (directory / f'page{SOURCE}').write_text(page(''.join(
                cell(name, light) for name in ('same', 'moved', 'relabelled', 'reshaped', 'dropped'))),
                encoding='utf-8')
            (directory / f'page{DARK}{SOURCE}').write_text(page(
                cell('same', dark) + cell('moved', dark, x='10') + cell('relabelled', dark, value='other')
                + cell('reshaped', dark.replace('rounded=0', 'rounded=1'))), encoding='utf-8')
            (directory / f'lone{DARK}{SOURCE}').write_text(page(cell('a', dark)), encoding='utf-8')
            self.assertEqual(_drift(directory), [
                'page-dark.drawio: dropped differs from page.drawio beyond its colours',
                'page-dark.drawio: moved differs from page.drawio beyond its colours',
                'page-dark.drawio: relabelled differs from page.drawio beyond its colours',
                'page-dark.drawio: reshaped differs from page.drawio beyond its colours',
            ])

    def test_every_export_body_paints_in_its_palette(self) -> 'None':
        self.assertEqual(_off_palette(DIAGRAMS), [])

    def test_an_off_palette_body_is_named(self) -> 'None':
        """An off colour in an attribute or a style, a light colour in a dark body and a stray opacity each fail.

        The ``content`` copy is no paint, and a short or lower-case hex colour matches.
        """
        content = '&lt;mxfile fillColor=#123456/&gt;'
        with tempfile.TemporaryDirectory() as scratch:
            directory = pathlib.Path(scratch)
            (directory / f'page{EXPORT}').write_text(
                f'<svg xmlns="http://www.w3.org/2000/svg" content="{content}">'
                '<rect fill="#ececff" stroke="#9370DB" style="fill:#ECECFF;stroke:#9370db"/>'
                '<path fill="none" stroke="#333" stroke-opacity="0.25"/>'
                '<div style="color: #333333; background-color: #E8E8E8"/><stop stop-color="#FFC0CB"/></svg>',
                encoding='utf-8')
            (directory / f'page{DARK}{EXPORT}').write_text(
                f'<svg xmlns="http://www.w3.org/2000/svg" content="{content}">'
                '<rect fill="#1f2020" stroke="#ccc" style="fill:#ECECFF"/>'
                '<rect fill="#474949" stroke="#fff" stroke-opacity="0.25" style="color:#F9FFFE"/></svg>',
                encoding='utf-8')
            self.assertEqual(_off_palette(directory), [
                'page-dark.svg: paints fill=#ECECFF, off the dark palette',
                'page.svg: paints stop-color=#FFC0CB, off the light palette',
                'page.svg: paints stroke-opacity=0.25, off the light palette',
            ])

    def test_every_export_body_fades_what_its_source_fades(self) -> 'None':
        self.assertEqual(_faded(DIAGRAMS), [])

    def test_a_lost_or_stray_opacity_is_named(self) -> 'None':
        """A dark body missing its source's opacity and a light body carrying one each fail.

        An opacity in a ``style`` counts as one in an attribute, and an export without its
        source is left to the pairing check.
        """
        model = '<mxfile><diagram><mxGraphModel><root>{}</root></mxGraphModel></diagram></mxfile>'
        faded = '<mxCell id="box" style="container=1;strokeColor=#FFFFFF;strokeOpacity=25;" vertex="1"/>'
        plain = '<mxCell id="box" style="container=1;strokeColor=#AAAA33;" vertex="1"/>'
        svg = '<svg xmlns="http://www.w3.org/2000/svg" content="copy"><rect stroke="#fff"{}/></svg>'
        cases = {
            f'kept{DARK}': (faded, ' stroke-opacity="0.25"'),
            f'styled{DARK}': (faded, ' style="stroke:#fff;stroke-opacity:.25"'),
            f'stripped{DARK}': (faded, ''),
            'added': (plain, ' stroke-opacity="0.25"'),
            'plain': (plain, ''),
        }
        with tempfile.TemporaryDirectory() as scratch:
            directory = pathlib.Path(scratch)
            for name, (cell, opacity) in cases.items():
                (directory / f'{name}{SOURCE}').write_text(model.format(cell), encoding='utf-8')
                (directory / f'{name}{EXPORT}').write_text(svg.format(opacity), encoding='utf-8')
            (directory / f'lone{EXPORT}').write_text(svg.format(' stroke-opacity="0.25"'), encoding='utf-8')
            self.assertEqual(_faded(directory), [
                'added.svg: paints stroke-opacity=0.25 on 1 shape(s), not the 0 its added.drawio sets',
                'stripped-dark.svg: paints stroke-opacity=0.25 on 0 shape(s), not the 1 its stripped-dark.drawio sets',
            ])

    def test_every_dark_body_only_recolours_its_light_body(self) -> 'None':
        self.assertEqual(_redrawn(DIAGRAMS), [])

    def test_a_redrawn_body_is_named(self) -> 'None':
        """A moved shape, a changed label, a colour from another role and a dropped element each fail."""

        def svg(fill: 'str', stroke: 'str', text: 'str', x: 'str' = '0', extra: 'str' = '<g/>',
                opacity: 'str' = '') -> 'str':
            return (f'<svg xmlns="http://www.w3.org/2000/svg" content="copy {fill}"><g>'
                    f'<rect x="{x}" width="80" fill="{fill}" stroke="{stroke}"{opacity}/>'
                    f'<div style="color:{text};display:flex">label</div>{extra}</g></svg>')

        light = svg('#ECECFF', '#9370DB', '#333333')
        cases = {
            'same': svg('#1f2020', '#ccc', '#CCCCCC', opacity=' stroke-opacity="0.25"'),
            'moved': svg('#1F2020', '#CCCCCC', '#CCCCCC', x='10'),
            'relabelled': svg('#1F2020', '#CCCCCC', '#CCCCCC').replace('label<', 'other<'),
            'swapped': svg('#474949', '#CCCCCC', '#CCCCCC'),
            'dropped': svg('#1F2020', '#CCCCCC', '#CCCCCC', extra=''),
        }
        with tempfile.TemporaryDirectory() as scratch:
            directory = pathlib.Path(scratch)
            for name, dark in cases.items():
                (directory / f'{name}{EXPORT}').write_text(light, encoding='utf-8')
                (directory / f'{name}{DARK}{EXPORT}').write_text(dark, encoding='utf-8')
            (directory / f'lone{DARK}{EXPORT}').write_text(light, encoding='utf-8')
            self.assertEqual(_redrawn(directory), [
                'dropped-dark.svg: element 4 (<g>) differs from dropped.svg beyond its colours',
                'moved-dark.svg: element 2 (<rect>) differs from moved.svg beyond its colours',
                'relabelled-dark.svg: element 3 (<div>) differs from relabelled.svg beyond its colours',
                'swapped-dark.svg: paints #474949 where swapped.svg paints #ECECFF, in no palette role',
            ])

    def test_every_embed_is_a_light_and_dark_pair(self) -> 'None':
        self.assertEqual(_unpaired_embeds(DOCS), [])

    def test_an_unpaired_embed_is_named(self) -> 'None':
        """A missing class, a missing or mismatched twin, a figure's class and a lone dark image each fail."""

        def image(name: 'str', option: 'str', alt: 'str' = 'what it shows', kind: 'str' = 'image') -> 'str':
            return f'.. {kind}:: /_static/diagrams/{name}.svg\n   :alt: {alt}\n   {option}\n\n'

        with tempfile.TemporaryDirectory() as scratch:
            docs = pathlib.Path(scratch)
            (docs / 'page.rst').write_text(
                image('good', ':class: only-light') + image(f'good{DARK}', ':class: only-dark')
                + image('bare', ':align: center') + image(f'bare{DARK}', ':class: only-dark')
                + image('other', ':class: only-light') + image(f'other{DARK}', ':class: only-dark', alt='else')
                + image('fig', ':class: only-light', kind='figure')
                + image(f'fig{DARK}', ':figclass: only-dark', kind='figure')
                + image(f'lone{DARK}', ':class: only-dark'), encoding='utf-8')
            self.assertEqual(_unpaired_embeds(docs), [
                'page.rst:9: bare.svg has no :class: only-light',
                'page.rst:17: other.svg is not followed by its dark twin, the image other-dark.svg '
                'with the same :alt:',
                'page.rst:25: fig.svg has no :figclass: only-light',
                'page.rst:33: lone-dark.svg follows no lone.svg',
            ])


if __name__ == '__main__':
    unittest.main()
