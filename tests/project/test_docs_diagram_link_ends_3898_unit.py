# -*- coding: utf-8 -*-
"""Pins that every draw.io link fixes both its ends to connection points on its shapes.

The *Diagrams* section of :file:`docs/source/contributing/conventions/documentation.rst`
rules that each link in a :file:`docs/source/_static/diagrams/*.drawio` source names the
point it leaves its source shape at, with ``exitX`` and ``exitY``, and the point it enters
its target shape at, with ``entryX`` and ``entryY``, so that a re-layout cannot reroute it
(JarryShaw/DictDumper@de82cf5, #3898). A link leaving either end to draw.io's router, or
with no shape at that end to fix it to, fails. Light and dark sources are read alike.

The checks read the docs tree and import nothing from pcapkit.

"""

from __future__ import annotations

import pathlib
import tempfile
import unittest
import xml.etree.ElementTree as ET

#: Test tier (#1958): reads the docs tree, and imports nothing.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]

#: The directory holding each draw.io diagram's source beside its export.
DIAGRAMS = ROOT / 'docs' / 'source' / '_static' / 'diagrams'

#: Each end of a link: the prefix of the style keys fixing its point, and the attribute naming its shape.
ENDS = {'exit': 'source', 'entry': 'target'}


def _style(style: 'str') -> 'dict[str, str]':
    """A draw.io ``style`` as its keys and values; a bare shape name maps to ``''``."""
    return dict(token.partition('=')[::2] for token in style.split(';') if token)


def _links(directory: 'pathlib.Path') -> 'int':
    """How many links the ``.drawio`` sources in ``directory`` hold."""
    return sum(cell.get('edge') == '1' for path in directory.glob('*.drawio')
               for cell in ET.parse(path).getroot().iter('mxCell'))


def _loose(directory: 'pathlib.Path') -> 'list[str]':
    """Each end of a link in a ``.drawio`` in ``directory`` that is not fixed to a point on a shape."""
    found = []
    for path in sorted(directory.glob('*.drawio')):
        cells = list(ET.parse(path).getroot().iter('mxCell'))
        shapes = {cell.get('id') for cell in cells if cell.get('vertex') == '1'}
        for cell in cells:
            if cell.get('edge') != '1':
                continue
            keys = _style(cell.get('style', ''))
            for side, terminal in ENDS.items():
                if cell.get(terminal) not in shapes:
                    found.append(f'{path.name}: {cell.get("id")} has no {terminal} shape to fix its {side} point on')
                elif f'{side}X' not in keys or f'{side}Y' not in keys:
                    found.append(f'{path.name}: {cell.get("id")} fixes no {side} point, with {side}X and {side}Y')
    return found


class DiagramLinkEndTests(unittest.TestCase):
    """Each draw.io link names the point it leaves its source at and the one it enters its target at."""

    def test_the_links_are_read(self) -> 'None':
        """A moved diagram directory or a renamed cell attribute would leave the check below passing vacuously."""
        self.assertGreater(_links(DIAGRAMS), 0, f'no draw.io link found under {DIAGRAMS}')

    def test_every_link_fixes_both_ends(self) -> 'None':
        self.assertEqual(_loose(DIAGRAMS), [],
                         'fix each end with exitX and exitY or entryX and entryY, then re-export the pair')

    def test_a_loose_link_is_named(self) -> 'None':
        """An end left to the router, an end missing one coordinate and an end on no shape each fail."""
        ends = 'exitX=0.5;exitY=1;exitDx=0;exitDy=0;entryX=0.5;entryY=0;entryDx=0;entryDy=0;'
        cells = {
            'fixed': ('a', 'b', f'edgeStyle=orthogonalEdgeStyle;{ends}'),
            'routed': ('a', 'b', 'edgeStyle=orthogonalEdgeStyle;'),
            'half': ('a', 'b', ends.replace('entryY=0;', '')),
            'dangling': ('a', 'gone', ends),
        }
        body = ('<mxCell id="0"/><mxCell id="1" parent="0"/>'
                '<mxCell id="a" vertex="1" parent="1"/><mxCell id="b" vertex="1" parent="1"/>'
                + ''.join(f'<mxCell id="{name}" edge="1" parent="1" source="{source}" target="{target}" '
                          f'style="{style}"/>' for name, (source, target, style) in cells.items()))
        page = f'<mxfile><diagram><mxGraphModel><root>{body}</root></mxGraphModel></diagram></mxfile>'
        with tempfile.TemporaryDirectory() as scratch:
            directory = pathlib.Path(scratch)
            self.assertEqual(_links(directory), 0)
            (directory / 'page.drawio').write_text(page, encoding='utf-8')
            dark = page.replace('style="edgeStyle=orthogonalEdgeStyle;"', f'style="{ends}"')
            (directory / 'page-dark.drawio').write_text(dark, encoding='utf-8')
            self.assertEqual(_links(directory), 8)
            self.assertEqual(_loose(directory), [
                'page-dark.drawio: half fixes no entry point, with entryX and entryY',
                'page-dark.drawio: dangling has no target shape to fix its entry point on',
                'page.drawio: routed fixes no exit point, with exitX and exitY',
                'page.drawio: routed fixes no entry point, with entryX and entryY',
                'page.drawio: half fixes no entry point, with entryX and entryY',
                'page.drawio: dangling has no target shape to fix its entry point on',
            ])


if __name__ == '__main__':
    unittest.main()
