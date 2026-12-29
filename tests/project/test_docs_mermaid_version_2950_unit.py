# -*- coding: utf-8 -*-
"""Pins the Mermaid release :file:`docs/source/conf.py` renders the diagrams with (#2950, #3722).

``sphinxcontrib-mermaid`` loads its own default release unless ``mermaid_version``
names one. From Mermaid 11.13 a flowchart label is plain text, so the flowcharts write
an underscore as it is, which an older release renders as emphasis; a state diagram's
label is Markdown and keeps its ``\\_``. Mermaid 12 lays out with ELK, in the neo look
and wrapping at 120 pixels, unless ``mermaid_init_config`` sets the layout, look and
wrapping the diagrams were drawn for.

Every flowchart, and every subgraph in one, runs top down (#3721): a subgraph setting
no direction of its own lays out sideways when nothing outside it links in.

"""

from __future__ import annotations

import re
import unittest

from tests.project.test_docs_ambiguous_xrefs_1775_unit import CONF
from tests.project.test_docs_intersphinx_timeout_3388_unit import assigned

#: Test tier (#1958): reads the repository's text.
__tier__ = 'LATEST'

DOCS = CONF.parent
#: The first Mermaid release that renders a flowchart label as plain text.
PLAIN_TEXT_LABELS = (11, 13)
#: The diagram types whose labels are plain text, so ``\_`` renders as written.
FLOWCHARTS = ('flowchart', 'graph')
#: What ``mermaid_init_config`` sets for each diagram type, beside the top-level keys.
PER_TYPE = {
    'flowchart': {'useMaxWidth': False, 'wrappingWidth': 200, 'minNodeWidth': 0},
    'state': {'useMaxWidth': False, 'wrappingWidth': 200, 'minNodeWidth': 0},
    'sequence': {'useMaxWidth': False},
}


def mermaid_blocks() -> 'list[tuple[str, str, list[tuple[int, str]]]]':
    """Every Mermaid directive under :file:`docs/source`: its ``path:line``, diagram type and numbered body."""
    blocks = []
    for path in sorted(DOCS.rglob('*.rst')):
        lines = path.read_text(encoding='utf-8').splitlines()
        for index, line in enumerate(lines):
            if line.strip() != '.. mermaid::':
                continue
            indent = len(line) - len(line.lstrip())
            body = []
            for number, text in enumerate(lines[index + 1:], index + 2):
                if text.strip() and len(text) - len(text.lstrip()) <= indent:
                    break
                body.append((number, text))
            content = [text.strip() for _, text in body if text.strip()]
            while content and re.match(r':[\w-]+:', content[0]):
                content.pop(0)
            if content[:1] == ['---']:
                content = content[content.index('---', 1) + 1:]
            kind = next(text for text in content if not text.startswith('%%')).split()[0]
            blocks.append((f'{path.relative_to(DOCS)}:{index + 1}', kind, body))
    return blocks


def sideways_flowcharts(blocks: 'list[tuple[str, str, list[tuple[int, str]]]]') -> 'list[str]':
    """Every ``path:line`` of a flowchart header or a subgraph ``direction`` that is not top down."""
    found = []
    for location, kind, body in blocks:
        if kind not in FLOWCHARTS:
            continue
        path = location.rsplit(':', 1)[0]
        header = True
        front = False
        for number, text in body:
            words = text.split()
            if not words or words[0].startswith('%%') or re.match(r':[\w-]+:', words[0]):
                continue
            if words == ['---']:
                front = not front
                continue
            if front:
                continue
            if header:
                header = False
                if words[1:2] not in (['TD'], ['TB']):
                    found.append(f'{path}:{number}: {text.strip()}')
            elif words[0] == 'direction' and words[1:] != ['TB']:
                found.append(f'{path}:{number}: {text.strip()}')
    return found


def escaped_flowchart_labels() -> 'list[str]':
    """Every ``path:line`` of a flowchart's body under :file:`docs/source` holding ``\\_``."""
    return [f'{location.rsplit(":", 1)[0]}:{number}'
            for location, kind, body in mermaid_blocks() if kind in FLOWCHARTS
            for number, text in body if '\\_' in text]


class MermaidVersionTests(unittest.TestCase):

    def test_the_release_renders_flowchart_labels_as_text(self) -> None:
        version = assigned('mermaid_version')
        self.assertIsInstance(version, str, 'conf.py sets no mermaid_version, so the plugin picks the release')
        match = re.fullmatch(r'(\d+)\.(\d+)\.\d+', version)
        if match is None:
            self.fail(f'mermaid_version = {version!r} names no single release')
        self.assertGreaterEqual((int(match[1]), int(match[2])), PLAIN_TEXT_LABELS,
                                f'Mermaid {version} reads a flowchart label as Markdown, so its '
                                f'underscores render as emphasis')

    def test_no_flowchart_label_escapes_an_underscore(self) -> None:
        kinds = {kind for _, kind, _ in mermaid_blocks()}
        self.assertTrue(kinds & set(FLOWCHARTS), 'docs/source has no flowchart, so this guards nothing')
        found = escaped_flowchart_labels()
        self.assertFalse(found, f'a flowchart label is plain text, so each \\_ renders with its '
                                f'backslash: {found}')

    def test_every_flowchart_runs_top_down(self) -> None:
        found = sideways_flowcharts(mermaid_blocks())
        self.assertFalse(found, f'a flowchart and each subgraph in it run TD or TB: {found}')

    def test_a_sideways_flowchart_is_named(self) -> None:
        body = [(2, '   ---'), (3, '   config:'), (4, '     flowchart:'), (5, '   ---'), (6, '   flowchart LR'),
                (7, '       subgraph a [A]'), (8, '           direction LR'), (9, '       end'),
                (10, '       subgraph b [B]'), (11, '           direction TB'), (12, '       end')]
        upright = [(2, '   %% a comment'), (3, '   flowchart TB'), (4, '       direction RL')]
        blocks = [('page.rst:1', 'flowchart', body), ('page.rst:20', 'flowchart', upright),
                  ('page.rst:30', 'stateDiagram-v2', [(31, '   stateDiagram-v2'), (32, '   direction LR')])]
        self.assertEqual(sideways_flowcharts(blocks), ['page.rst:6: flowchart LR', 'page.rst:8: direction LR',
                                                       'page.rst:4: direction RL'])

    def test_the_init_config_sets_the_drawn_layout(self) -> None:
        config = assigned('mermaid_init_config')
        self.assertIsInstance(config, dict, 'conf.py sets no mermaid_init_config')
        expected = [(key, config.get(key), value) for key, value in (('layout', 'dagre'), ('look', 'classic'))]
        expected += [(f'{kind}.{key}', config.get(kind, {}).get(key), value)
                     for kind, keys in PER_TYPE.items() for key, value in keys.items()]
        # NB: comparing types keeps ``0`` from passing for ``False``, and the reverse.
        wrong = [f'{name} = {actual!r}, not {value!r}' for name, actual, value in expected
                 if type(actual) is not type(value) or actual != value]
        self.assertFalse(wrong, f'Mermaid 12 re-lays out, restyles and re-wraps the diagrams without these, '
                                f'and stretches one with useMaxWidth on: {wrong}')

    def test_each_diagram_keeps_its_natural_size(self) -> None:
        """The plugin's own sizing fits every diagram into one 500px box as wide as the page."""
        self.assertEqual((assigned('mermaid_width'), assigned('mermaid_height')), ('fit-content', 'auto'))


if __name__ == '__main__':
    unittest.main()
