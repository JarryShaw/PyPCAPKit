# -*- coding: utf-8 -*-
"""The workflows page's "At a Glance" table and graph, against the files.

:file:`docs/source/contributing/workflows.rst` tabulates the triggers of each
workflow under :file:`.github/workflows/` and draws them as a graph. A file can
land with neither a row nor a node, as :file:`experimental.yml` did (#1732), so
each is checked here against the ``on:`` block of every file: one table row per file with its name and
triggers, and one graph node per file with an edge for each ``push``,
``pull_request`` and ``workflow_run`` trigger, a branch trigger's from the node
labelled with its branches (#2942). The page states no count of the
files (#1103's ruling, #1811); the row and node per file are what keep it whole.
The graphs are draw.io diagrams (#3721), each read from the ``.drawio`` source of
the export the section embeds.

"""

from __future__ import annotations

import html
import pathlib
import re
import unittest
import xml.etree.ElementTree as ET
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any, Optional

ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / '.github' / 'workflows'
DOC = ROOT / 'docs' / 'source' / 'contributing' / 'workflows.rst'
DIAGRAMS = ROOT / 'docs' / 'source' / '_static' / 'diagrams'

DAYS = {'0': 'Sun', '1': 'Mon', '2': 'Tue', '3': 'Wed', '4': 'Thu', '5': 'Fri', '6': 'Sat',
        '*': 'daily'}
#: Events the table gives a column of their own; the rest go under "other".
COLUMNS = ('push', 'pull_request', 'schedule', 'workflow_run')


def triggers(text: 'str') -> 'dict[str, str]':
    """Each event of a workflow's ``on:`` block, with the text under it."""
    block = re.search(r'(?ms)^on:\s*\n(.*?)(?=^\S)', text)
    assert block is not None, 'no on: block'
    lines = [line for line in block.group(1).splitlines() if not line.lstrip().startswith('#')]
    events = {}  # type: dict[str, str]
    current = None  # type: Optional[str]
    for line in lines:
        key = re.match(r'^  ([\w-]+):', line)
        if key:
            current = key.group(1)
            events[current] = ''
        elif current is not None:
            events[current] += line + '\n'
    return events


def workflow_name(text: 'str') -> 'str':
    """A workflow's top-level ``name:``, unquoted."""
    name = re.search(r'(?m)^name:\s*(.+?)\s*$', text)
    assert name is not None, 'no name:'
    return name.group(1).strip('"')


def expected_row(path: 'pathlib.Path', text: 'str') -> 'list[Any]':
    """The cells the table should give this workflow file; "other" as a list."""
    events = triggers(text)

    def branches(event: 'str') -> 'str':
        if event not in events:
            return '--'
        body = events[event]
        if re.search(r'(?m)^    tags:', body):
            return 'tags ' + ', '.join(f'``{tag}``' for tag in re.findall(r"- '([^']+)'", body))
        found = re.search(r'branches:\s*\[([^\]]*)\]', body)
        assert found is not None, f'{event} has neither branches nor tags'
        return ', '.join(f'``{item.strip()}``' for item in found.group(1).split(','))

    if 'schedule' in events:
        cron = re.search(r"cron:\s*'(\d+) (\d+) \* \* ([\d*])'", events['schedule'])
        assert cron is not None, 'a schedule this test cannot read'
        schedule = f'{DAYS[cron.group(3)]} {int(cron.group(2)):02d}:{int(cron.group(1)):02d}'
    else:
        schedule = '--'
    if 'workflow_run' in events:
        sources = re.search(r'workflows:\s*\[([^\]]*)\]', events['workflow_run'])
        assert sources is not None
        upstream = ', '.join(f'**{item.strip().strip(chr(34))}**' for item in sources.group(1).split(','))
    else:
        upstream = '--'
    other = sorted(event for event in events if event not in COLUMNS)
    return [workflow_name(text), f':file:`{path.name}`', branches('push'),
            branches('pull_request'), schedule, upstream, other or ['--']]


def table_rows(page: 'str') -> 'list[list[str]]':
    """The "At a Glance" list-table's body rows, cell by cell."""
    section = page.split('At a Glance\n-----------\n', 1)[1].split('\n.. note::', 1)[0]
    rows = []  # type: list[list[str]]
    for line in section.splitlines():
        cell = re.match(r'^   (\*| ) - (.*)$', line)
        if cell is None:
            continue
        if cell.group(1) == '*':
            rows.append([])
        rows[-1].append(cell.group(2).strip())
    return rows[1:]


def graph_sources(page: 'str') -> 'dict[str, str]':
    """The ``.drawio`` source of each graph *The Graph* embeds, by name.

    Only the light export is read: its dark twin only recolours it, which
    :file:`test_docs_diagram_sources_unit.py` checks.
    """
    section = page.split('\nThe Graph\n---------\n', 1)[1].split('\nThe double relationship', 1)[0]
    names = re.findall(r'(?m)^\.\. image:: /_static/diagrams/([\w-]+)\.svg$', section)
    return {name: (DIAGRAMS / f'{name}.drawio').read_text(encoding='utf-8')
            for name in names if not name.endswith('-dark')}


def cells(sources: 'dict[str, str]') -> 'tuple[dict[str, str], set[str]]':
    """Each vertex's label by id, and each edge in Mermaid's arrow notation, over the graphs.

    A thick edge is ``==>``, a dashed one ``-.->`` and any other ``-->``, with its label
    between bars; a label's line breaks read as ``<br/>`` on a vertex and a space on an edge.
    """
    labels = {}  # type: dict[str, str]
    edges = set()  # type: set[str]
    for source in sources.values():
        for cell in ET.fromstring(source).iter('mxCell'):
            label = ' '.join(re.sub(r'<br\s*/?>', '<br/>', html.unescape(cell.get('value', ''))).split())
            if cell.get('vertex') == '1':
                labels[str(cell.get('id'))] = label
            elif cell.get('edge') == '1':
                style = cell.get('style', '')
                arrow = '-.->' if 'dashed=1' in style else '==>' if re.search(r'strokeWidth=[2-9]', style) else '-->'
                text = label.replace('<br/>', ' ')
                edges.add(f'{cell.get("source")} {arrow}{f"|{text}|" if text else ""} {cell.get("target")}')
    return labels, edges


def graph(sources: 'dict[str, str]') -> 'tuple[dict[str, str], set[str]]':
    """The graphs' workflow nodes, by file, and their edges."""
    labels, edges = cells(sources)
    found = ((re.fullmatch(r'[^<]+<br/>([\w.-]+\.yml)', label), cid) for cid, label in labels.items())
    return {match.group(1): cid for match, cid in found if match}, edges


def trigger_nodes(sources: 'dict[str, str]') -> 'dict[str, str]':
    """The branch-trigger nodes, by label, as ``push: main, develop``."""
    return {label: cid for cid, label in cells(sources)[0].items()
            if re.fullmatch(r'(?:push|pull_request): [^<]+', label)}


def branch_label(event: 'str', body: 'str') -> 'str':
    """The label of the trigger node an ``event`` with ``body`` comes from."""
    found = re.search(r'branches:\s*\[([^\]]*)\]', body)
    assert found is not None, f'{event} has no branches'
    return f'{event}: ' + ', '.join(item.strip() for item in found.group(1).split(','))


def problems(page: 'str', files: 'dict[pathlib.Path, str]',
             diagrams: 'Optional[dict[str, str]]' = None) -> 'list[str]':
    """Every way the page, and the graphs it embeds, disagree with the workflow files."""
    found = []  # type: list[str]
    rows = {row[1]: row for row in table_rows(page)}
    diagrams = graph_sources(page) if diagrams is None else diagrams
    nodes, edges = graph(diagrams)
    sources = trigger_nodes(diagrams)
    by_name = {workflow_name(text): nodes.get(path.name) for path, text in files.items()}
    for path, text in sorted(files.items()):
        want = expected_row(path, text)
        key = f':file:`{path.name}`'
        row = rows.pop(key, None)
        if row is None:
            found.append(f'no table row for {path.name}')
        else:
            other = sorted(re.findall(r'``(\w+)``', row[6])) or ['--']
            if row[:6] != want[:6] or other != want[6]:
                found.append(f'{path.name}: the row reads {row}, the file gives {want}')
        node = nodes.pop(path.name, None)
        if node is None:
            found.append(f'no graph node for {path.name}')
            continue
        events = triggers(text)
        wanted = set()
        if 'push' in events:
            source = 'TAG' if 'tags:' in events['push'] else sources.get(branch_label('push', events['push']))
            wanted.add(f'{source} --> {node}')
        if 'pull_request' in events:
            wanted.add(f'{sources.get(branch_label("pull_request", events["pull_request"]))} --> {node}')
        for upstream in re.findall(r'"([^"]+)"', events.get('workflow_run', '')):
            wanted.add(f'{by_name.get(upstream.strip())} ==>|workflow_run: completed| {node}')
        for edge in sorted(wanted - edges):
            found.append(f'{path.name}: no graph edge {edge!r}')
    found += [f'a table row for {key}, which is no file' for key in rows]
    found += [f'a graph node for {name}, which is no file' for name in nodes]
    return found


FILES = {path: path.read_text(encoding='utf-8') for path in sorted(WORKFLOWS.glob('*.yml'))}


class TestTheWorkflowsPage(unittest.TestCase):

    def test_the_page_describes_every_workflow_file(self) -> None:
        self.assertEqual(problems(DOC.read_text(encoding='utf-8'), FILES), [])

    def test_a_missing_row_is_caught(self) -> None:
        """The check bites: drop experimental.yml's row, or its node, and it fails."""
        page = DOC.read_text(encoding='utf-8')
        row = re.search(r'(?m)^   \* - Experimental Tests\n(?:     - .*\n)+', page)
        self.assertIsNotNone(row)
        assert row is not None
        found = problems(page.replace(row.group(0), ''), FILES)
        self.assertEqual(found, ['no table row for experimental.yml'])
        diagrams = graph_sources(page)
        self.assertEqual(len(diagrams), 2, 'The Graph embeds the trigger map and the workflow chains')
        node = r'<mxCell id="EX"[^>]*?(?:/>|>.*?</mxCell>)'
        self.assertTrue(all(re.search(node, text, re.S) for text in diagrams.values()))
        dropped = {name: re.sub(node, '', text, flags=re.S) for name, text in diagrams.items()}
        # Each graph that draws it defines it, the second for the edges of CI Reports (#2030) and Experimental
        # Re-run (#4203), which then dangle too.
        self.assertEqual(problems(page, FILES, dropped),
                         ["ci-reports.yml: no graph edge 'None ==>|workflow_run: completed| RP'",
                          "experimental-rerun.yml: no graph edge 'None ==>|workflow_run: completed| RR'",
                          'no graph node for experimental.yml'])


if __name__ == '__main__':
    unittest.main()
