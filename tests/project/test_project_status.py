# -*- coding: utf-8 -*-
"""Tests for :file:`util/project_status.py` and the workflow that runs it.

:file:`.github/workflows/project-status.yml` sets each item's *Status* on the
project board, and each open issue's own status (#3558), from its labels, state and
linked pull requests. What the tree can check:

* :class:`TestMapping` and :class:`TestIssueMapping` -- :func:`status_for` and
  :func:`issue_status_for` give the documented status for every row of their
  tables, precedence included; :class:`TestStartedMilestones` the started lines.
* :class:`TestDocsAgreeWithCode` and :class:`TestIssueDocsAgreeWithCode` -- the
  tables under "Milestones and the Project Board" in :file:`process.rst` *are*
  those mappings. Each is parsed rather than restated here, so a row reordered or
  reworded on either side fails.
* :class:`TestWorkflowSafety` -- the workflow runs on ``pull_request_target`` with
  a secret in scope, so it must never check out code, never splice an expression
  into a ``run:`` script, a ``shell:`` command, a Docker ``options:`` string or a
  ``working-directory:``, and never read the event payload outside ``env:`` beyond
  the item number. Asserted over the file, because nothing at run time would
  announce the mistake. :class:`TestScannerFailsClosed` holds the line scan those
  assertions read to refusing any YAML it cannot read with certainty.
  :class:`TestConcurrency` evaluates the ``concurrency:`` expressions per event
  and pins that no run is cancelled.

:class:`TestBoardSync` and :class:`TestIssueStatusSync` drive the script against a
fake GraphQL endpoint, since the tier has no network and no token and nothing here
may mutate the real project or an issue. So whether GitHub's schema accepts the
queries is *not* tested, only that the script issues the mutations the mappings call
for, and none when the board or the issue is already right.

"""

from __future__ import annotations

import contextlib
import datetime
import inspect
import io
import os
import pathlib
import re
import shutil
import subprocess  # nosec B404
import sys
import tempfile
import unittest
from unittest import mock

from tests._support import bash_argv, load_source, scale_timeout

ROOT = pathlib.Path(__file__).resolve().parents[2]
PROCESS_RST = ROOT / 'docs' / 'source' / 'contributing' / 'conventions' / 'process.rst'
WORKFLOW = ROOT / '.github' / 'workflows' / 'project-status.yml'


project_status = load_source(ROOT / 'util' / 'project_status.py', 'project_status')
status_for = project_status.status_for
issue_status_for = project_status.issue_status_for
started_milestones = project_status.started_milestones


class TestMapping(unittest.TestCase):
    """Every row of the table, and the precedence between rows."""

    def test_each_row_on_its_own(self) -> None:
        cases = [
            ((), True, False, 'Done'),
            ((), True, True, 'Done'),
            (('needs: decision',), False, False, 'Needs decision'),
            (('blocked',), False, False, 'Blocked'),
            ((), False, True, 'In review'),
            (('wip',), False, False, 'WIP'),
            (('pending',), False, False, 'Pending'),
            ((), False, False, 'Pending'),
            (('bug', 'design'), False, False, 'Pending'),
        ]
        for labels, closed, pull_request, want in cases:
            with self.subTest(labels=labels, closed=closed, pull_request=pull_request):
                self.assertEqual(status_for(labels, closed=closed, pull_request=pull_request), want)

    def test_precedence(self) -> None:
        cases = [
            (('wip', 'needs: decision'), False, False, 'Needs decision'),
            (('blocked',), True, False, 'Done'),
            (('wip',), False, True, 'In review'),
            (('needs: decision', 'blocked'), False, False, 'Needs decision'),
            (('blocked',), False, True, 'Blocked'),
            (('needs: decision',), False, True, 'Needs decision'),
            (('wip', 'needs: decision', 'blocked'), True, True, 'Done'),
        ]
        for labels, closed, pull_request, want in cases:
            with self.subTest(labels=labels, closed=closed, pull_request=pull_request):
                self.assertEqual(status_for(labels, closed=closed, pull_request=pull_request), want)

    def test_labels_are_matched_exactly(self) -> None:
        # ``needs: review`` and ``wipe`` are not state labels.
        self.assertEqual(status_for(['needs: review', 'wipe'], closed=False, pull_request=False),
                         'Pending')

    def test_an_issue_with_a_ready_pull_request_linked_is_in_review(self) -> None:
        cases = [
            ((), False, 'In review'),
            (('wip',), False, 'In review'),
            (('blocked',), False, 'Blocked'),
            (('needs: decision',), False, 'Needs decision'),
            (('wip',), True, 'Done'),
        ]
        for labels, closed, want in cases:
            with self.subTest(labels=labels, closed=closed):
                self.assertEqual(status_for(labels, closed=closed, pull_request=False, linked_open_pr=True), want)

    def test_every_status_is_reachable(self) -> None:
        reached = {status_for(labels, closed=closed, pull_request=pr)
                   for labels in ((), ('wip',), ('blocked',), ('needs: decision',))
                   for closed in (False, True) for pr in (False, True)}
        self.assertEqual(reached, set(project_status.STATUSES))


READY, DRAFT, MERGED = ('OPEN', False), ('OPEN', True), ('MERGED', False)


class TestIssueMapping(unittest.TestCase):
    """Every row of the issue-status table, and the precedence between rows (#3558)."""

    def status(self, labels=(), *, closed=False, linked=(), started=False):
        return issue_status_for(labels, closed=closed, linked=linked, started=started)

    def test_each_row_on_its_own(self) -> None:
        cases = [
            ({'closed': True}, None),
            ({'linked': [READY]}, 'In review'),
            ({'linked': [DRAFT]}, 'In progress'),
            ({'labels': ('wip',)}, 'In progress'),
            ({'labels': ('pending',)}, 'Todo'),
            ({'started': True}, 'Todo'),
            ({}, 'Backlog'),
            ({'labels': ('blocked',)}, 'Backlog'),
        ]
        for kwargs, want in cases:
            with self.subTest(**kwargs):
                self.assertEqual(self.status(**kwargs), want)

    def test_precedence(self) -> None:
        cases = [
            # A ready pull request beats every label, and a draft beside it.
            ({'labels': ('wip', 'blocked'), 'linked': [READY]}, 'In review'),
            ({'linked': [DRAFT, READY]}, 'In review'),
            ({'labels': ('pending',), 'linked': [DRAFT]}, 'In progress'),
            ({'labels': ('wip',), 'started': True}, 'In progress'),
            # Merged and closed links fall through to the labels and the line.
            ({'labels': ('wip',), 'linked': [MERGED]}, 'In progress'),
            ({'linked': [MERGED, ('CLOSED', False)]}, 'Backlog'),
            ({'linked': [MERGED], 'started': True}, 'Todo'),
            # A started line covers its blocked and undecided issues; no line, none.
            ({'labels': ('needs: decision',), 'started': True}, 'Todo'),
            ({'labels': ('blocked',), 'started': True}, 'Todo'),
            ({'labels': ('needs: decision',)}, 'Backlog'),
            # A closed issue is never written, whatever else holds.
            ({'labels': ('wip',), 'linked': [READY], 'started': True, 'closed': True}, None),
        ]
        for kwargs, want in cases:
            with self.subTest(**kwargs):
                self.assertEqual(self.status(**kwargs), want)

    def test_labels_are_matched_exactly(self) -> None:
        self.assertEqual(self.status(['wipe', 'pending: x']), 'Backlog')

    def test_every_status_is_reachable(self) -> None:
        reached = {self.status(labels, linked=linked, started=started)
                   for labels in ((), ('wip',), ('pending',))
                   for linked in ((), (READY,), (DRAFT,)) for started in (False, True)}
        self.assertEqual(reached, set(project_status.ISSUE_STATUSES))


def line(version, state='OPEN'):
    """A ``(title, state)`` milestone of the ``version`` line."""
    return (f'PyPCAPKit v{version}', state)


def closing(milestones, title):
    """``milestones`` with ``title`` closed."""
    return [(name, 'CLOSED' if name == title else state) for name, state in milestones]


#: The milestones and tags as they stand: closed lines tagged, the open ones not, and
#: v2.0 listed among the v1 lines as GitHub lists it.
OLD_LINES = ('0.13', '0.14', '0.15', '0.16', '1.0', '1.1', '1.2', '1.3', '1.4', '1.5', '1.6', '1.7', '1.8', '1.9')
TODAY_LINES = ([line(version, 'CLOSED') for version in OLD_LINES]
               + [line(f'1.{minor}') for minor in range(10, 17)] + [line('2.0')]
               + [line(f'1.{minor}') for minor in range(17, 20)])
TODAY_TAGS = frozenset(f'v{version}.0' for version in OLD_LINES)


class TestStartedMilestones(unittest.TestCase):
    """A line has started once every line below it has its ``X.Y.0`` tag (#3558)."""

    def started(self, milestones, tags):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            started = started_milestones(milestones, tags)
        return started, out.getvalue()

    def test_today(self) -> None:
        self.assertEqual(self.started(TODAY_LINES, TODAY_TAGS), ({'PyPCAPKit v1.10'}, ''))

    def test_a_tag_starts_the_next_line(self) -> None:
        tags = TODAY_TAGS | {'v1.10.0'}
        self.assertEqual(self.started(TODAY_LINES, tags), ({'PyPCAPKit v1.10', 'PyPCAPKit v1.11'}, ''))
        self.assertEqual(self.started(closing(TODAY_LINES, 'PyPCAPKit v1.10'), tags), ({'PyPCAPKit v1.11'}, ''))

    def test_a_pre_release_tag_does_not_count(self) -> None:
        started, _ = self.started(TODAY_LINES, TODAY_TAGS | {'v1.10.0b1', 'v1.10.0rc1'})
        self.assertEqual(started, {'PyPCAPKit v1.10'})

    def test_a_line_closed_before_its_tag_holds_back_the_rest(self) -> None:
        started, out = self.started(closing(TODAY_LINES, 'PyPCAPKit v1.10'), TODAY_TAGS)
        self.assertEqual(started, set())
        self.assertEqual(out, "::warning title=Project Status::milestone 'PyPCAPKit v1.10' is closed without its "
                              'v1.10.0 tag, so no line above it starts.\n')

    def test_a_closed_untagged_line_with_nothing_open_above_is_quiet(self) -> None:
        self.assertEqual(self.started([line('1.9', 'CLOSED'), line('1.10', 'CLOSED')], set()), (set(), ''))
        # A line open below it is not above it.
        self.assertEqual(self.started([line('1.9'), line('1.10', 'CLOSED')], set()), ({'PyPCAPKit v1.9'}, ''))

    def test_versions_compare_as_numbers(self) -> None:
        # A string sort puts v1.10 below v1.9, and v2.0 below v1.19.
        self.assertEqual(self.started([line('1.10'), line('1.9')], set())[0], {'PyPCAPKit v1.9'})
        self.assertEqual(self.started([line('1.10'), line('1.9')], {'v1.9.0'})[0],
                         {'PyPCAPKit v1.9', 'PyPCAPKit v1.10'})
        self.assertEqual(self.started([line('2.0'), line('1.19')], set())[0], {'PyPCAPKit v1.19'})

    def test_a_title_naming_no_line_is_warned_about_and_ignored(self) -> None:
        odd = ['Backlog', 'PyPCAPKit v1.10.1', 'pypcapkit v1.10', 'PyPCAPKit v1']
        started, out = self.started([(title, 'OPEN') for title in odd] + TODAY_LINES, TODAY_TAGS)
        self.assertEqual(started, {'PyPCAPKit v1.10'})
        self.assertEqual(out.splitlines(), [f"::warning title=Project Status::milestone {title!r} names no release "
                                            'line, so it never starts.' for title in odd])

    def test_milestone_version(self) -> None:
        for title, want in (('PyPCAPKit v1.10', (1, 10)), ('PyPCAPKit v0.13', (0, 13)), ('PyPCAPKit v2.0', (2, 0)),
                            ('PyPCAPKit v1.10 ', None), ('v1.10', None), ('PyPCAPKit v1.x', None)):
            with self.subTest(title=title):
                self.assertEqual(project_status.milestone_version(title), want)

    def test_no_milestones(self) -> None:
        self.assertEqual(self.started([], set()), (set(), ''))


def documented_rows(marker: 'str' = 'Status is derived from',
                    header: 'tuple[str, str]' = ('Status', 'When')) -> 'list[tuple[str, str]]':
    """``(status, when)`` per row of the first table after ``marker`` in :file:`process.rst`, in order."""
    text = PROCESS_RST.read_text(encoding='utf-8')
    start = text.index(marker)
    lines = text[start:].splitlines()
    rules = [i for i, line in enumerate(lines) if re.fullmatch(r'=+\s+=+', line)]
    assert len(rules) >= 3, f'the table after {marker!r} is no longer a simple rst table'
    assert tuple(re.split(r'\s{2,}', lines[rules[0] + 1].strip())) == header, lines[rules[0] + 1]
    rows = []
    for line in lines[rules[1] + 1:rules[2]]:
        match = re.fullmatch(r'\*(?P<status>[^*]+)\*\s{2,}(?P<when>.+)', line.strip())
        assert match is not None, f'unparsed table row: {line!r}'
        rows.append((match.group('status'), match.group('when').strip()))
    return rows


def alternatives(when: 'str', known: 'dict[str, dict]') -> 'list[dict]':
    """The inputs a documented *When* cell describes, one per ``, or`` alternative.

    Each is ``it carries ``label```` or a phrase of ``known``, as keyword overrides; a
    cell outside that vocabulary fails, so a reworded row is a test to update rather
    than a row silently skipped.

    """
    out = []
    for part in when.split(', or '):
        match = re.fullmatch(r'it carries ``([^`]+)``', part)
        if match is not None:
            out.append({'labels': {match.group(1)}})
            continue
        assert '``' not in part and part in known, f'unrecognised When cell: {when!r}'
        out.append(known[part])
    return out


def condition(when: 'str') -> 'list[dict]':
    """The inputs a *When* cell of the board's table describes."""
    return alternatives(when, {
        'the item is closed or merged': {'closed': True},
        'it is an open pull request': {'pull_request': True},
        'an issue linked to one ready for review': {'linked_open_pr': True},
        'anything else open': {},
    })


def evaluate(*conditions: 'dict') -> 'str':
    labels = set()  # type: set[str]
    flags = {'closed': False, 'pull_request': False, 'linked_open_pr': False}
    for cond in conditions:
        labels |= cond.get('labels', set())
        flags = {key: value or cond.get(key, False) for key, value in flags.items()}
    return status_for(labels, **flags)


class TestDocsAgreeWithCode(unittest.TestCase):
    """The table in :file:`process.rst` and :func:`status_for` are the same mapping."""

    rows_of = staticmethod(documented_rows)
    condition = staticmethod(condition)
    evaluate = staticmethod(evaluate)
    statuses = project_status.STATUSES
    function = staticmethod(status_for)
    #: The inputs the table leaves to the prose beside it.
    undocumented = frozenset()  # type: frozenset[str]

    def setUp(self) -> None:
        self.rows = self.rows_of()

    def test_every_input_is_documented(self) -> None:
        # A row the table drops but the code keeps would pass the row tests.
        used = {key for _, when in self.rows for cond in self.condition(when) for key in cond}
        self.assertEqual(used | self.undocumented, set(inspect.signature(self.function).parameters))

    def test_same_statuses(self) -> None:
        self.assertEqual([status for status, _ in self.rows], list(self.statuses))

    def test_each_row_alone(self) -> None:
        for status, when in self.rows:
            for alternative in self.condition(when):
                with self.subTest(status=status, alternative=alternative):
                    self.assertEqual(self.evaluate(alternative), status)

    def test_first_match_wins(self) -> None:
        # Row i with every *later* row's condition also true must still give row
        # i: that is what "first match winning" means, and it fails on any swap.
        conds = [self.condition(when) for _, when in self.rows]
        for i, (status, _) in enumerate(self.rows):
            later = [cond for row in conds[i + 1:] for cond in row]
            for alternative in conds[i]:
                with self.subTest(status=status, alternative=alternative):
                    self.assertEqual(self.evaluate(alternative, *later), status)

    def test_the_docs_say_the_workflow_updates_the_board(self) -> None:
        text = PROCESS_RST.read_text(encoding='utf-8')
        self.assertIn('project-status.yml', text)
        self.assertIn('PROJECT_TOKEN', text)


def issue_condition(when: 'str') -> 'list[dict]':
    """The inputs a *When* cell of the issue-status table describes."""
    return alternatives(when, {
        'a linked pull request is open and not a draft': {'linked': [READY]},
        'a linked pull request is an open draft': {'linked': [DRAFT]},
        'its milestone has started': {'started': True},
        'anything else open': {},
    })


def evaluate_issue(*conditions: 'dict') -> 'object':
    labels = set()  # type: set[str]
    linked = []  # type: list[tuple[str, bool]]
    started = False
    for cond in conditions:
        labels |= cond.get('labels', set())
        linked += cond.get('linked', [])
        started = started or cond.get('started', False)
    return issue_status_for(labels, closed=False, linked=linked, started=started)


class TestIssueDocsAgreeWithCode(TestDocsAgreeWithCode):
    """The issue-status table in :file:`process.rst` and :func:`issue_status_for` are the same mapping."""

    rows_of = staticmethod(lambda: documented_rows('.. _process-issue-status:', ('Issue status', 'When')))
    condition = staticmethod(issue_condition)
    evaluate = staticmethod(evaluate_issue)
    statuses = project_status.ISSUE_STATUSES
    function = staticmethod(issue_status_for)
    undocumented = frozenset({'closed'})

    def test_the_docs_say_a_closed_issue_is_left_alone(self) -> None:
        # The table has no closed row; the prose beside it says why, and the code agrees.
        text = ' '.join(PROCESS_RST.read_text(encoding='utf-8').split())
        self.assertIn("A closed issue's status is never written", text)
        self.assertIsNone(issue_status_for(['wip'], closed=True, linked=[READY], started=True))


def strip_comments(text: 'str') -> 'str':
    """``text`` without whole-line ``#`` comments, which may *mention* the forbidden."""
    return '\n'.join(line for line in text.splitlines() if not line.strip().startswith('#'))


#: The one event-payload expression allowed outside an ``env:`` block: the item
#: number, which keys the concurrency group. A number cannot carry a script.
ITEM_NUMBER = 'github.event.issue.number || github.event.pull_request.number'

#: Keys whose value the runner hands to a shell, so an expression spliced into one
#: becomes code: ``run:`` is the script, and ``shell:`` the command line that runs
#: it (#1068).
SHELL_EVALUATED = frozenset({'run', 'shell'})

#: Path suffixes whose value reaches a command line other than the script:
#: ``container.options`` and ``services.<id>.options`` are passed to
#: ``docker create``, so an expression there can add flags such as ``--privileged``,
#: and ``working-directory`` sets where the script runs (#1077). Matched by suffix
#: rather than by last key, because ``options`` and ``working-directory`` are also
#: legal ``env:`` names, and ``env:`` is the safe channel for a value.
SPLICED_SUFFIXES = (('container', 'options'), ('steps', 'working-directory'),
                    ('run', 'working-directory'))


def expression_spliced(path: 'tuple[str, ...]') -> 'bool':
    """Whether a ``${{ }}`` at ``path`` is substituted into a command before it runs."""
    if path[-1:] and path[-1] in SHELL_EVALUATED:
        return True
    if path[-2:] in SPLICED_SUFFIXES:
        return True
    # ``services.<id>.options``: the service id sits between the two keys.
    return len(path) >= 3 and path[-3] == 'services' and path[-1] == 'options'


_KEY_RE = re.compile(r'''(?P<key>[\w-]+|'[^']*'|"[^"\\]*"):(?:[ ]+(?P<rest>.*))?$''')
_BLOCK_INDICATORS = {'|', '|-', '|+', '>', '>-', '>+'}
#: Characters a plain scalar may not start with: anchors, aliases, tags, flow
#: collections, block-scalar headers, comments and directives (YAML 1.2 §5.3).
_NOT_PLAIN = frozenset('&*!{}[],|>#%@`?:')


class UnsupportedYAML(ValueError):
    """A line :func:`scan` cannot read with certainty, so it refuses the file."""


def _scalar(value: 'str', lineno: 'int') -> 'str':
    """``value`` unquoted, or :exc:`UnsupportedYAML` if it is not a one-line scalar.

    Single-quoted, double-quoted without escapes, and plain scalars that YAML would
    read as one string are accepted. Anything else -- an alias, an anchor, a flow
    mapping, an unterminated quote that would continue on the next line, a ``\\``
    escape that could spell ``$`` -- could hide a value from the scan, so it fails.

    """
    value = value.strip()
    if re.fullmatch(r"'(?:[^']|'')*'", value):
        return value[1:-1].replace("''", "'")
    if re.fullmatch(r'"[^"\\]*"', value):
        return value[1:-1]
    if (not value or value[0] in _NOT_PLAIN or value[0] in '\'"'
            or ': ' in value or value.endswith(':') or ' #' in value):
        raise UnsupportedYAML(f'line {lineno}: not a scalar scan() can read: {value!r}')
    return value


def scan(text: 'str') -> 'list[tuple[tuple[str, ...], str]]':
    """Every scalar in a workflow, as ``(key path, value)``; list indices dropped.

    A line scan rather than a YAML parser, because it is the guard and a guard
    must not depend on an optional import: it runs wherever the tests run, and
    :class:`TestYAMLAgreesWithTheScanner` is the cross-check, holding it to
    :func:`yaml.safe_load` wherever PyYAML is installed. It understands the
    subset these workflows use: block mappings, ``- `` sequence items, block
    scalars (``|``, ``>`` and their chomping forms), one-line quoted and plain
    scalars, ``{}``, and flow sequences of such scalars.

    It *fails closed*: any line outside that subset raises :exc:`UnsupportedYAML`
    rather than being read as something it is not. A value the scan misreads is a
    ``run:`` script the safety tests never see -- as a flow-mapping step, ``run :``,
    ``run: |2`` or ``run: *alias`` is to a laxer scan (#1060) -- and a run without PyYAML
    has nothing to catch the disagreement, so refusing is the only answer that
    cannot pass vacuously.

    """
    lines = text.splitlines()
    out = []  # type: list[tuple[tuple[str, ...], str]]
    stack = []  # type: list[tuple[int, str]]
    #: Column a line must not be deeper than, when the line before ended in a scalar.
    inline = None  # type: int | None
    i = 0
    while i < len(lines):
        line = lines[i]
        i += 1
        lineno = i
        if not line.strip() or line.strip().startswith('#'):
            continue
        if '\t' in line[:len(line) - len(line.lstrip())]:
            raise UnsupportedYAML(f'line {lineno}: tab in indentation')
        indent = len(line) - len(line.lstrip(' '))
        if inline is not None and indent > inline:
            # Deeper than the line before, which ended in a scalar: YAML folds
            # this line into that scalar -- even a ``- `` line, which the scan
            # would otherwise read as a sequence item of its own.
            raise UnsupportedYAML(f'line {lineno}: continues the scalar on the line above')
        inline = None
        content = line.strip()
        item = False
        while content.startswith('- ') or content == '-':
            content = content[2:].lstrip()
            indent += 2
            item = True
        while stack and stack[-1][0] >= indent:
            stack.pop()
        path = tuple(key for _, key in stack)
        match = _KEY_RE.match(content)
        if match is None:
            # A bare scalar is only a sequence item; on a line of its own it is
            # the continuation of a multi-line scalar, whose key the scan has lost.
            if not item:
                raise UnsupportedYAML(f'line {lineno}: neither a key nor a sequence item: '
                                      f'{content!r}')
            out.append((path, _scalar(content, lineno)))
            inline = indent - 2  # the column of its ``- ``
            continue
        key = match.group('key')
        key = key[1:-1] if key[0] in '\'"' else key
        rest = (match.group('rest') or '').strip()
        if rest[:1] in ('|', '>') and rest not in _BLOCK_INDICATORS:
            # An indentation indicator or a trailing comment: the block that
            # follows would be read as stray scalars, outside this key.
            raise UnsupportedYAML(f'line {lineno}: block scalar header {rest!r}')
        if rest in _BLOCK_INDICATORS:
            block = []
            while i < len(lines) and (not lines[i].strip()
                                      or len(lines[i]) - len(lines[i].lstrip(' ')) > indent):
                block.append(lines[i].strip())
                i += 1
            out.append((path + (key,), '\n'.join(block).strip()))
        elif not rest:
            stack.append((indent, key))
        elif rest.startswith('[') and rest.endswith(']'):
            out.extend((path + (key,), _scalar(entry, lineno))
                       for entry in rest[1:-1].split(',') if entry.strip())
            inline = indent
        elif rest != '{}':
            out.append((path + (key,), _scalar(rest, lineno)))
            inline = indent
        else:
            inline = indent
    return out


def evaluate_expression(value: 'str', context: 'dict') -> 'object':
    """Evaluate a workflow value's ``${{ }}`` parts against ``context``.

    Enough of the expression language for this workflow's ``concurrency:`` --
    context lookups, ``==``, ``&&``, ``||`` and ``format()`` -- with ``&&`` and
    ``||`` returning an operand, as GitHub's do. An unknown context is ``null``.

    """
    def one(expr: 'str') -> 'object':
        expr = re.sub(r'\bgithub\.[\w.]+',
                      lambda m: repr(context.get(m.group(0))), expr)
        expr = expr.replace('&&', ' and ').replace('||', ' or ')
        return eval(expr, {'__builtins__': {}},  # nosec B307 -- test-only, fixed input
                    {'format': lambda fmt, *args: fmt.format(*args)})

    parts = re.split(r'\$\{\{(.*?)\}\}', value)
    if len(parts) == 3 and not parts[0].strip() and not parts[2].strip():
        return one(parts[1])
    if len(parts) == 1:
        return {'true': True, 'false': False}.get(value, value)
    return ''.join(part if n % 2 == 0 else str(one(part)) for n, part in enumerate(parts))


def payload_outside_env(pairs) -> 'list[tuple[str, ...]]':
    """Paths of values reading the event payload, beyond the item number, outside ``env:``."""
    found = []
    for path, value in pairs:
        # The value's own mapping must be an ``env:`` -- not a job named ``env``.
        in_env = len(path) >= 2 and path[-2] == 'env' and path[-3:-2] != ('jobs',)
        if not in_env and 'github.event.' in value.replace(ITEM_NUMBER, ''):
            found.append(path)
    return found


class TestWorkflowSafety(unittest.TestCase):
    """The ``pull_request_target`` job runs no code from the pull request."""

    def setUp(self) -> None:
        self.raw = WORKFLOW.read_text(encoding='utf-8')
        self.text = strip_comments(self.raw)
        self.pairs = scan(self.raw)

    def test_runs_on_pull_request_target(self) -> None:
        # Without this the tests below would pass vacuously on a workflow that
        # had dropped the trigger they exist to guard.
        self.assertRegex(self.text, r'(?m)^  pull_request_target:')

    def test_no_checkout(self) -> None:
        self.assertNotIn('actions/checkout', self.text)
        self.assertNotRegex(self.text, r'(?m)^\s*-?\s*uses:', 'no action may run in this job')

    def test_nothing_from_the_pull_request_head(self) -> None:
        for marker in ('github.event.pull_request.head', 'github.head_ref'):
            with self.subTest(marker=marker):
                self.assertNotIn(marker, self.text)

    def test_no_expression_inside_a_run_script(self) -> None:
        # An expression is substituted into the script text before the shell sees
        # it, so a PR title containing `'; curl … | sh #` becomes code. Values
        # reach the script through `env:` only. `shell:`, Docker `options:` and
        # `working-directory:` are spliced the same way.
        self.assertTrue([path for path, _ in self.pairs if path[-1] == 'run'],
                        'the scanner found no run: block to check')
        guarded = [(path, value) for path, value in self.pairs if expression_spliced(path)]
        for path, value in guarded:
            with self.subTest(path='.'.join(path)):
                self.assertNotIn('${{', value)

    def test_event_payload_only_in_env(self) -> None:
        self.assertEqual(payload_outside_env(self.pairs), [],
                         'an event-payload reference outside env: other than the item number')

    def test_the_env_exemption_is_the_value_s_own_mapping(self) -> None:
        # A job or step key merely *under* something named ``env`` is not in an
        # ``env:`` block; an ``'env' in path`` test would exempt both (#1060).
        text = (f'jobs:\n  env:\n    runs-on: {_TITLE}\n'
                f'    steps:\n      - name: x\n        if: {_TITLE}\n'
                f'        env:\n          T: {_TITLE}\n')
        self.assertEqual(payload_outside_env(scan(text)),
                         [('jobs', 'env', 'runs-on'), ('jobs', 'env', 'steps', 'if')])

    def test_script_fetched_at_the_base_sha(self) -> None:
        self.assertIn('SCRIPT_REF: ${{ github.sha }}', self.text)
        self.assertIn('ref=${SCRIPT_REF}', self.text)

    def test_least_privilege(self) -> None:
        self.assertRegex(self.text, r'(?m)^permissions: \{\}$')
        self.assertRegex(self.text, r'(?m)^\s+timeout-minutes: \d+$')

    def test_the_issue_events(self) -> None:
        # Milestones move an issue into a started line, and a status change is how a
        # pull request linked by hand is seen (#3558).
        types = [value for path, value in self.pairs if path == ('on', 'issues', 'types')]
        self.assertEqual(sorted(types), sorted(['opened', 'reopened', 'labeled', 'unlabeled', 'closed',
                                                'milestoned', 'demilestoned', 'status_changed']))

    def test_the_pull_request_events(self) -> None:
        # A draft marked ready changes the status of the issues it closes, and a close or merge moves the
        # pull request to *Done*.
        types = [value for path, value in self.pairs if path == ('on', 'pull_request_target', 'types')]
        self.assertEqual(sorted(types), sorted(['opened', 'reopened', 'labeled', 'unlabeled', 'closed',
                                                'ready_for_review']))


class TestConcurrency(unittest.TestCase):
    """Runs serialize per item, or per reconcile, and none is cancelled (#1066)."""

    def setUp(self) -> None:
        self.concurrency = {path[1]: value
                            for path, value in scan(WORKFLOW.read_text(encoding='utf-8'))
                            if path[:1] == ('concurrency',)}

    def group(self, context: 'dict') -> 'object':
        return evaluate_expression(self.concurrency['group'], context)

    def test_item_events(self) -> None:
        for event, key in (('issues', 'github.event.issue.number'),
                           ('pull_request_target', 'github.event.pull_request.number')):
            with self.subTest(event=event):
                self.assertEqual(self.group({'github.event_name': event, key: 42}),
                                 'project-status-item-42')

    def test_reconcile(self) -> None:
        for event in ('schedule', 'workflow_dispatch'):
            with self.subTest(event=event):
                self.assertEqual(self.group({'github.event_name': event}),
                                 'project-status-reconcile')

    def test_nothing_is_cancelled(self) -> None:
        # A cancelled run stays on the PR head as a failed check. Without
        # `queue: max` a group keeps one pending run and cancels it for the next;
        # with `cancel-in-progress` the running one goes too, and GitHub rejects
        # the two together.
        self.assertEqual(sorted(self.concurrency), ['group', 'queue'])
        self.assertEqual(self.concurrency['queue'], 'max')


_TITLE = '${{ github.event.issue.title }}'
_STEPS = 'jobs:\n  j:\n    steps:\n'

#: Workflows that splice :data:`_TITLE` into a ``run:`` script in a form a laxer
#: line scan reads as something else (#1060). Each must make :func:`scan` raise.
BYPASSES = {
    'flow-mapping step': f'      - {{name: x, run: "echo {_TITLE}"}}\n',
    'space before the colon': f'      - name: x\n        run : echo {_TITLE}\n',
    'indentation indicator': f'      - name: x\n        run: |2\n          echo {_TITLE}\n',
    'alias': f'      - name: x\n        env:\n          T: &a echo {_TITLE}\n        run: *a\n',
    'block header with a comment': f'      - name: x\n        run: | # c\n          echo {_TITLE}\n',
    'multi-line plain scalar': f'      - name: x\n        run: echo\n          {_TITLE}\n',
    'continuation that looks like an item': f'      - name: x\n        run: echo\n          - {_TITLE}\n',
    'multi-line quoted scalar': f'      - name: x\n        run: "echo\n          {_TITLE}"\n',
    'escaped dollar': '      - name: x\n        run: "echo \\x24{{ github.event.issue.title }}"\n',
    'escaped key': f'      - name: x\n        "r\\x75n": echo {_TITLE}\n',
}

#: The safe shape of the same step: the title reaches the script through ``env:``.
SAFE = f'      - name: x\n        env:\n          T: {_TITLE}\n        run: |\n          echo "$T"\n'

_INPUT = '${{ inputs.x }}'

#: An expression in ``shell:``, which the runner evaluates as it does ``run:``
#: (#1068). It is in the subset :func:`scan` reads, so it must trip the guard
#: rather than be refused; ``inputs.*`` is not the event payload, so
#: :func:`payload_outside_env` does not catch it either.
SHELL_BYPASS = f'      - name: x\n        shell: bash {_INPUT} {{0}}\n        run: echo\n'

#: The safe shape of that step: a literal ``shell:``, the value through ``env:``.
SHELL_SAFE = (f'      - name: x\n        shell: bash -e {{0}}\n'
              f'        env:\n          X: {_INPUT}\n        run: echo "$X"\n')


def _spliced_key_fixtures(value: 'str') -> 'dict[str, tuple[str, tuple[str, ...]]]':
    """A workflow per :data:`SPLICED_SUFFIXES` key holding ``value``, with its path."""
    return {
        'container options': (f'jobs:\n  j:\n    container:\n      image: alpine\n'
                              f'      options: {value}\n',
                              ('jobs', 'j', 'container', 'options')),
        'service options': (f'jobs:\n  j:\n    services:\n      db:\n        image: postgres\n'
                            f'        options: {value}\n',
                            ('jobs', 'j', 'services', 'db', 'options')),
        'step working-directory': (f'{_STEPS}      - name: x\n'
                                   f'        working-directory: {value}\n        run: echo\n',
                                   ('jobs', 'j', 'steps', 'working-directory')),
        'defaults working-directory': (f'defaults:\n  run:\n    working-directory: {value}\n',
                                       ('defaults', 'run', 'working-directory')),
        'job defaults working-directory': (f'jobs:\n  j:\n    defaults:\n      run:\n'
                                           f'        working-directory: {value}\n',
                                           ('jobs', 'j', 'defaults', 'run', 'working-directory')),
    }


#: An expression in each key Docker or the runner splices into a command line
#: (#1077). Each is in the subset :func:`scan` reads, so it must trip the guard
#: rather than be refused.
SPLICED_BYPASSES = _spliced_key_fixtures(f'--cpus 1 {_INPUT}')

#: The same keys holding a literal, which must pass.
SPLICED_SAFE = _spliced_key_fixtures('--cpus 1')

#: An ``env:`` name that matches a guarded key but is the safe channel, so the
#: guard must not trip on it.
ENV_NAMED_OPTIONS = f'{_STEPS}      - name: x\n        env:\n          options: {_INPUT}\n        run: echo\n'


def guard_trips(text: 'str') -> 'bool':
    """Whether :meth:`TestWorkflowSafety.test_no_expression_inside_a_run_script` fails on ``text``."""
    try:
        pairs = scan(text)
    except UnsupportedYAML:
        return True
    return any(path and expression_spliced(path) and '${{' in value for path, value in pairs)


class TestScannerFailsClosed(unittest.TestCase):
    """:func:`scan` refuses what it cannot read, with or without PyYAML installed."""

    def test_each_bypass_trips_the_guard(self) -> None:
        for form, step in BYPASSES.items():
            with self.subTest(form=form):
                self.assertTrue(guard_trips(_STEPS + step), 'the expression in run: went unseen')

    def test_each_bypass_is_refused(self) -> None:
        """Each by the check written for it: with one gone, its form would still fail, on another."""
        # A refusal that ends in the value refused is anchored up to that value.
        scalar, neither, header = map(re.escape, ('not a scalar scan() can read: ',
                                                  'neither a key nor a sequence item: ', 'block scalar header '))
        above = re.escape('continues the scalar on the line above') + '$'
        refusals = {
            'flow-mapping step': scalar,
            'space before the colon': neither,
            'indentation indicator': header,
            'alias': scalar,
            'block header with a comment': header,
            'multi-line plain scalar': above,
            'continuation that looks like an item': above,
            'multi-line quoted scalar': scalar,
            'escaped dollar': scalar,
            'escaped key': neither,
        }
        self.assertEqual(sorted(refusals), sorted(BYPASSES))
        for form, step in BYPASSES.items():
            with self.subTest(form=form):
                self.assertRaisesRegex(UnsupportedYAML, rf'^line \d+: {refusals[form]}', scan, _STEPS + step)

    def test_the_safe_form_is_read(self) -> None:
        # Without this, a scanner that refused everything would pass the two above.
        pairs = scan(_STEPS + SAFE)
        self.assertFalse(guard_trips(_STEPS + SAFE))
        self.assertIn((('jobs', 'j', 'steps', 'env', 'T'), _TITLE), pairs)
        self.assertIn((('jobs', 'j', 'steps', 'run'), 'echo "$T"'), pairs)

    def test_a_tab_in_indentation_is_refused(self) -> None:
        with self.assertRaisesRegex(UnsupportedYAML, '^line 5: tab in indentation$'):
            scan(_STEPS + '      - name: x\n\t        run: echo\n')

    def test_an_expression_in_shell_trips_the_guard(self) -> None:
        pairs = scan(_STEPS + SHELL_BYPASS)
        self.assertIn((('jobs', 'j', 'steps', 'shell'), f'bash {_INPUT} {{0}}'), pairs)
        self.assertEqual(payload_outside_env(pairs), [])
        self.assertTrue(guard_trips(_STEPS + SHELL_BYPASS), 'the expression in shell: went unseen')

    def test_the_safe_shell_form_is_read(self) -> None:
        pairs = scan(_STEPS + SHELL_SAFE)
        self.assertIn((('jobs', 'j', 'steps', 'shell'), 'bash -e {0}'), pairs)
        self.assertIn((('jobs', 'j', 'steps', 'env', 'X'), _INPUT), pairs)
        self.assertFalse(guard_trips(_STEPS + SHELL_SAFE))

    def test_an_expression_in_each_spliced_key_trips_the_guard(self) -> None:
        for form, (text, path) in SPLICED_BYPASSES.items():
            with self.subTest(form=form):
                pairs = scan(text)
                self.assertIn((path, f'--cpus 1 {_INPUT}'), pairs)
                self.assertEqual(payload_outside_env(pairs), [])
                self.assertTrue(guard_trips(text), f'the expression in {path[-1]}: went unseen')

    def test_a_literal_in_each_spliced_key_is_read(self) -> None:
        for form, (text, path) in SPLICED_SAFE.items():
            with self.subTest(form=form):
                self.assertIn((path, '--cpus 1'), scan(text))
                self.assertFalse(guard_trips(text))

    def test_an_env_name_matching_a_spliced_key_is_not_guarded(self) -> None:
        self.assertIn((('jobs', 'j', 'steps', 'env', 'options'), _INPUT), scan(ENV_NAMED_OPTIONS))
        self.assertFalse(guard_trips(ENV_NAMED_OPTIONS))

    def test_the_workflow_is_inside_the_subset(self) -> None:
        self.assertTrue(scan(WORKFLOW.read_text(encoding='utf-8')))


def yaml_pairs(node, path=()):
    """:func:`scan`'s output, computed from :func:`yaml.safe_load` instead."""
    if isinstance(node, dict):
        for key, value in node.items():
            key = 'on' if key is True else str(key)
            yield from yaml_pairs(value, path + (key,))
    elif isinstance(node, list):
        for value in node:
            yield from yaml_pairs(value, path)
    elif node is not None:
        yield path, node.strip() if isinstance(node, str) else str(node)


class TestYAMLAgreesWithTheScanner(unittest.TestCase):
    """The hand-rolled :func:`scan` reads the workflow as PyYAML does.

    The class skips where PyYAML is not installed. It is a cross-check and
    not the guard: :class:`TestScannerFailsClosed` is what holds without it.

    """

    def setUp(self) -> None:
        try:
            import yaml
        except ImportError:  # pragma: no cover
            self.skipTest('PyYAML not installed; scan() fails closed without it (#1060)')
        self.raw = WORKFLOW.read_text(encoding='utf-8')
        self.doc = yaml.safe_load(self.raw)

    def test_same_scalars(self) -> None:
        def norm(pairs):
            return sorted((path, ' '.join(str(value).split()).lower()) for path, value in pairs)
        self.assertEqual(norm(scan(self.raw)), norm(yaml_pairs(self.doc)))

    def test_each_bypass_is_real(self) -> None:
        # Each fixture really does put the expression into a run: script, so
        # TestScannerFailsClosed is testing bypasses and not malformed YAML.
        import yaml
        for form, step in BYPASSES.items():
            with self.subTest(form=form):
                runs = [value for path, value in yaml_pairs(yaml.safe_load(_STEPS + step))
                        if path[-1] == 'run']
                self.assertTrue(any('${{' in value for value in runs), runs)

    def test_the_shell_fixtures_are_real(self) -> None:
        import yaml
        for step, want in ((SHELL_BYPASS, f'bash {_INPUT} {{0}}'), (SHELL_SAFE, 'bash -e {0}')):
            with self.subTest(step=step):
                self.assertIn((('jobs', 'j', 'steps', 'shell'), want),
                              list(yaml_pairs(yaml.safe_load(_STEPS + step))))

    def test_the_spliced_key_fixtures_are_real(self) -> None:
        import yaml
        fixtures = [(text, path, f'--cpus 1 {_INPUT}') for text, path in SPLICED_BYPASSES.values()]
        fixtures += [(text, path, '--cpus 1') for text, path in SPLICED_SAFE.values()]
        fixtures.append((ENV_NAMED_OPTIONS, ('jobs', 'j', 'steps', 'env', 'options'), _INPUT))
        for text, path, want in fixtures:
            with self.subTest(text=text):
                pairs = list(yaml_pairs(yaml.safe_load(text)))
                self.assertIn((path, want), pairs)
                self.assertEqual(sorted(scan(text)), sorted(pairs))

    def test_no_step_uses_an_action(self) -> None:
        self.assertIn('pull_request_target', self.doc.get('on', self.doc.get(True)))
        for name, job in self.doc['jobs'].items():
            for step in job['steps']:
                with self.subTest(job=name, step=step.get('name')):
                    self.assertNotIn('uses', step)


PROJECT = 'PVT_kwHOAO8M8c4Bl2gH'
FIELD = 'PVTSSF_lAHOAO8M8c4Bl2gHzhkhthA'
OPTIONS = {name: f'opt-{i}' for i, name in enumerate(project_status.STATUSES)}
REPO = 'JarryShaw/PyPCAPKit'

#: The repository's issue statuses, by name, with the issue state each gives.
PLANNING = {'Backlog': 'OPEN', 'Todo': 'OPEN', 'In progress': 'OPEN', 'In review': 'OPEN',
            'Done': 'CLOSED', 'Not planned': 'CLOSED', 'Duplicate': 'CLOSED'}
STATUS_IDS = {name: f'IS_{i}' for i, name in enumerate(PLANNING)}


def item(number, *labels, state='OPEN', kind='Issue', on_board=None, milestone=None, links=(),
         base='develop', closes=()):
    """A GraphQL item node; ``on_board`` is its current Status, or None if absent.

    An issue has a ``milestone`` title and ``links``, ``(state, is_draft)`` of each
    linked pull request; a pull request has its ``base`` branch and the issues it
    ``closes``, each a number or a ``(repository, number)``.

    """
    nodes = []
    if on_board is not None:
        nodes.append({'id': f'PVTI_{number}', 'project': {'id': PROJECT},
                      'fieldValueByName': {'optionId': OPTIONS[on_board]} if on_board else None})
    node = {'__typename': kind, 'id': f'node-{number}', 'number': number, 'state': state,
            'labels': {'nodes': [{'name': label} for label in labels]},
            'projectItems': {'nodes': nodes}}
    if kind == 'Issue':
        node['milestone'] = None if milestone is None else {'title': milestone}
        node['closedByPullRequestsReferences'] = {'nodes': [{'state': s, 'isDraft': d} for s, d in links]}
    else:
        refs = [ref if isinstance(ref, tuple) else (REPO, ref) for ref in closes]
        node['baseRefName'] = base
        node['closingIssuesReferences'] = {'nodes': [{'number': n, 'repository': {'nameWithOwner': r}}
                                                     for r, n in refs]}
    return node


class FakeGraphQL:
    """Answers the script's queries from fixtures and records its mutations.

    ``mutations`` holds the board's, ``issue_writes`` the issue statuses set and the
    issues closed, and ``reads`` the name of every other query the issue status
    needed. ``statuses`` is each issue's current status by name; ``fail`` names the
    reads that raise as ``gh`` does on a GraphQL error.

    """

    def __init__(self, items, project_id=PROJECT, field_id=FIELD, options=None, issue_count=None, *,
                 statuses=None, planning=PLANNING, can_set=True, live_state=None, closed_meanwhile=None,
                 milestones=TODAY_LINES, tags=TODAY_TAGS, more_milestones=False, default_branch='main', fail=(),
                 search_page=None):
        self.issue_count = issue_count
        #: Search's page size, all on one page where None.
        self.search_page = search_page
        self.items = {it['number']: it for it in items}
        self.by_id = {it['id']: it for it in items}
        self.project_id = project_id
        self.field_id = field_id
        self.options = OPTIONS if options is None else options
        self.statuses = dict(statuses or {})
        self.planning = planning
        self.can_set = can_set
        self.live_state = dict(live_state or {})
        self.closed_meanwhile = dict(closed_meanwhile or {})
        self.milestones = milestones
        self.tags = tags
        self.more_milestones = more_milestones
        self.default_branch = default_branch
        self.fail = set(fail)
        self.mutations = []
        self.issue_writes = []
        self.reads = []
        self.searches = []

    def read(self, name):
        self.reads.append(name)
        if name in self.fail:
            raise RuntimeError(f'gh api graphql failed (1): {name} refused')

    def __call__(self, query, variables):
        # GitHub refuses a variable the query does not declare, and a declared non-null one not sent.
        header = re.search(r'^(?:query|mutation)\((.*)\) \{$', query, re.MULTILINE)
        declared = dict(re.findall(r'\$(\w+): (\w+!?)(?=,|$)', header[1] if header else ''))
        required = {name for name, kind in declared.items() if kind.endswith('!')}
        assert required <= variables.keys() <= declared.keys(), (sorted(variables), declared)
        if 'user(login' in query:
            return {'user': {'projectV2': {'id': self.project_id}}}
        if 'node(id: $project)' in query:
            return {'node': {'field': {'id': self.field_id, 'options': [
                {'id': oid, 'name': name} for name, oid in self.options.items()]}}}
        if 'setIssueStatus' in query:
            return self.set_status(variables['issue'], variables['status'])
        if 'closeIssue' in query:
            self.issue_writes.append(('close', variables['issue'], variables['reason'], variables['duplicate']))
            return {'closeIssue': {'issue': {'state': 'CLOSED'}}}
        if 'planningStatuses' in query:
            self.read('planning')
            nodes = None if self.planning is None else [
                {'id': STATUS_IDS.get(name, f'IS_{name}'), 'name': name, 'category': {'state': state}}
                for name, state in self.planning.items()]
            return {'repository': {'planningStatuses': None if nodes is None else {'nodes': nodes}}}
        if 'milestones(' in query:
            self.read('milestones')
            return {'repository': {'milestones': {'pageInfo': {'hasNextPage': self.more_milestones}, 'nodes': [
                {'title': title, 'state': state} for title, state in self.milestones]}}}
        if 'ref(qualifiedName' in query:
            self.read('tags')
            return {'repository': {key.replace('q', 't'): {'id': 'REF'} if value[len('refs/tags/'):] in self.tags
                                   else None for key, value in variables.items() if key.startswith('q')}}
        if 'defaultBranchRef' in query:
            self.read('default branch')
            return {'repository': {'defaultBranchRef': {'name': self.default_branch}}}
        if 'viewerCanSetStatus' in query:
            it = self.by_id[variables['id']]
            self.read('issue status')
            name = self.statuses.get(it['number'])
            return {'node': {'state': self.live_state.get(it['number'], it['state']),
                             'viewerCanSetStatus': self.can_set,
                             'status': None if name is None else {'id': STATUS_IDS[name]},
                             'closes': {'totalCount': 0}}}
        if 'issueOrPullRequest' in query:
            return {'repository': {'issueOrPullRequest': self.items.get(variables['number'])}}
        if 'search(' in query:
            self.searches.append(variables['q'])
            want_open = 'is:open' in variables['q']
            nodes = [it for it in self.items.values() if (it['state'] == 'OPEN') == want_open]
            count = len(nodes) if self.issue_count is None else self.issue_count
            assert self.searches.count(variables['q']) <= len(nodes) + 1, 'the search reads a page again'
            start = int(variables['after'] or 0)
            end = len(nodes) if self.search_page is None else start + self.search_page
            return {'search': {'issueCount': count, 'nodes': nodes[start:end],
                               'pageInfo': {'hasNextPage': end < len(nodes), 'endCursor': str(end)}}}
        if 'addProjectV2ItemById' in query:
            self.mutations.append(('add', variables['content']))
            return {'addProjectV2ItemById': {'item': {'id': 'PVTI_new'}}}
        if 'updateProjectV2ItemFieldValue' in query:
            self.mutations.append(('set', variables['item'], variables['option']))
            return {'updateProjectV2ItemFieldValue': {'projectV2Item': {'id': variables['item']}}}
        raise AssertionError(f'unexpected query: {query[:80]!r}')

    def set_status(self, issue, status):
        """``setIssueStatus``; an issue in ``closed_meanwhile`` was closed since its read, and is reopened."""
        self.issue_writes.append(('status', issue, status))
        number = self.by_id[issue]['number']
        self.statuses[number] = next(name for name, sid in STATUS_IDS.items() if sid == status)
        closes, last = 0, []
        if number in self.closed_meanwhile:
            reason, duplicate = self.closed_meanwhile[number]
            closes, last = 1, [{'stateReason': reason, 'duplicateOf': duplicate and {'id': duplicate}}]
        return {'setIssueStatus': {'issue': {'state': 'OPEN', 'closes': {'totalCount': closes},
                                             'last': {'nodes': last}}}}


class TestGhGraphQL(unittest.TestCase):
    """:func:`util.project_status.gh_graphql` sends the request on standard input and returns its ``data``."""

    def test_the_data_or_the_failure(self) -> None:
        answered = subprocess.CompletedProcess(['gh'], 0, stdout='{"data": {"a": 1}}', stderr='')
        refused = subprocess.CompletedProcess(['gh'], 1, stdout='', stderr='gh: Bad credentials (HTTP 401)\n')
        with mock.patch.object(project_status.subprocess, 'run', side_effect=[answered, refused]) as run:
            self.assertEqual(project_status.gh_graphql('{ a }', {'x': 1}), {'a': 1})
            with self.assertRaisesRegex(RuntimeError, r'^gh api graphql failed \(1\): gh: Bad credentials'):
                project_status.gh_graphql('{ a }', {})
        self.assertEqual(run.call_args_list[0].args, (['gh', 'api', 'graphql', '--input', '-'],))
        self.assertEqual(run.call_args_list[0].kwargs['input'], '{"query": "{ a }", "variables": {"x": 1}}')


class TestBoardSync(unittest.TestCase):
    """The script against a fake endpoint: what it mutates, and when it skips."""

    def run_main(self, argv, fake, token='x'):
        env = {'GH_TOKEN': token} if token else {}
        out = io.StringIO()
        with mock.patch.dict(os.environ, env, clear=True), contextlib.redirect_stdout(out):
            code = project_status.main(argv + ['--repo', 'JarryShaw/PyPCAPKit'], graphql=fake,
                                       today=datetime.date(2026, 10, 5))
        return code, out.getvalue()

    def test_a_mode_is_required(self) -> None:
        """#4360: neither ``--item`` nor ``--reconcile`` exits 2, before any query."""
        calls = []  # type: list[object]
        with self.assertRaises(SystemExit) as caught, contextlib.redirect_stderr(io.StringIO()):
            self.run_main([], lambda *args, **kwargs: calls.append(args))
        self.assertEqual((caught.exception.code, calls), (2, []))

    def test_missing_token_skips_with_a_notice(self) -> None:
        fake = FakeGraphQL([item(1, 'wip')])
        code, out = self.run_main(['--item', '1'], fake, token=None)
        self.assertEqual(code, 0)
        self.assertIn('::notice', out)
        self.assertEqual(fake.mutations, [])

    def test_the_repo_is_github_repository_else_this_one(self) -> None:
        for env, expected in (({'GITHUB_REPOSITORY': 'o/r'}, 'o/r'), ({}, 'JarryShaw/PyPCAPKit'),
                              ({'GITHUB_REPOSITORY': ''}, 'JarryShaw/PyPCAPKit')):
            fake = FakeGraphQL([item(5, 'wip', on_board='WIP')])
            with self.subTest(env=env), mock.patch.dict(os.environ, dict(env, GH_TOKEN='x'), clear=True), \
                    mock.patch.object(project_status, 'fetch_item', side_effect=LookupError) as fetch:
                self.assertRaises(LookupError, project_status.main, ['--item', '5'], graphql=fake)
                self.assertEqual(fetch.call_args.args[1:], (expected, 5))

    def test_item_status_is_corrected(self) -> None:
        fake = FakeGraphQL([item(5, 'wip', 'needs: decision', on_board='WIP')])
        code, _ = self.run_main(['--item', '5'], fake)
        self.assertEqual(code, 0)
        self.assertEqual(fake.mutations, [('set', 'PVTI_5', OPTIONS['Needs decision'])])

    def test_item_already_right_is_left_alone(self) -> None:
        fake = FakeGraphQL([item(5, 'blocked', on_board='Blocked')])
        self.run_main(['--item', '5'], fake)
        self.assertEqual(fake.mutations, [])

    def test_item_not_on_the_board_is_added_first(self) -> None:
        fake = FakeGraphQL([item(7, kind='PullRequest')])
        self.run_main(['--item', '7'], fake)
        self.assertEqual(fake.mutations, [('add', 'node-7'), ('set', 'PVTI_new', OPTIONS['In review'])])

    def test_item_without_a_status_is_set(self) -> None:
        fake = FakeGraphQL([item(8, on_board='')])
        self.run_main(['--item', '8'], fake)
        self.assertEqual(fake.mutations, [('set', 'PVTI_8', OPTIONS['Pending'])])

    def test_merged_is_done(self) -> None:
        fake = FakeGraphQL([item(9, 'wip', state='MERGED', kind='PullRequest', on_board='In review')])
        _, out = self.run_main(['--item', '9'], fake)
        self.assertEqual(fake.mutations, [('set', 'PVTI_9', OPTIONS['Done'])])
        # #4360: a board write alone counts as a change.
        self.assertIn('1 of 1 item(s) changed', out)

    def test_dry_run_mutates_nothing(self) -> None:
        fake = FakeGraphQL([item(5, 'wip', on_board='Pending')])
        _, out = self.run_main(['--item', '5', '--dry-run'], fake)
        self.assertEqual(fake.mutations, [])
        self.assertEqual(fake.issue_writes, [])
        self.assertIn("would set Status to 'WIP'", out)
        self.assertIn("would set issue status to 'In progress'", out)

    def test_an_issue_with_a_ready_pull_request_linked_is_in_review(self) -> None:
        for links, want in (([READY], [('set', 'PVTI_6', OPTIONS['In review'])]), ([DRAFT], []), ([MERGED], [])):
            with self.subTest(links=links):
                fake = FakeGraphQL([item(6, 'wip', on_board='WIP', links=links)])
                self.run_main(['--item', '6'], fake)
                self.assertEqual(fake.mutations, want)

    def test_reconcile_covers_open_and_recently_closed(self) -> None:
        fake = FakeGraphQL([item(1, 'wip', on_board='Pending'),
                            item(2, state='CLOSED', on_board='Blocked'),
                            item(3, 'blocked', on_board='Blocked')])
        self.run_main(['--reconcile'], fake)
        self.assertEqual(fake.searches, ['repo:JarryShaw/PyPCAPKit is:open',
                                         'repo:JarryShaw/PyPCAPKit is:closed closed:>=2026-09-28'])
        self.assertEqual(fake.mutations, [('set', 'PVTI_1', OPTIONS['WIP']),
                                          ('set', 'PVTI_2', OPTIONS['Done'])])

    def test_a_reconcile_dates_its_closed_search_from_today_by_default(self) -> None:
        """#4360: the nightly run passes no ``today``, so the recently closed are counted back from the current
        date."""
        fake = FakeGraphQL([item(1, 'wip', on_board='Pending')])
        before = datetime.date.today()
        with mock.patch.dict(os.environ, {'GH_TOKEN': 'x'}, clear=True), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(project_status.main(['--reconcile', '--repo', REPO], graphql=fake), 0)
        since = {(day - datetime.timedelta(days=project_status.RECENT_DAYS)).isoformat()
                 for day in (before, datetime.date.today())}
        self.assertIn(fake.searches[1], {f'repo:{REPO} is:closed closed:>={day}' for day in since})

    def test_a_complete_reconcile_does_not_warn(self) -> None:
        _, out = self.run_main(['--reconcile'], FakeGraphQL([item(1, on_board='Pending')]))
        self.assertNotIn('::warning', out)

    def test_a_reconcile_reads_every_page(self) -> None:
        """Search answers a page at a time; each is read after the last one's cursor, and every item synced."""
        fake = FakeGraphQL([item(number, 'wip', on_board='Pending') for number in range(1, 6)], search_page=2)
        code, out = self.run_main(['--reconcile'], fake)
        self.assertEqual(code, 0)
        self.assertNotIn('::warning', out)
        self.assertEqual([mutation for mutation in fake.mutations if mutation[0] == 'set'],
                         [('set', f'PVTI_{number}', OPTIONS['WIP']) for number in range(1, 6)])

    def test_a_search_returning_all_it_matched_at_the_cap_is_whole(self) -> None:
        fake = FakeGraphQL([item(1, 'wip', on_board='Pending')])
        with mock.patch.object(project_status, 'SEARCH_LIMIT', 1):
            code, out = self.run_main(['--reconcile'], fake)
        self.assertEqual(code, 0)
        self.assertNotIn('::warning', out)

    def test_a_truncated_reconcile_warns(self) -> None:
        # Search returns at most 1000 results; issueCount still says how many matched.
        for count in (1001, 5):
            with self.subTest(issue_count=count):
                fake = FakeGraphQL([item(1, 'wip', on_board='Pending')], issue_count=count)
                code, out = self.run_main(['--reconcile'], fake)
                self.assertEqual(code, 0)
                self.assertIn('::warning', out)
                self.assertIn('partial', out)
                # The items that did come back are still synced.
                self.assertIn(('set', 'PVTI_1', OPTIONS['WIP']), fake.mutations)

    def test_a_recreated_board_is_refused(self) -> None:
        fake = FakeGraphQL([item(1)], project_id='PVT_other')
        with self.assertRaisesRegex(RuntimeError, 'recreated'):
            self.run_main(['--item', '1'], fake)

    def test_a_missing_option_is_refused(self) -> None:
        options = {k: v for k, v in OPTIONS.items() if k != 'WIP'}
        fake = FakeGraphQL([item(1)], options=options)
        with self.assertRaisesRegex(RuntimeError, 'WIP'):
            self.run_main(['--item', '1'], fake)
        self.assertEqual(fake.mutations, [])

    def test_a_status_field_that_is_not_single_select_is_refused(self) -> None:
        """No field of the name, or one of another type, which the query's fragment answers with no fields."""
        for label, field in (('no field', None), ('a text field', {})):
            with self.subTest(case=label):
                fake = FakeGraphQL([item(1)])

                def graphql(query, variables, fake=fake, field=field):
                    if 'node(id: $project)' in query:
                        return {'node': {'field': field}}
                    return fake(query, variables)

                with self.assertRaisesRegex(RuntimeError, f"^no single-select 'Status' field on {PROJECT}$"):
                    self.run_main(['--item', '1'], graphql)
                self.assertEqual(fake.mutations, [])

    def test_a_board_that_cannot_be_read_is_refused_by_name(self) -> None:
        """No such user, or no such project or one the token cannot read, which the API answers with ``null``."""
        for label, user in (('no user', None), ('no project', {'projectV2': None})):
            with self.subTest(case=label):
                fake = FakeGraphQL([item(1)])

                def graphql(query, variables, fake=fake, user=user):
                    if 'user(login' in query:
                        return {'user': user}
                    return fake(query, variables)

                with self.assertRaisesRegex(RuntimeError, '^project JarryShaw/2 not found or not readable$'):
                    self.run_main(['--item', '1'], graphql)
                self.assertEqual(fake.mutations, [])

    def test_an_item_that_cannot_be_read_is_refused_by_name(self) -> None:
        """No such repository, or no such issue or pull request in it."""
        for label, repository in (('no repository', None), ('no item', {'issueOrPullRequest': None})):
            with self.subTest(case=label):
                fake = FakeGraphQL([item(5)])

                def graphql(query, variables, fake=fake, repository=repository):
                    if 'issueOrPullRequest' in query:
                        return {'repository': repository}
                    return fake(query, variables)

                with self.assertRaisesRegex(RuntimeError, f'^{re.escape(REPO)}#5 not found$'):
                    self.run_main(['--item', '5'], graphql)
                self.assertEqual(fake.mutations, [])

    def test_option_ids_come_from_the_api(self) -> None:
        options = {name: f'live-{name}' for name in project_status.STATUSES}
        fake = FakeGraphQL([item(4, 'blocked', on_board=None)], options=options)
        self.run_main(['--item', '4'], fake)
        self.assertEqual(fake.mutations[-1], ('set', 'PVTI_new', 'live-Blocked'))


class TestIssueStatusSync(unittest.TestCase):
    """The script against a fake endpoint: which issue statuses it writes, and when it leaves one (#3558)."""

    run_main = TestBoardSync.run_main

    def test_a_status_that_differs_is_written(self) -> None:
        fake = FakeGraphQL([item(3, 'wip', on_board='WIP')], statuses={3: 'Backlog'})
        code, out = self.run_main(['--item', '3'], fake)
        self.assertEqual(code, 0)
        self.assertEqual(fake.issue_writes, [('status', 'node-3', STATUS_IDS['In progress'])])
        self.assertEqual(out, "#3: set issue status to 'In progress'\n1 of 1 item(s) changed\n")

    def test_an_equal_status_is_left_alone(self) -> None:
        fake = FakeGraphQL([item(3, 'wip', on_board='WIP')], statuses={3: 'In progress'})
        _, out = self.run_main(['--item', '3'], fake)
        self.assertEqual(fake.issue_writes, [])
        self.assertEqual(out, '0 of 1 item(s) changed\n')

    def test_a_closed_issue_is_never_written(self) -> None:
        # Closed when fetched: not even read again. Closed since: read, not written.
        fake = FakeGraphQL([item(3, 'wip', state='CLOSED', on_board='Done')])
        self.run_main(['--item', '3'], fake)
        self.assertEqual((fake.issue_writes, fake.reads), ([], []))
        fake = FakeGraphQL([item(3, 'wip', on_board='WIP')], live_state={3: 'CLOSED'})
        self.run_main(['--item', '3'], fake)
        self.assertEqual(fake.issue_writes, [])
        self.assertIn('issue status', fake.reads)

    def test_a_pull_request_has_no_issue_status(self) -> None:
        fake = FakeGraphQL([item(7, kind='PullRequest', on_board='In review')])
        self.run_main(['--item', '7'], fake)
        self.assertEqual((fake.issue_writes, fake.reads), ([], []))

    def test_nothing_is_written_where_the_token_may_not(self) -> None:
        fake = FakeGraphQL([item(1, 'wip', on_board='WIP'), item(2, on_board='Pending')], can_set=False)
        code, out = self.run_main(['--reconcile'], fake)
        self.assertEqual((code, fake.issue_writes), (0, []))
        self.assertEqual([line for line in out.splitlines() if line.startswith('::')],
                         ['::warning title=Project Status::the token may not set issue statuses, so none was '
                          'written.'])

    def test_a_status_that_would_close_the_issue_is_refused(self) -> None:
        planning = dict(PLANNING, **{'In progress': 'CLOSED'})
        fake = FakeGraphQL([item(1, 'wip', on_board='Pending')], planning=planning)
        code, out = self.run_main(['--item', '1'], fake)
        self.assertEqual(code, 0)
        self.assertEqual(fake.issue_writes, [])
        self.assertIn("::warning title=Project Status::issue statuses not synced: issue status In progress would "
                      'close an issue, so none is written', out)
        self.assertEqual(fake.mutations, [('set', 'PVTI_1', OPTIONS['WIP'])])

    def test_a_missing_status_is_refused(self) -> None:
        planning = {name: state for name, state in PLANNING.items() if name != 'Todo'}
        fake = FakeGraphQL([item(1, 'pending', on_board='Pending')], planning=planning)
        _, out = self.run_main(['--item', '1'], fake)
        self.assertEqual(fake.issue_writes, [])
        self.assertIn('has no issue status named Todo', out)

    def test_a_preview_error_warns_and_the_board_still_syncs(self) -> None:
        for fail, warning in (
                ('planning', 'issue statuses not synced: gh api graphql failed (1): planning refused'),
                ('issue status', 'issue status not synced for #1, #2: gh api graphql failed (1): issue status '
                                 'refused')):
            with self.subTest(fail=fail):
                fake = FakeGraphQL([item(1, 'wip', on_board='Pending'), item(2, 'blocked', on_board='Pending')],
                                   fail={fail})
                code, out = self.run_main(['--reconcile'], fake)
                self.assertEqual(code, 0)
                self.assertEqual(fake.mutations, [('set', 'PVTI_1', OPTIONS['WIP']),
                                                  ('set', 'PVTI_2', OPTIONS['Blocked'])])
                self.assertEqual(fake.issue_writes, [])
                self.assertEqual([line for line in out.splitlines() if line.startswith('::')],
                                 [f'::warning title=Project Status::{warning}'])
                # A failed status lookup is not tried again for the next issue.
                self.assertEqual(fake.reads.count('planning'), 1)

    def test_statuses_the_token_cannot_read(self) -> None:
        fake = FakeGraphQL([item(1, 'wip', on_board='WIP')], planning=None)
        _, out = self.run_main(['--item', '1'], fake)
        self.assertEqual(fake.issue_writes, [])
        self.assertIn('issue statuses not synced: JarryShaw/PyPCAPKit has no issue statuses this token can read',
                      out)

    def test_a_write_that_reopened_an_issue_closes_it_again(self) -> None:
        cases = [
            (('NOT_PLANNED', None), ('close', 'node-3', 'NOT_PLANNED', None), 'NOT_PLANNED'),
            (('DUPLICATE', 'node-9'), ('close', 'node-3', 'DUPLICATE', 'node-9'), 'DUPLICATE'),
            ((None, None), ('close', 'node-3', None, None), 'no reason'),
            # A reason closeIssue does not take is left out.
            (('REOPENED', None), ('close', 'node-3', None, None), 'no reason'),
        ]
        for closed, close, reason in cases:
            with self.subTest(closed=closed):
                fake = FakeGraphQL([item(3, 'wip', on_board='WIP')], closed_meanwhile={3: closed})
                _, out = self.run_main(['--item', '3'], fake)
                self.assertEqual(fake.issue_writes, [('status', 'node-3', STATUS_IDS['In progress']), close])
                self.assertIn('::warning title=Project Status::#3 closed while its status was being set, which '
                              f'reopened it; closed it again ({reason}).', out)

    def test_a_write_that_left_an_issue_closed_closes_nothing(self) -> None:
        fake = FakeGraphQL([item(3, 'wip', on_board='WIP')], closed_meanwhile={3: ('COMPLETED', None)})
        reopened = fake.set_status

        def set_status(issue, status):
            answer = reopened(issue, status)
            answer['setIssueStatus']['issue']['state'] = 'CLOSED'
            return answer

        fake.set_status = set_status
        _, out = self.run_main(['--item', '3'], fake)
        self.assertEqual(fake.issue_writes, [('status', 'node-3', STATUS_IDS['In progress'])])
        self.assertNotIn('closed it again', out)

    def test_a_pull_request_syncs_the_issues_it_closes(self) -> None:
        fake = FakeGraphQL([item(10, kind='PullRequest', on_board='In review', closes=(11,)),
                            item(11, 'wip', on_board='WIP', links=[READY])], statuses={11: 'In progress'})
        _, out = self.run_main(['--item', '10'], fake)
        self.assertEqual(fake.mutations, [('set', 'PVTI_11', OPTIONS['In review'])])
        self.assertEqual(fake.issue_writes, [('status', 'node-11', STATUS_IDS['In review'])])
        self.assertTrue(out.endswith('1 of 2 item(s) changed\n'), out)

    def test_a_merge_into_the_default_branch_leaves_its_issues_status(self) -> None:
        # GitHub closes the issues as the merge lands; an open status would reopen them.
        # An open one into it closes none, so its issues are synced.
        for state, base, board, writes in (
                ('MERGED', 'main', 'Done', []),
                ('MERGED', 'develop', 'Done', [('status', 'node-11', STATUS_IDS['In progress'])]),
                ('OPEN', 'main', 'In review', [('status', 'node-11', STATUS_IDS['In progress'])])):
            with self.subTest(state=state, base=base):
                fake = FakeGraphQL([item(10, kind='PullRequest', state=state, base=base, on_board=board,
                                         closes=(11,)),
                                    item(11, 'wip', on_board='Pending', links=[MERGED])], statuses={11: 'In review'})
                self.run_main(['--item', '10'], fake)
                self.assertEqual(fake.issue_writes, writes)
                self.assertEqual(fake.mutations, [('set', 'PVTI_11', OPTIONS['WIP'])])

    def test_an_issue_of_another_repository_is_not_synced(self) -> None:
        fake = FakeGraphQL([item(10, kind='PullRequest', on_board='In review', closes=(('other/repo', 11),)),
                            item(11, 'wip', on_board='Pending')])
        _, out = self.run_main(['--item', '10'], fake)
        self.assertEqual((fake.mutations, fake.issue_writes), ([], []))
        self.assertEqual(out, '0 of 1 item(s) changed\n')

    def test_dry_run_writes_nothing(self) -> None:
        fake = FakeGraphQL([item(3, 'blocked', on_board='Blocked', milestone='PyPCAPKit v1.10')])
        _, out = self.run_main(['--reconcile', '--dry-run'], fake)
        self.assertEqual((fake.mutations, fake.issue_writes), ([], []))
        self.assertEqual(out, "#3: would set issue status to 'Todo'\n1 of 1 item(s) changed\n")

    def test_a_started_line_gives_todo(self) -> None:
        fake = FakeGraphQL([item(4, 'blocked', on_board='Blocked', milestone='PyPCAPKit v1.10'),
                            item(5, 'needs: decision', on_board='Needs decision', milestone='PyPCAPKit v1.10'),
                            item(6, 'blocked', on_board='Blocked', milestone='PyPCAPKit v1.11'),
                            item(7, 'blocked', on_board='Blocked')])
        self.run_main(['--reconcile'], fake)
        self.assertEqual(fake.issue_writes, [('status', 'node-4', STATUS_IDS['Todo']),
                                             ('status', 'node-5', STATUS_IDS['Todo']),
                                             ('status', 'node-6', STATUS_IDS['Backlog']),
                                             ('status', 'node-7', STATUS_IDS['Backlog'])])
        # Read once for the run, however many issues need it.
        self.assertEqual((fake.reads.count('milestones'), fake.reads.count('tags')), (1, 1))

    def test_the_lines_are_read_only_where_they_decide(self) -> None:
        for issue in (item(1, 'wip', on_board='WIP', milestone='PyPCAPKit v1.11'),
                      item(1, 'pending', on_board='Pending', milestone='PyPCAPKit v1.11'),
                      item(1, on_board='Pending', milestone='PyPCAPKit v1.11', links=[DRAFT]),
                      item(1, 'blocked', on_board='Blocked')):
            with self.subTest(issue=issue):
                fake = FakeGraphQL([issue])
                self.run_main(['--item', '1'], fake)
                self.assertNotIn('milestones', fake.reads)
                self.assertEqual(len(fake.issue_writes), 1)

    def test_milestones_past_one_page_are_warned_about(self) -> None:
        fake = FakeGraphQL([item(4, 'blocked', on_board='Blocked', milestone='PyPCAPKit v1.10')], more_milestones=True)
        _, out = self.run_main(['--item', '4'], fake)
        self.assertIn('::warning title=Project Status::more milestones than one page holds; the started lines are '
                      'read from the first page only.', out)
        self.assertEqual(fake.issue_writes, [('status', 'node-4', STATUS_IDS['Todo'])])

    def test_no_line_milestones_read_no_tags(self) -> None:
        fake = FakeGraphQL([item(4, 'blocked', on_board='Blocked', milestone='Someday')],
                           milestones=[('Someday', 'OPEN')])
        _, out = self.run_main(['--item', '4'], fake)
        self.assertNotIn('tags', fake.reads)
        self.assertIn("milestone 'Someday' names no release line", out)
        self.assertEqual(fake.issue_writes, [('status', 'node-4', STATUS_IDS['Backlog'])])

    def test_a_failed_line_read_is_not_retried(self) -> None:
        fake = FakeGraphQL([item(4, 'blocked', on_board='Blocked', milestone='PyPCAPKit v1.10'),
                            item(5, 'blocked', on_board='Blocked', milestone='PyPCAPKit v1.11'),
                            item(6, 'wip', on_board='WIP')], fail={'milestones'})
        code, out = self.run_main(['--reconcile'], fake)
        self.assertEqual(code, 0)
        self.assertEqual(fake.reads.count('milestones'), 1)
        # Neither line's issue is guessed at Backlog; the one the line does not decide is written.
        self.assertEqual(fake.issue_writes, [('status', 'node-6', STATUS_IDS['In progress'])])
        self.assertIn('::warning title=Project Status::issue status not synced for #4, #5: gh api graphql failed '
                      '(1): milestones refused', out)


class TestTheWorkflowCommands(unittest.TestCase):
    """#2047: the whole of what the script prints, byte for byte, its annotations through util/_actions.py."""

    def run_main(self, argv, fake, token='x'):
        env = {} if token is None else {'GH_TOKEN': token}
        out = io.StringIO()
        with mock.patch.dict(os.environ, env, clear=True), contextlib.redirect_stdout(out):
            code = project_status.main(argv, graphql=fake, today=datetime.date(2026, 10, 5))
        return code, out.getvalue()

    def test_a_missing_token(self) -> None:
        fake = FakeGraphQL([item(1, 'wip')])
        for token in (None, ''):
            with self.subTest(token=token):
                self.assertEqual(self.run_main(['--item', '1'], fake, token=token),
                                 (0, '::notice title=Project Status::GH_TOKEN is not set (the PROJECT_TOKEN secret '
                                     'is missing), so the project board was not updated.\n'))

    def test_a_truncated_reconcile(self) -> None:
        """One warning per search, then the sync's own lines; ``:`` and ``,`` in a message are as written."""
        fake = FakeGraphQL([item(1, 'wip', on_board='Pending')], issue_count=1001)
        self.assertEqual(self.run_main(['--reconcile', '--repo', 'JarryShaw/PyPCAPKit'], fake), (0, (
            "::warning title=Project Status::search 'repo:JarryShaw/PyPCAPKit is:open' matched 1001 item(s) but "
            'returned 1; this reconcile is partial (search caps at 1000).\n'
            "::warning title=Project Status::search 'repo:JarryShaw/PyPCAPKit is:closed closed:>=2026-09-28' "
            'matched 1001 item(s) but returned 0; this reconcile is partial (search caps at 1000).\n'
            "#1: set Status to 'WIP'\n"
            "#1: set issue status to 'In progress'\n"
            '1 of 1 item(s) changed\n')))

    def test_a_percent_in_the_repository_is_escaped(self) -> None:
        """Escaped all the same, though ``%`` is not in a repository name GitHub allows."""
        fake = FakeGraphQL([], issue_count=1)
        code, printed = self.run_main(['--reconcile', '--repo', 'o/50%'], fake)
        self.assertEqual(code, 0)
        self.assertEqual(printed.splitlines()[0], "::warning title=Project Status::search 'repo:o/50%25 is:open' "
                                                  'matched 1 item(s) but returned 0; this reconcile is partial '
                                                  '(search caps at 1000).')


#: The stand-in ``gh``: the contents API answered from the tree at :data:`ROOT`
#: for the ref ``$FAKE_REF``, logged to ``$FAKE_LOG``; GraphQL refused.
FAKE_GH = '''\
import os, pathlib, sys

with open(os.environ['FAKE_LOG'], 'a', encoding='utf-8') as log:
    log.write(' '.join(sys.argv[1:]) + '\\n')
if sys.argv[1:3] == ['api', 'graphql']:
    sys.exit('gh: no network here')
path, _, ref = sys.argv[-1].partition('?ref=')
prefix = 'repos/' + os.environ['GITHUB_REPOSITORY'] + '/contents/'
if sys.argv[1:4] != ['api', '-H', 'Accept: application/vnd.github.raw'] or not path.startswith(prefix) \\
        or ref != os.environ['FAKE_REF']:
    sys.exit('unexpected: %r' % (sys.argv[1:],))
sys.stdout.write((pathlib.Path(os.environ['FAKE_ROOT']) / path[len(prefix):]).read_text(encoding='utf-8'))
'''


class TestTheStepRunsTheFetchedScript(unittest.TestCase):
    """#2047: the step fetches util/_actions.py beside the script, at the same ref, and the script imports it."""

    def setUp(self) -> None:
        if os.name == 'nt' or shutil.which('bash') is None:  # pragma: no cover
            self.skipTest('the step is a bash script')
        tmp = tempfile.TemporaryDirectory(prefix='pcapkit-2047-')  # pylint: disable=consider-using-with
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name)
        self.bin = self.tmp / 'bin'
        self.bin.mkdir()
        (self.bin / 'gh.py').write_text(FAKE_GH, encoding='utf-8')
        for name, text in (('gh', f'#!/bin/sh\nexec "{sys.executable}" "{self.bin / "gh.py"}" "$@"\n'),
                           ('python3', f'#!/bin/sh\nexec "{sys.executable}" -B "$@"\n')):
            (self.bin / name).write_text(text, encoding='utf-8')
            (self.bin / name).chmod(0o755)
        self.temp = self.tmp / 'runner-temp'
        self.temp.mkdir()
        self.log = self.tmp / 'gh.log'
        [self.script] = [value for path, value in scan(WORKFLOW.read_text(encoding='utf-8')) if path[-1] == 'run']
        env = {key: value for key, value in os.environ.items() if not key.startswith(('GITHUB_', 'GH_', 'PYTHON'))}
        self.env = dict(env, PATH=f'{self.bin}{os.pathsep}{env.get("PATH", "")}', GH_TOKEN='x', ITEM='7',
                        SCRIPT_REF='0123abc', FAKE_REF='0123abc', FAKE_ROOT=str(ROOT), FAKE_LOG=str(self.log),
                        GITHUB_REPOSITORY='JarryShaw/PyPCAPKit', RUNNER_TEMP=str(self.temp))

    def test_both_files_are_fetched_and_the_import_finds_the_helper(self) -> None:
        result = subprocess.run(bash_argv('-e', '-c', self.script), cwd=self.tmp, env=self.env,  # nosec B603 B607
                                capture_output=True, text=True, check=False, timeout=scale_timeout(60))
        # The board cannot be read here, so the run ends there: after the import.
        self.assertNotIn('ModuleNotFoundError', result.stderr)
        self.assertIn('RuntimeError: gh api graphql failed (1): gh: no network here', result.stderr)
        self.assertNotEqual(result.returncode, 0)
        contents = 'api -H Accept: application/vnd.github.raw repos/JarryShaw/PyPCAPKit/contents/util/{}?ref=0123abc'
        self.assertEqual(self.log.read_text(encoding='utf-8').splitlines()[:2],
                         [contents.format('project_status.py'), contents.format('_actions.py')])
        self.assertEqual(sorted(path.name for path in self.temp.glob('*.py')), ['_actions.py', 'project_status.py'])
        for name in ('_actions.py', 'project_status.py'):
            self.assertEqual((self.temp / name).read_bytes(), (ROOT / 'util' / name).read_bytes())
        # And the copy imports the copy beside it, not the tree's.
        imported = subprocess.run([sys.executable, '-B', '-X', 'importtime', str(self.temp / 'project_status.py'),
                                   '--help'], cwd=self.tmp, env=self.env, capture_output=True, text=True, check=False,
                                  timeout=scale_timeout(60))
        self.assertEqual(imported.returncode, 0, imported.stderr[-2000:])
        modules = re.findall(r'^import time:.*\|\s*(\S+)\s*$', imported.stderr, re.M)
        self.assertIn('_actions', modules)
        self.assertNotIn('util', modules)


if __name__ == '__main__':
    unittest.main()
