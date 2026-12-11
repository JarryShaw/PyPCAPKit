# -*- coding: utf-8 -*-
"""Set each item's *Status* on the project board, and each open issue's own status.

This is the script :file:`.github/workflows/project-status.yml` runs. The board's
built-in workflows see closes and merges but not label changes, and GitHub moves an
issue's own status on a linked pull request but never on a label or a milestone, so
without this neither follows the labels. The mappings are the tables under
"Milestones and the Project Board" in
:file:`docs/source/contributing/conventions/process.rst`, and :func:`status_for`
and :func:`issue_status_for` are the only places they are written in code -- the
tests parse those tables and hold each to its function.

It runs in one of these modes:

* ``--item N`` -- one issue or pull request, for an ``issues`` or
  ``pull_request_target`` event. Its labels and state are re-read through the API
  rather than taken from the event payload: several label events fire within a
  second of each other when a state label is swapped, and the payload of an
  earlier one is already stale by the time its run starts. A pull request's run
  also syncs each issue it closes, since the pull request's state decides theirs.
* ``--reconcile`` -- every open issue and pull request, plus anything closed in
  the last :data:`RECENT_DAYS` days, for the nightly backstop and for the dispatch
  a published release raises, which moves the line it starts at once (#3580).

The issue status is a preview field, so it is read and written by queries of its
own rather than through :data:`_ITEM_FIELDS`: if GitHub changes it, the error is a
warning and the board still syncs.

Standard library and the :program:`gh` CLI only, because the workflow runs it with
the runner's own ``python3`` and installs nothing. The token is ``GH_TOKEN``, which
:program:`gh` reads itself; without one the script emits a ``::notice::`` and exits
0, so a repository without the ``PROJECT_TOKEN`` secret skips rather than fails.
Its annotations go through :file:`util/_actions.py` (#2047), which the workflow
fetches beside it, at the same commit.

"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
# The gh CLI, with a fixed argument list and no shell.
import subprocess  # nosec B404
import sys
from typing import TYPE_CHECKING

try:  # #2047: run as `python util/<script>.py`, or from beside util/_actions.py, with its directory on sys.path
    import _actions
except ImportError:  # imported as util.<script>, or loaded by path, from the repository root
    from util import _actions

if TYPE_CHECKING:
    from typing import Any, Callable, Container, Iterable, Optional

    #: Runs one GraphQL document with its variables and returns ``data``.
    GraphQL = Callable[[str, dict[str, Any]], dict[str, Any]]

#: The board, by owner and number. Resolved to node ids at runtime.
OWNER = 'JarryShaw'
PROJECT_NUMBER = 2
#: The ids the board is known by. A resolved id that differs means
#: the board was recreated, and writing to it blind is the wrong default.
EXPECTED_PROJECT_ID = 'PVT_kwHOAO8M8c4Bl2gH'
EXPECTED_FIELD_ID = 'PVTSSF_lAHOAO8M8c4Bl2gHzhkhthA'
FIELD_NAME = 'Status'
#: The title of every annotation the script emits.
TITLE = 'Project Status'

#: How far back ``--reconcile`` looks at closed items, in days.
RECENT_DAYS = 7
#: GitHub's search returns at most this many results for one query, however many
#: match; ``issueCount`` still reports the full number.
SEARCH_LIMIT = 1000

DONE = 'Done'
NEEDS_DECISION = 'Needs decision'
BLOCKED = 'Blocked'
IN_REVIEW = 'In review'
WIP = 'WIP'
PENDING = 'Pending'

#: Every value :func:`status_for` can return. Each must be an option of the field.
STATUSES = (DONE, NEEDS_DECISION, BLOCKED, IN_REVIEW, WIP, PENDING)

IN_PROGRESS = 'In progress'
TODO = 'Todo'
BACKLOG = 'Backlog'

#: Every value :func:`issue_status_for` can return, its *In review* named as the
#: board's is. Each is looked up by name among the repository's issue statuses.
ISSUE_STATUSES = (IN_REVIEW, IN_PROGRESS, TODO, BACKLOG)

#: A release line's milestone title, ``PyPCAPKit vX.Y``.
MILESTONE_TITLE = re.compile(r'PyPCAPKit v(\d+)\.(\d+)')
#: The close reasons ``closeIssue`` takes.
CLOSE_REASONS = frozenset({'COMPLETED', 'NOT_PLANNED', 'DUPLICATE'})


def status_for(labels: 'Iterable[str]', *, closed: 'bool', pull_request: 'bool',
               linked_open_pr: 'bool' = False) -> 'str':
    """The *Status* an item should have, first match winning.

    Args:
        labels: The item's label names.
        closed: Whether the item is closed, or merged.
        pull_request: Whether the item is a pull request rather than an issue.
        linked_open_pr: Whether the item is an issue linked to an open pull request
            that is not a draft.

    """
    names = set(labels)
    if closed:
        return DONE
    if 'needs: decision' in names:
        return NEEDS_DECISION
    if 'blocked' in names:
        return BLOCKED
    if pull_request or linked_open_pr:
        return IN_REVIEW
    if 'wip' in names:
        return WIP
    return PENDING


def issue_status_for(labels: 'Iterable[str]', *, closed: 'bool', linked: 'Iterable[tuple[str, bool]]',
                     started: 'bool') -> 'Optional[str]':
    """The status an issue should have, first match winning, or None to leave it.

    The two link rows are GitHub's own, so its writes and these agree.

    Args:
        labels: The issue's label names.
        closed: Whether the issue is closed. Its status is then never written:
            ``setIssueStatus`` reopens an issue given an open status.
        linked: ``(state, is_draft)`` of each pull request linked to the issue.
        started: Whether the issue's milestone has started (:func:`started_milestones`).

    """
    if closed:
        return None
    names = set(labels)
    open_links = [draft for state, draft in linked if state == 'OPEN']
    if any(not draft for draft in open_links):
        return IN_REVIEW
    if 'wip' in names or open_links:
        return IN_PROGRESS
    if 'pending' in names or started:
        return TODO
    return BACKLOG


def milestone_version(title: 'str') -> 'Optional[tuple[int, int]]':
    """The ``(major, minor)`` a release line's milestone title names, or None."""
    match = MILESTONE_TITLE.fullmatch(title)
    return None if match is None else (int(match.group(1)), int(match.group(2)))


def release_tag(version: 'tuple[int, int]') -> 'str':
    """The tag of a line's ``X.Y.0`` release."""
    return f'v{version[0]}.{version[1]}.0'


def started_milestones(milestones: 'Iterable[tuple[str, str]]', tagged: 'Container[str]') -> 'set[str]':
    """The titles of the milestones whose line has started.

    A milestone has started when it is open and every lower milestone, open or
    closed, has its ``vX.Y.0`` tag. Versions compare as numbers, so v1.10 is above
    v1.9. A title naming no line is ignored, and a closed milestone without its tag
    below an open one holds back every line above it; each is warned about.

    Args:
        milestones: ``(title, state)`` of each milestone.
        tagged: The tags that exist, such as ``v1.9.0``.

    """
    lines = []  # type: list[tuple[tuple[int, int], str, str]]
    for title, state in milestones:
        version = milestone_version(title)
        if version is None:
            _actions.annotate('warning', f'milestone {title!r} names no release line, so it never starts.',
                              title=TITLE)
            continue
        lines.append((version, title, state))
    lines.sort()

    started = set()  # type: set[str]
    held = False
    for version, title, state in lines:
        if not held and state == 'OPEN':
            started.add(title)
        tagged_here = release_tag(version) in tagged
        held = held or not tagged_here
        if state != 'OPEN' and not tagged_here and any(other > version and other_state == 'OPEN'
                                                       for other, _, other_state in lines):
            _actions.annotate('warning', f'milestone {title!r} is closed without its {release_tag(version)} tag, '
                              'so no line above it starts.', title=TITLE)
    return started


def gh_graphql(query: 'str', variables: 'dict[str, Any]') -> 'dict[str, Any]':
    """Run ``query`` through ``gh api graphql`` and return its ``data``."""
    body = json.dumps({'query': query, 'variables': variables})
    proc = subprocess.run(['gh', 'api', 'graphql', '--input', '-'],  # nosec B603 B607
                          input=body, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f'gh api graphql failed ({proc.returncode}): {proc.stderr.strip()}')
    return json.loads(proc.stdout)['data']


# Generally available fields only: the preview issue status has queries of its own.
_ITEM_FIELDS = '''
fragment Item on Node {
  __typename
  ... on Issue {
    id number state
    labels(first: 100) { nodes { name } }
    milestone { title }
    closedByPullRequestsReferences(first: 25) { nodes { state isDraft } }
    projectItems(first: 50) {
      nodes {
        id project { id }
        fieldValueByName(name: "Status") { ... on ProjectV2ItemFieldSingleSelectValue { optionId } }
      }
    }
  }
  ... on PullRequest {
    id number state baseRefName
    labels(first: 100) { nodes { name } }
    closingIssuesReferences(first: 10) { nodes { number repository { nameWithOwner } } }
    projectItems(first: 50) {
      nodes {
        id project { id }
        fieldValueByName(name: "Status") { ... on ProjectV2ItemFieldSingleSelectValue { optionId } }
      }
    }
  }
}
'''

_PROJECT_QUERY = '''
query($owner: String!, $number: Int!) {
  user(login: $owner) { projectV2(number: $number) { id } }
}
'''

_FIELD_QUERY = '''
query($project: ID!, $field: String!) {
  node(id: $project) {
    ... on ProjectV2 {
      field(name: $field) { ... on ProjectV2SingleSelectField { id options { id name } } }
    }
  }
}
'''

_ONE_ITEM_QUERY = _ITEM_FIELDS + '''
query($owner: String!, $repo: String!, $number: Int!) {
  repository(owner: $owner, name: $repo) { issueOrPullRequest(number: $number) { ...Item } }
}
'''

_SEARCH_QUERY = _ITEM_FIELDS + '''
query($q: String!, $after: String) {
  search(query: $q, type: ISSUE, first: 50, after: $after) {
    issueCount
    pageInfo { hasNextPage endCursor }
    nodes { ...Item }
  }
}
'''

_ADD_MUTATION = '''
mutation($project: ID!, $content: ID!) {
  addProjectV2ItemById(input: {projectId: $project, contentId: $content}) { item { id } }
}
'''

_SET_MUTATION = '''
mutation($project: ID!, $item: ID!, $field: ID!, $option: String!) {
  updateProjectV2ItemFieldValue(input: {projectId: $project, itemId: $item, fieldId: $field,
                                        value: {singleSelectOptionId: $option}}) {
    projectV2Item { id }
  }
}
'''

_DEFAULT_BRANCH_QUERY = '''
query($owner: String!, $repo: String!) {
  repository(owner: $owner, name: $repo) { defaultBranchRef { name } }
}
'''

_MILESTONES_QUERY = '''
query($owner: String!, $repo: String!) {
  repository(owner: $owner, name: $repo) {
    milestones(first: 100, states: [OPEN, CLOSED]) { pageInfo { hasNextPage } nodes { title state } }
  }
}
'''

_PLANNING_STATUSES_QUERY = '''
query($owner: String!, $repo: String!) {
  repository(owner: $owner, name: $repo) { planningStatuses(first: 10) { nodes { id name category { state } } } }
}
'''

_ISSUE_STATUS_QUERY = '''
query($id: ID!) {
  node(id: $id) {
    ... on Issue {
      state viewerCanSetStatus status { id }
      closes: timelineItems(itemTypes: [CLOSED_EVENT]) { totalCount }
    }
  }
}
'''

_SET_ISSUE_STATUS_MUTATION = '''
mutation($issue: ID!, $status: ID!) {
  setIssueStatus(input: {issueId: $issue, statusId: $status}) {
    issue {
      state
      closes: timelineItems(itemTypes: [CLOSED_EVENT]) { totalCount }
      last: timelineItems(last: 1, itemTypes: [CLOSED_EVENT]) {
        nodes { ... on ClosedEvent { stateReason duplicateOf { ... on Issue { id } } } }
      }
    }
  }
}
'''

_CLOSE_ISSUE_MUTATION = '''
mutation($issue: ID!, $reason: IssueClosedStateReason, $duplicate: ID) {
  closeIssue(input: {issueId: $issue, stateReason: $reason, duplicateIssueId: $duplicate}) { issue { state } }
}
'''


def tags_query(count: 'int') -> 'str':
    """A query reading ``count`` refs, named by the variables ``$q0`` onward, as ``t0`` onward."""
    params = ''.join(f', $q{i}: String!' for i in range(count))
    refs = ' '.join(f't{i}: ref(qualifiedName: $q{i}) {{ id }}' for i in range(count))
    return (f'query($owner: String!, $repo: String!{params}) {{\n'
            f'  repository(owner: $owner, name: $repo) {{ {refs} }}\n}}\n')


def labels_of(item: 'dict[str, Any]') -> 'list[str]':
    """An item's label names."""
    return [label['name'] for label in item['labels']['nodes']]


def links_of(item: 'dict[str, Any]') -> 'list[tuple[str, bool]]':
    """``(state, is_draft)`` of each pull request linked to an issue; none for a pull request."""
    nodes = (item.get('closedByPullRequestsReferences') or {}).get('nodes') or []
    return [(node['state'], node['isDraft']) for node in nodes if node]


class Board:
    """The project, its *Status* field, and the option id of each status name."""

    def __init__(self, graphql: 'GraphQL', *, dry_run: 'bool' = False) -> None:
        self.graphql = graphql
        self.dry_run = dry_run

        user = graphql(_PROJECT_QUERY, {'owner': OWNER, 'number': PROJECT_NUMBER})['user']
        project = (user or {}).get('projectV2')
        if not project:
            raise RuntimeError(f'project {OWNER}/{PROJECT_NUMBER} not found or not readable')
        self.project_id = project['id']  # type: str
        if self.project_id != EXPECTED_PROJECT_ID:
            raise RuntimeError(f'project {OWNER}/{PROJECT_NUMBER} resolved to {self.project_id}, '
                               f'expected {EXPECTED_PROJECT_ID}: was the board recreated?')

        node = graphql(_FIELD_QUERY, {'project': self.project_id, 'field': FIELD_NAME})['node']
        field = (node or {}).get('field')
        if not field or 'options' not in field:
            raise RuntimeError(f'no single-select {FIELD_NAME!r} field on {self.project_id}')
        self.field_id = field['id']  # type: str
        if self.field_id != EXPECTED_FIELD_ID:
            raise RuntimeError(f'{FIELD_NAME!r} resolved to {self.field_id}, '
                               f'expected {EXPECTED_FIELD_ID}: was the field recreated?')
        self.options = {opt['name']: opt['id'] for opt in field['options']}  # type: dict[str, str]
        missing = [name for name in STATUSES if name not in self.options]
        if missing:
            raise RuntimeError(f'{FIELD_NAME!r} has no option named {", ".join(missing)}')

    def sync(self, item: 'dict[str, Any]') -> 'Optional[str]':
        """Bring one item's *Status* in line; return the new status if it changed."""
        kind = item['__typename']
        want = status_for(labels_of(item), closed=item['state'] != 'OPEN', pull_request=kind == 'PullRequest',
                          linked_open_pr=any(state == 'OPEN' and not draft for state, draft in links_of(item)))
        option = self.options[want]

        entry = next((node for node in item['projectItems']['nodes']
                      if node['project']['id'] == self.project_id), None)
        if entry is not None and (entry.get('fieldValueByName') or {}).get('optionId') == option:
            return None
        item_id = None if entry is None else entry['id']  # type: Optional[str]
        if self.dry_run:
            return want

        # Idempotent: on an item already on the board it returns the existing id.
        if item_id is None:
            added = self.graphql(_ADD_MUTATION, {'project': self.project_id, 'content': item['id']})
            item_id = added['addProjectV2ItemById']['item']['id']
        self.graphql(_SET_MUTATION, {'project': self.project_id, 'item': item_id,
                                     'field': self.field_id, 'option': option})
        return want


class Lines:
    """The started release lines (:func:`started_milestones`), read once, on first use."""

    def __init__(self, graphql: 'GraphQL', repo: 'str') -> None:
        self.graphql = graphql
        self.owner, self.name = repo.split('/', 1)
        self._started = None  # type: Optional[set[str]]
        self._error = None  # type: Optional[Exception]

    def __contains__(self, title: 'object') -> 'bool':
        if self._error is not None:
            raise self._error
        if self._started is None:
            try:
                self._started = self.read()
            except Exception as error:  # pylint: disable=broad-except
                # Raised again for every later issue, rather than read again.
                self._error = error
                raise
        return title in self._started

    def read(self) -> 'set[str]':
        """The started lines, from every milestone and the ``vX.Y.0`` tag of each line they name."""
        repo = {'owner': self.owner, 'repo': self.name}
        found = self.graphql(_MILESTONES_QUERY, repo)['repository']['milestones']
        if found['pageInfo']['hasNextPage']:
            _actions.annotate('warning', 'more milestones than one page holds; the started lines are read from the '
                              'first page only.', title=TITLE)
        milestones = [(node['title'], node['state']) for node in found['nodes']]
        tags = sorted({release_tag(version) for version in map(milestone_version, (title for title, _ in milestones))
                       if version is not None})
        tagged = set()  # type: set[str]
        if tags:
            refs = self.graphql(tags_query(len(tags)), dict(repo, **{f'q{i}': f'refs/tags/{tag}'
                                                                     for i, tag in enumerate(tags)}))['repository']
            tagged = {tag for i, tag in enumerate(tags) if refs.get(f't{i}')}
        return started_milestones(milestones, tagged)


class IssueStatus:
    """The repository's issue statuses, and the writer of one open issue's status."""

    def __init__(self, graphql: 'GraphQL', repo: 'str', *, dry_run: 'bool' = False) -> None:
        self.graphql = graphql
        self.dry_run = dry_run
        self.denied = False

        owner, name = repo.split('/', 1)
        found = (graphql(_PLANNING_STATUSES_QUERY, {'owner': owner, 'repo': name})['repository'] or {}).get(
            'planningStatuses')
        if not found:
            raise RuntimeError(f'{repo} has no issue statuses this token can read')
        statuses = {node['name']: node for node in found['nodes']}
        missing = [name for name in ISSUE_STATUSES if name not in statuses]
        if missing:
            raise RuntimeError(f'{repo} has no issue status named {", ".join(missing)}')
        # A status in a closed category closes the issue it is set on.
        closing = [name for name in ISSUE_STATUSES if statuses[name]['category']['state'] != 'OPEN']
        if closing:
            raise RuntimeError(f'issue status {", ".join(closing)} would close an issue, so none is written')
        self.ids = {name: statuses[name]['id'] for name in ISSUE_STATUSES}  # type: dict[str, str]

    def sync(self, item: 'dict[str, Any]', want: 'str') -> 'Optional[str]':
        """Set one open issue's status to ``want``; return it if it changed.

        The issue is re-read first, and nothing is written to a closed issue, to one
        already at ``want``, or where the token may not set it. A write that reopened
        an issue closed since that read is undone.

        """
        status_id = self.ids[want]
        node = self.graphql(_ISSUE_STATUS_QUERY, {'id': item['id']})['node']
        if not node or node['state'] != 'OPEN':
            return None
        if not node['viewerCanSetStatus']:
            if not self.denied:
                _actions.annotate('warning', 'the token may not set issue statuses, so none was written.',
                                  title=TITLE)
            self.denied = True
            return None
        if (node.get('status') or {}).get('id') == status_id:
            return None
        if self.dry_run:
            return want

        issue = self.graphql(_SET_ISSUE_STATUS_MUTATION,
                             {'issue': item['id'], 'status': status_id})['setIssueStatus']['issue']
        if issue['state'] == 'OPEN' and issue['closes']['totalCount'] > node['closes']['totalCount']:
            self.reclose(item, issue)
        return want

    def reclose(self, item: 'dict[str, Any]', issue: 'dict[str, Any]') -> 'None':
        """Close an issue again, as it was last closed, after a status write reopened it."""
        last = (issue['last']['nodes'] or [None])[-1] or {}
        reason = last.get('stateReason')
        reason = reason if reason in CLOSE_REASONS else None
        duplicate = (last.get('duplicateOf') or {}).get('id')
        self.graphql(_CLOSE_ISSUE_MUTATION, {'issue': item['id'], 'reason': reason, 'duplicate': duplicate})
        _actions.annotate('warning', f'#{item["number"]} closed while its status was being set, which reopened '
                          f'it; closed it again ({reason or "no reason"}).', title=TITLE)


def wanted_issue_status(item: 'dict[str, Any]', lines: 'Container[str]') -> 'Optional[str]':
    """:func:`issue_status_for` an issue, reading the started lines only when they decide it."""
    labels, links, closed = labels_of(item), links_of(item), item['state'] != 'OPEN'
    want = issue_status_for(labels, closed=closed, linked=links, started=False)
    milestone = (item.get('milestone') or {}).get('title')
    if want == BACKLOG and milestone is not None and milestone in lines:
        want = issue_status_for(labels, closed=closed, linked=links, started=True)
    return want


def fetch_item(graphql: 'GraphQL', repo: 'str', number: 'int') -> 'dict[str, Any]':
    """One issue or pull request, read fresh."""
    owner, name = repo.split('/', 1)
    data = graphql(_ONE_ITEM_QUERY, {'owner': owner, 'repo': name, 'number': number})
    item = (data['repository'] or {}).get('issueOrPullRequest')
    if not item:
        raise RuntimeError(f'{repo}#{number} not found')
    return item


def closing_issues(graphql: 'GraphQL', repo: 'str', pull: 'dict[str, Any]') -> 'tuple[list[dict[str, Any]], bool]':
    """The issues of ``repo`` a pull request closes, read fresh, and whether to leave their status.

    A pull request merged into the default branch is closing them as it merges, and
    an open status written now would reopen them.

    """
    nodes = (pull.get('closingIssuesReferences') or {}).get('nodes') or []
    numbers = sorted({node['number'] for node in nodes
                      if node and node['repository']['nameWithOwner'].lower() == repo.lower()})
    if not numbers:
        return [], False
    into_default = False
    if pull['state'] == 'MERGED':
        owner, name = repo.split('/', 1)
        default = graphql(_DEFAULT_BRANCH_QUERY, {'owner': owner, 'repo': name})['repository']['defaultBranchRef']
        into_default = pull.get('baseRefName') == (default or {}).get('name')
    return [fetch_item(graphql, repo, number) for number in numbers], into_default


def search_items(graphql: 'GraphQL', query: 'str') -> 'list[dict[str, Any]]':
    """Every issue and pull request matching a search ``query``, all pages.

    Search stops at :data:`SEARCH_LIMIT` results, so a query matching more than that
    -- or returning fewer items than it reports matching -- is a partial reconcile.
    That is warned about rather than raised: syncing the items that did come back is
    still better than syncing none.

    """
    items = []  # type: list[dict[str, Any]]
    after = None  # type: Optional[str]
    total = 0
    while True:
        page = graphql(_SEARCH_QUERY, {'q': query, 'after': after})['search']
        total = max(total, page.get('issueCount') or 0)
        items.extend(node for node in page['nodes'] if node)
        if not page['pageInfo']['hasNextPage']:
            break
        after = page['pageInfo']['endCursor']
    if total > SEARCH_LIMIT or len(items) < total:
        _actions.annotate('warning', f'search {query!r} matched {total} item(s) but returned {len(items)}; this '
                          f'reconcile is partial (search caps at {SEARCH_LIMIT}).', title=TITLE)
    return items


def reconcile_queries(repo: 'str', today: 'datetime.date') -> 'list[str]':
    """The searches ``--reconcile`` covers: open items, and recently closed ones."""
    since = today - datetime.timedelta(days=RECENT_DAYS)
    return [f'repo:{repo} is:open', f'repo:{repo} is:closed closed:>={since.isoformat()}']


def main(argv: 'Optional[list[str]]' = None, graphql: 'GraphQL' = gh_graphql,
         today: 'Optional[datetime.date]' = None) -> 'int':
    """Entry point; returns the process exit status."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--item', type=int, help='sync one issue or pull request, and the issues a pull request closes')
    mode.add_argument('--reconcile', action='store_true',
                      help=f'sync every open item and those closed in the last {RECENT_DAYS} days')
    parser.add_argument('--repo', default=os.environ.get('GITHUB_REPOSITORY', 'JarryShaw/PyPCAPKit'))
    parser.add_argument('--dry-run', action='store_true',
                        help='report changes without making them (still reads, so needs GH_TOKEN)')
    args = parser.parse_args(argv)

    if not os.environ.get('GH_TOKEN'):
        _actions.annotate('notice', 'GH_TOKEN is not set (the PROJECT_TOKEN secret is missing), so the project '
                          'board was not updated.', title=TITLE)
        return 0

    board = Board(graphql, dry_run=args.dry_run)
    # The issues whose status this run leaves alone.
    leave = set()  # type: set[int]
    if args.item is not None:
        items = [fetch_item(graphql, args.repo, args.item)]
        if items[0]['__typename'] == 'PullRequest':
            issues, into_default = closing_issues(graphql, args.repo, items[0])
            items.extend(issues)
            if into_default:
                leave.update(issue['number'] for issue in issues)
    else:
        seen = {}  # type: dict[int, dict[str, Any]]
        for query in reconcile_queries(args.repo, today or datetime.date.today()):
            for item in search_items(graphql, query):
                seen.setdefault(item['number'], item)
        items = [seen[number] for number in sorted(seen)]

    verb = 'would set' if args.dry_run else 'set'
    lines = Lines(graphql, args.repo)
    writer = None  # type: Optional[IssueStatus]
    unavailable = False
    # Each issue status error, with the issues it stopped.
    failed = {}  # type: dict[str, list[int]]
    changed = 0
    for item in items:
        new = board.sync(item)
        if new is not None:
            print(f'#{item["number"]}: {verb} {FIELD_NAME} to {new!r}')

        status = None  # type: Optional[str]
        if (item['__typename'] == 'Issue' and item['state'] == 'OPEN' and item['number'] not in leave
                and not unavailable):
            # A preview field: an error is a warning, and the board's sync stands.
            try:
                if writer is None:
                    writer = IssueStatus(graphql, args.repo, dry_run=args.dry_run)
                want = wanted_issue_status(item, lines)
                status = None if want is None else writer.sync(item, want)
            except Exception as error:  # pylint: disable=broad-except
                if writer is None:
                    unavailable = True
                    _actions.annotate('warning', f'issue statuses not synced: {error}', title=TITLE)
                else:
                    failed.setdefault(str(error), []).append(item['number'])
        if status is not None:
            print(f'#{item["number"]}: {verb} issue status to {status!r}')
        if new is not None or status is not None:
            changed += 1
    for error, numbers in failed.items():
        which = ', '.join(f'#{number}' for number in numbers)
        _actions.annotate('warning', f'issue status not synced for {which}: {error}', title=TITLE)
    print(f'{changed} of {len(items)} item(s) changed')
    return 0


if __name__ == '__main__':
    sys.exit(main())
