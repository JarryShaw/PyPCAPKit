# -*- coding: utf-8 -*-
"""Set each issue's and pull request's release milestone (#2218).

This is the script :file:`.github/workflows/milestone.yml` runs. :func:`action_for`
and :func:`changes_for` are the only places the rule is written in code:

* an open item, a merged pull request, or an issue closed as completed gets the
  open milestone titled after the checked-out ``pcapkit.__version__``,
  ``PyPCAPKit v<major>.<minor>`` (:func:`milestone_title`), or, where that one is
  closed, the open release milestone lowest above it (:func:`target_milestone`);
* while a patch release of the line that version names is planned
  (:data:`PATCH_PLANNED`), a pull request into :data:`RELEASED`, other than
  :data:`NEXT`'s own or one from a copy of it (:func:`ships_in_released_line`), gets
  the milestone with that title, open or closed (:func:`line_milestone`), and each
  issue it closes that the rule above gives a milestone moves there with it (#3639);
  while none is, it and its issues take the rule above, since their work ships in
  the next release (#4265);
* a pull request closed unmerged, or an issue closed as not planned or as a
  duplicate, loses any milestone it has, whichever that is; one the rule above
  moved issues for also hands each open issue it closes that holds the line's
  milestone back to the rule for an open item, unless another open pull request
  into :data:`RELEASED` closes it too (:func:`handed_back`);
* an issue closed with no reason recorded is left as it is.

A milestone is given only to an item that has none (:func:`apply`), so one already
holding another, such as a later release set by hand, keeps it. The exceptions are
a pull request that takes its line's milestone and the issues it closes, which take
it over any other, since merging there ships them in that line. A pull request
from a fork moves its issues only once merged, and hands none back, since anyone can
open one.

The version is read from :file:`pcapkit/__init__.py` as text (:func:`read_version`),
so nothing from :mod:`pcapkit` is imported or run. Where the milestone for that
version is missing, or closed with no later one open, an item that would get it is
left alone and a ``::warning::`` says so: creating the next milestone is a release
step, done by hand.

It runs in one of these modes:

* ``--item N`` -- one issue or pull request, for an ``issues`` or
  ``pull_request_target`` ``opened``, ``reopened`` or ``closed`` event. Its state,
  and a pull request's branches and the issues it closes (:func:`read_pull`),
  are re-read through the API rather than taken from the event payload, so a run
  applies the rule to the item as it stands when the run starts.
* ``--backfill`` -- every item, open or closed, with no milestone, created after
  the release milestone before the one given closed, or, while that one is open,
  numbered above its highest-numbered item (:func:`backfill_bound`), for
  ``workflow_dispatch``. Items at or below that bound belong to releases already
  made, and the ones among them without a milestone were left without one on
  purpose. While :data:`PATCH_PLANNED`, a pull request into :data:`RELEASED` that
  a backfill lists brings the issues it closes, as ``--item`` does. One closed
  unmerged hands none back, since its own run did, and a milestone an issue was
  given after that was set by hand.

Updates are sent :data:`WRITE_INTERVAL` apart, under GitHub's secondary rate
limit on content-creating requests, and a request refused for a rate limit is
retried after the wait GitHub asks for (:func:`retrying`).

``--dry-run`` reports what would change and changes nothing; it still reads, so it
needs ``GH_TOKEN``. Standard library and the :program:`gh` CLI only, because the
workflow runs it with the runner's own ``python3`` and installs nothing. Its
annotations go through :file:`util/_actions.py`, which the workflow checks out
beside it.

"""

from __future__ import annotations

import argparse
import ast
import datetime
import functools
import json
import os
import re
# The gh CLI, with a fixed argument list and no shell.
import subprocess  # nosec B404
import sys
import time
from typing import TYPE_CHECKING, NamedTuple

try:  # #2047: run as `python util/<script>.py`, or from beside util/_actions.py, with its directory on sys.path
    import _actions
except ImportError:  # imported as util.<script>, or loaded by path, from the repository root
    from util import _actions

if TYPE_CHECKING:
    from typing import Any, Callable, Iterator, Optional

    #: Runs one API request, ``(method, path, body)``, and returns its decoded JSON;
    #: :func:`read_pull` sends a GraphQL query through it as ``POST graphql``.
    Rest = Callable[[str, str, Optional[dict[str, Any]]], Any]

#: The milestone a version's items get, by its major and minor numbers.
TITLE = 'PyPCAPKit v{major}.{minor}'
#: The prefix of every release milestone's title.
PREFIX = 'PyPCAPKit v'
#: A version's leading release numbers, as :func:`release` reads them.
RELEASE = re.compile(r'(?P<major>\d+)\.(?P<minor>\d+)')
#: The file :func:`read_version` reads, relative to the checkout.
VERSION_FILE = os.path.join('pcapkit', '__init__.py')
#: The annotation title.
ANNOTATION = 'Milestone'
#: Items per page of a REST listing; the most GitHub serves.
PER_PAGE = 100
#: Seconds between two updates. GitHub's secondary rate limit allows about 80
#: content-creating requests a minute, which a backfill's updates back to back
#: would pass.
WRITE_INTERVAL = 1.0
#: How many times a rate-limited request is retried before the run fails.
RETRIES = 3
#: Seconds before the first retry where GitHub sends no ``Retry-After``; each
#: retry after it waits twice as long. GitHub asks for at least a minute.
BACKOFF = 60.0

#: :func:`action_for`'s answers.
SET = 'set'
REMOVE = 'remove'
#: The issue closing reasons that remove a milestone.
NOT_PLANNED = frozenset({'not_planned', 'duplicate'})

#: The released line's branch; a pull request into it ships in the line ``__version__`` names
#: while :data:`PATCH_PLANNED`, and in the next release otherwise.
RELEASED = 'main'
#: Whether a patch release of the line ``__version__`` names is planned (#4265). A
#: one-line commit turns it on as that patch's scope issue is filed, and off once the
#: patch is published, unless another is planned.
PATCH_PLANNED = False
#: The next minor or major release's branch; its own pull request into
#: :data:`RELEASED`, or one from a copy of it (:data:`NEXT_COPY`), is that release's
#: merge, which ships in the next line.
NEXT = 'develop'
#: The prefix of ``merge/develop-X.Y.0``, the copy of :data:`NEXT` a minor or major
#: release's merge is opened from, so that merging deletes the copy, not :data:`NEXT` (#3737).
NEXT_COPY = f'merge/{NEXT}-'
#: A pull request's branches and the issues it closes, by :func:`read_pull`.
PULL_QUERY = '''query($owner: String!, $name: String!, $number: Int!) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $number) {
      number
      baseRefName
      headRefName
      headRepository { nameWithOwner }
      closingIssuesReferences(first: 100) { nodes { number repository { nameWithOwner } } }
    }
  }
}'''
#: The pull requests that close an issue, by :func:`closed_by`. ``includeClosedPrs``
#: leaves out only those closed unmerged, so :func:`held_on_line` reads ``state``.
ISSUE_QUERY = '''query($owner: String!, $name: String!, $number: Int!) {
  repository(owner: $owner, name: $name) {
    issue(number: $number) {
      closedByPullRequestsReferences(first: 100, includeClosedPrs: false) {
        nodes { number state baseRefName headRefName headRepository { nameWithOwner } }
      }
    }
  }
}'''


class Change(NamedTuple):
    """One item's update, as :func:`apply` makes it."""

    #: The issue or pull request, as the REST API returns it.
    item: 'dict[str, Any]'
    #: :func:`action_for`'s answer.
    action: 'Optional[str]'
    #: The milestone :data:`SET` gives, if there is one.
    milestone: 'Optional[dict[str, Any]]'
    #: Whether that milestone replaces another the item holds.
    replace: 'bool' = False
    #: Whether it is the released line's (:func:`line_milestone`), which names the
    #: warning when it is missing.
    line: 'bool' = False


def read_version(path: 'str' = VERSION_FILE) -> 'str':
    """The string assigned to ``__version__`` at the top level of the file ``path``.

    Parsed rather than imported, so the checkout's code never runs.

    """
    with open(path, encoding='utf-8') as file:
        tree = ast.parse(file.read(), filename=path)
    for node in tree.body:
        if (isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == '__version__'
                                                 for target in node.targets)
                and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)):
            return node.value.value
    raise ValueError(f'{path} assigns no string to __version__')


def release(version: 'str') -> 'tuple[int, int]':
    """The major and minor numbers of ``version``, a PEP 440 version string."""
    match = RELEASE.match(version)
    if match is None:
        raise ValueError(f'{version!r} has no major.minor release')
    return int(match.group('major')), int(match.group('minor'))


def milestone_title(version: 'str') -> 'str':
    """The milestone a ``version``'s items get: ``1.5.0b14`` gives ``PyPCAPKit v1.5``."""
    major, minor = release(version)
    return TITLE.format(major=major, minor=minor)


def title_release(title: 'str') -> 'Optional[tuple[int, int]]':
    """The release a milestone ``title`` names, or :data:`None` for one that names none."""
    if not title.startswith(PREFIX) or RELEASE.fullmatch(title[len(PREFIX):]) is None:
        return None
    return release(title[len(PREFIX):])


def action_for(item: 'dict[str, Any]') -> 'Optional[str]':
    """:data:`SET`, :data:`REMOVE` or :data:`None`, for an issue as the REST API returns it.

    A pull request is an issue there with a ``pull_request`` member, whose
    ``merged_at`` is set once it merged.

    """
    if item.get('state') == 'open':
        return SET
    if item.get('state') != 'closed':
        return None
    pull_request = item.get('pull_request')
    if pull_request is not None:
        return SET if pull_request.get('merged_at') else REMOVE
    reason = item.get('state_reason')
    if reason == 'completed':
        return SET
    if reason in NOT_PLANNED:
        return REMOVE
    return None


class RateLimited(RuntimeError):
    """A request GitHub refused for its rate limit, and how long it asked to wait, if it said."""

    def __init__(self, message: 'str', retry_after: 'Optional[float]' = None) -> 'None':
        super().__init__(message)
        self.retry_after = retry_after


def split_response(text: 'str') -> 'tuple[int, dict[str, str], str]':
    """The status, headers (lower-cased names) and body of a response ``gh api --include`` printed."""
    status = re.match(r'HTTP/\S+ (\d{3})', text)
    end = re.search(r'\r?\n\r?\n', text)
    if status is None or end is None:
        return 0, {}, text
    lines, body = text[:end.start()].splitlines(), text[end.end():]
    headers = {}  # type: dict[str, str]
    for line in lines[1:]:
        name, sep, value = line.partition(':')
        if sep:
            headers[name.strip().lower()] = value.strip()
    return int(status.group(1)), headers, body


def rate_limited(status: 'int', headers: 'dict[str, str]', body: 'str') -> 'bool':
    """Whether a response is GitHub's rate limit, primary or secondary, rather than a refusal."""
    if status not in (403, 429):
        return False
    return ('retry-after' in headers or headers.get('x-ratelimit-remaining') == '0'
            or 'rate limit' in body.lower())


def gh_rest(method: 'str', path: 'str', body: 'Optional[dict[str, Any]]' = None) -> 'Any':
    """Run one request through ``gh api`` and return its decoded JSON.

    The response's headers are asked for (``--include``), which :program:`gh`
    prints on a failure too, so a rate limit raises :exc:`RateLimited` with its
    ``Retry-After``, and any other failure :exc:`RuntimeError`.

    """
    command = ['gh', 'api', '--include', '-X', method, path]
    if body is not None:
        command += ['--input', '-']
    proc = subprocess.run(command, input=None if body is None else json.dumps(body),  # nosec B603 B607
                          capture_output=True, text=True, check=False)
    status, headers, text = split_response(proc.stdout)
    if proc.returncode != 0:
        message = f'gh api {method} {path} failed ({proc.returncode}): {proc.stderr.strip()}'
        if rate_limited(status, headers, text):
            after = headers.get('retry-after', '')
            raise RateLimited(message, float(after) if after.isdigit() else None)
        raise RuntimeError(message)
    return json.loads(text) if text.strip() else None


def retrying(rest: 'Rest', sleep: 'Callable[[float], object]' = time.sleep) -> 'Rest':
    """``rest``, retrying a rate-limited request up to :data:`RETRIES` times.

    Each retry waits what ``Retry-After`` asked for, or :data:`BACKOFF` seconds
    doubled for each retry before it; the last refusal is raised.

    """
    def request(method: 'str', path: 'str', body: 'Optional[dict[str, Any]]' = None) -> 'Any':
        for attempt in range(RETRIES + 1):
            try:
                return rest(method, path, body)
            except RateLimited as error:
                if attempt == RETRIES:
                    raise
                wait = error.retry_after if error.retry_after is not None else BACKOFF * 2 ** attempt
                print(f'{method} {path} was rate-limited; retrying in {wait:g}s', flush=True)
                sleep(wait)
        raise AssertionError('unreachable')  # pragma: no cover
    return request


def pages(rest: 'Rest', path: 'str') -> 'Any':
    """Each item of a REST listing at ``path``, which already holds a query, page by page."""
    page = 1
    while True:
        batch = rest('GET', f'{path}&per_page={PER_PAGE}&page={page}', None)
        yield from batch
        if len(batch) < PER_PAGE:
            return
        page += 1


def milestones(rest: 'Rest', repo: 'str') -> 'list[dict[str, Any]]':
    """Every milestone of ``repo``, open and closed."""
    return list(pages(rest, f'repos/{repo}/milestones?state=all'))


def target_milestone(found: 'list[dict[str, Any]]', version: 'str') -> 'Optional[dict[str, Any]]':
    """The open milestone among ``found`` that a ``version``'s items get, if there is one.

    It is the one :func:`milestone_title` names. Where that one is closed, its
    release has shipped while ``__version__`` still names it, so it is the open
    release milestone with the lowest release above it, compared as numbers so that
    ``v1.10`` follows ``v1.9`` (#2548). A version with no milestone at all gets none.

    """
    title = milestone_title(version)
    own = [entry for entry in found if entry['title'] == title]
    current = next((entry for entry in own if entry['state'] == 'open'), None)
    if current is not None or not own:
        return current
    floor = release(version)
    later = [(number, entry) for entry in found if entry['state'] == 'open'
             for number in [title_release(entry['title'])] if number is not None and number > floor]
    return min(later, key=lambda pair: pair[0])[1] if later else None


def line_milestone(found: 'list[dict[str, Any]]', version: 'str') -> 'Optional[dict[str, Any]]':
    """The milestone among ``found`` that :func:`milestone_title` names, open or closed (#3639).

    A pull request into :data:`RELEASED` gets it while :data:`PATCH_PLANNED`:
    ``__version__`` there names the line the patch ships in, whether or not its
    ``X.Y.0`` is out.

    """
    title = milestone_title(version)
    return next((entry for entry in found if entry['title'] == title), None)


def graphql(rest: 'Rest', repo: 'str', query: 'str', number: 'int') -> 'dict[str, Any]':
    """The ``repository`` that ``query`` reads for item ``number``; a GraphQL error raises :exc:`RuntimeError`."""
    owner, _, name = repo.partition('/')
    response = rest('POST', 'graphql', {'query': query,
                                        'variables': {'owner': owner, 'name': name, 'number': number}})
    if response.get('errors'):
        raise RuntimeError(f'GraphQL query for #{number} failed: {response["errors"]}')
    return response['data']['repository']


def read_pull(rest: 'Rest', repo: 'str', number: 'int') -> 'dict[str, Any]':
    """Pull request ``number`` as :data:`PULL_QUERY` reads it."""
    return graphql(rest, repo, PULL_QUERY, number)['pullRequest']


def closed_by(rest: 'Rest', repo: 'str', number: 'int') -> 'list[dict[str, Any]]':
    """The pull requests that close issue ``number``, as :data:`ISSUE_QUERY` reads them."""
    return graphql(rest, repo, ISSUE_QUERY, number)['issue']['closedByPullRequestsReferences']['nodes']


def from_here(pull: 'dict[str, Any]', repo: 'str') -> 'bool':
    """Whether a pull request's head is a branch of ``repo``, not of a fork or a deleted repository."""
    return (pull.get('headRepository') or {}).get('nameWithOwner') == repo


def ships_in_released_line(pull: 'dict[str, Any]', repo: 'str') -> 'bool':
    """Whether a pull request, as :func:`read_pull` reads it, ships in the released line.

    One into :data:`RELEASED` does while :data:`PATCH_PLANNED`, except one from
    ``repo``'s own :data:`NEXT` or a copy of it (:data:`NEXT_COPY`): that is a minor
    release's merge, carrying the next line's work.

    """
    if not PATCH_PLANNED or pull['baseRefName'] != RELEASED:
        return False
    head = pull['headRefName']
    return not ((head == NEXT or head.startswith(NEXT_COPY)) and from_here(pull, repo))


def moves_issues(pull: 'dict[str, Any]', repo: 'str', merged: 'bool') -> 'bool':
    """Whether a pull request moves the issues it closes onto the released line.

    One that :func:`ships_in_released_line` does from a branch of ``repo``, and
    from a fork only once ``merged``, since anyone can open one.

    """
    return ships_in_released_line(pull, repo) and (merged or from_here(pull, repo))


def closing_issues(rest: 'Rest', repo: 'str', pull: 'dict[str, Any]') -> 'Iterator[dict[str, Any]]':
    """Each issue in ``repo`` that a pull request, as :func:`read_pull` reads it, closes, re-read through the API."""
    for node in pull['closingIssuesReferences']['nodes']:
        if node['repository']['nameWithOwner'] == repo:
            yield rest('GET', f'repos/{repo}/issues/{node["number"]}', None)


def held_on_line(rest: 'Rest', repo: 'str', number: 'int', closed: 'int') -> 'bool':
    """Whether an open pull request other than ``closed`` that :func:`moves_issues` closes issue ``number``."""
    return any(node['number'] != closed and node['state'] == 'OPEN' and moves_issues(node, repo, merged=False)
               for node in closed_by(rest, repo, number))


def handed_back(rest: 'Rest', repo: 'str', pull: 'dict[str, Any]', version: 'str',
                found: 'Callable[[], list[dict[str, Any]]]') -> 'list[Change]':
    """The changes for the issues a pull request closed unmerged hands back from the released line.

    ``pull`` is as :func:`read_pull` reads it. Each open issue it closes that holds
    :func:`line_milestone` takes what :func:`action_for` gives an open item,
    :func:`target_milestone`, unless :func:`held_on_line`. Another milestone was set
    by hand, and is left. Only a pull request that :func:`moves_issues` hands any back.

    """
    if not moves_issues(pull, repo, merged=False):
        return []
    changes = []
    for closing in closing_issues(rest, repo, pull):
        current = closing.get('milestone')
        if closing['state'] != 'open' or current is None:
            continue
        line = line_milestone(found(), version)
        if line is None or current['number'] != line['number']:
            continue
        if not held_on_line(rest, repo, closing['number'], pull['number']):
            changes.append(Change(closing, SET, target_milestone(found(), version), replace=True))
    return changes


def changes_for(rest: 'Rest', repo: 'str', item: 'dict[str, Any]', version: 'str',
                found: 'Callable[[], list[dict[str, Any]]]', *, hand_back: 'bool' = True) -> 'list[Change]':
    """The updates the rule makes for ``item``: its own, then those of the issues it closes.

    ``found`` returns every milestone (:func:`milestones`), and is called only when
    a change needs one. A pull request that :func:`ships_in_released_line` gets
    :func:`line_milestone`, replacing any other, and so does each issue it closes
    that :func:`action_for` gives :data:`SET`, where it :func:`moves_issues`. One
    closed unmerged loses its milestone, and its issues are :func:`handed_back`
    unless ``hand_back`` is false.

    """
    action = action_for(item)
    member = item.get('pull_request')
    if action is None or member is None:
        return [Change(item, action, target_milestone(found(), version) if action == SET else None)]
    if action == REMOVE:
        removed = [Change(item, REMOVE, None)]
        if not hand_back:
            return removed
        return removed + handed_back(rest, repo, read_pull(rest, repo, item['number']), version, found)
    pull = read_pull(rest, repo, item['number'])
    if not ships_in_released_line(pull, repo):
        return [Change(item, SET, target_milestone(found(), version))]
    line = line_milestone(found(), version)
    changes = [Change(item, SET, line, replace=True, line=True)]
    if moves_issues(pull, repo, merged=bool(member.get('merged_at'))):
        changes += [Change(closing, SET, line, replace=True, line=True)
                    for closing in closing_issues(rest, repo, pull) if action_for(closing) == SET]
    return changes


def timestamp(text: 'str') -> 'datetime.datetime':
    """A time as the REST API writes it, such as ``2026-12-11T17:43:18Z``."""
    return datetime.datetime.strptime(text, '%Y-%m-%dT%H:%M:%SZ')


class Bound(NamedTuple):
    """Where a backfill stops (:func:`backfill_bound`): an item at or below it belongs to a release already made."""

    #: When the previous release milestone closed, if it has.
    closed_at: 'Optional[str]'
    #: Its highest item number, where it is open.
    number: 'int' = 0

    def covers(self, item: 'dict[str, Any]') -> 'bool':
        """Whether ``item``, as the REST API lists it, is at or below the bound."""
        if self.closed_at is None:
            return item['number'] <= self.number
        return timestamp(item['created_at']) <= timestamp(self.closed_at)

    def describe(self) -> 'str':
        """The bound, as the run prints it."""
        return f'above #{self.number}' if self.closed_at is None else f'created after {self.closed_at}'


def backfill_bound(rest: 'Rest', repo: 'str', found: 'list[dict[str, Any]]',
                   target: 'tuple[int, int]') -> 'Optional[Bound]':
    """When the latest release milestone before ``target`` closed, or its highest item number while open.

    A patch release's pull requests into :data:`RELEASED` take that milestone after
    it closed (:func:`line_milestone`), so its newest item would be one of them.
    :data:`None` where no earlier release has a milestone, since then nothing tells
    the current release's items from older ones.

    """
    earlier = [(number, entry) for entry in found
               for number in [title_release(entry['title'])] if number is not None and number < target]
    if not earlier:
        return None
    _, previous = max(earlier, key=lambda pair: pair[0])
    if previous['closed_at'] is not None:
        return Bound(previous['closed_at'])
    newest = rest('GET', f'repos/{repo}/issues?milestone={previous["number"]}&state=all'
                         '&sort=created&direction=desc&per_page=1', None)
    return Bound(None, newest[0]['number'] if newest else 0)


def unmilestoned(rest: 'Rest', repo: 'str', bound: 'Bound') -> 'list[dict[str, Any]]':
    """Every issue and pull request, open or closed, with no milestone, above ``bound``.

    Listed newest first, so the listing stops at the first page that reaches
    ``bound``; numbers rise with creation, which is the order it is sorted in.

    """
    items = []  # type: list[dict[str, Any]]
    for item in pages(rest, f'repos/{repo}/issues?state=all&milestone=none&sort=created&direction=desc'):
        if bound.covers(item):
            break
        items.append(item)
    return sorted(items, key=lambda item: item['number'])


def apply(rest: 'Rest', repo: 'str', item: 'dict[str, Any]', action: 'Optional[str]',
          milestone: 'Optional[dict[str, Any]]', *, dry_run: 'bool',
          throttle: 'Callable[[], object]' = lambda: None, replace: 'bool' = False) -> 'Optional[str]':
    """Bring one item's milestone in line with ``action``; the line to print if it changed.

    ``milestone`` is the one :data:`SET` gives; :data:`REMOVE` does not need it.
    :data:`SET` gives it only to an item with none, and leaves one holding another
    milestone as it is unless ``replace``; :data:`REMOVE` takes away whichever it
    holds. ``throttle`` is called before the update is sent.

    """
    current = item.get('milestone')
    if action == SET and milestone is not None:
        if current is not None and current['number'] == milestone['number']:
            return None
        if current is not None and not replace:
            print(f'#{item["number"]}: keeps milestone {current["title"]!r}')
            return None
        value, line = milestone['number'], (f'set milestone to {milestone["title"]!r}' if current is None else
                                             f'move milestone from {current["title"]!r} to {milestone["title"]!r}')
    elif action == REMOVE:
        if current is None:
            return None
        value, line = None, f'remove milestone {current["title"]!r}'
    else:
        return None
    if not dry_run:
        throttle()
        rest('PATCH', f'repos/{repo}/issues/{item["number"]}', {'milestone': value})
    return f'#{item["number"]}: {"would " if dry_run else ""}{line}'


def main(argv: 'Optional[list[str]]' = None, rest: 'Rest' = gh_rest,
         sleep: 'Callable[[float], object]' = time.sleep) -> 'int':
    """Entry point; returns the process exit status."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--item', type=int, help='apply the rule to one issue or pull request')
    mode.add_argument('--backfill', action='store_true',
                      help="apply the rule to every item without a milestone since the previous release's")
    parser.add_argument('--repo', default=os.environ.get('GITHUB_REPOSITORY') or 'JarryShaw/PyPCAPKit')
    parser.add_argument('--version-file', default=VERSION_FILE, help='the file holding __version__')
    parser.add_argument('--dry-run', action='store_true',
                        help='report changes without making them (still reads, so needs GH_TOKEN)')
    args = parser.parse_args(argv)
    rest = retrying(rest, sleep)

    version = read_version(args.version_file)
    title = milestone_title(version)
    # Read once, and only by a change that needs a milestone.
    found = functools.lru_cache(maxsize=None)(lambda: milestones(rest, args.repo))
    if args.item is not None:
        item = rest('GET', f'repos/{args.repo}/issues/{args.item}', None)
        changes = changes_for(rest, args.repo, item, version, found)
    else:
        milestone = target_milestone(found(), version)
        # Bounded by the release before the milestone given, not before the version's.
        given = title if milestone is None else milestone['title']
        bound = backfill_bound(rest, args.repo, found(), release(given[len(PREFIX):]))
        if bound is None:
            _actions.annotate('warning', f'no release milestone before {given!r}, so nothing bounds the '
                              'backfill; no item was changed.', title=ANNOTATION)
            return 0
        print(f'backfilling items {bound.describe()} without a milestone')
        # While PATCH_PLANNED, a pull request into RELEASED replaces the change an
        # issue it closes would get on its own, whichever of the two is listed
        # first. One closed unmerged is listed again by every backfill; its own run
        # handed its issues back.
        by_number = {}  # type: dict[int, Change]
        for item in unmilestoned(rest, args.repo, bound):
            for change in changes_for(rest, args.repo, item, version, found, hand_back=False):
                if change.replace or change.item['number'] not in by_number:
                    by_number[change.item['number']] = change
        changes = [by_number[number] for number in sorted(by_number)]

    missing = [change for change in changes if change.action == SET and change.milestone is None]
    if any(not change.line for change in missing):
        if any(entry['title'] == title for entry in found()):
            message = (f'{title!r} is closed and no later release milestone is open, so no item was given one; '
                       'create the next one by hand.')
        else:
            message = f'no open milestone is titled {title!r}, so no item was given one; create it by hand.'
        _actions.annotate('warning', message, title=ANNOTATION)
    if any(change.line for change in missing):
        _actions.annotate('warning', f'no milestone is titled {title!r}, so no pull request into {RELEASED!r} '
                          'or issue it closes was given one; create it by hand.', title=ANNOTATION)

    wrote = False

    def throttle() -> 'None':
        # WRITE_INTERVAL between one update and the next, none before the first.
        nonlocal wrote
        if wrote:
            sleep(WRITE_INTERVAL)
        wrote = True

    changed = 0
    for change in changes:
        printed = apply(rest, args.repo, change.item, change.action, change.milestone, dry_run=args.dry_run,
                        throttle=throttle, replace=change.replace)
        if printed is not None:
            changed += 1
            print(printed)
    print(f'{changed} of {len(changes)} item(s) changed')
    return 0


if __name__ == '__main__':
    sys.exit(main())
