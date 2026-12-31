# -*- coding: utf-8 -*-
"""Refresh the benchmark tables of :file:`docs/source/engines.rst` from an Engine Benchmark run.

:file:`examples/benchmark/report.py` writes ``table.rst``, the Test Environment and
Test Results (Relative) sections, and ``table-versions.rst``, the Test Results
section, into the directory :file:`examples/benchmark/native.sh` fills. This script
puts the three on the page in place of the ones there and changes nothing else: the
Test Environment section keeps the page's own lead paragraph and gains a row naming
the run. The snippets mark their rows with reStructuredText footnotes (#2142), so
they go in as written; a snippet with a literal row marker, which only a
``report.py`` older than that wrote, is refused rather than converted. From the
repository root::

    python util/benchmark_tables.py RESULTS --run-id ID

``--check`` writes nothing, prints the diff and exits 1 where the page differs from
what the run gives. Either way, each of :data:`CLAIMS` the run's ratios no longer
bear out is printed, and the claim is left as written.

:file:`.github/workflows/benchmark.yml`'s ``pr`` job runs it with ``--publish``
(#4412): it commits the page on :data:`BRANCH`, with :data:`TRAILER` naming the run,
force-pushes the branch, and opens its pull request or updates the open one's body
to name the run and the claims, so ``main`` is never pushed. While that pull request
is open, a branch holding a commit the script did not make, by trailer and App
committer, or a newer run's tables, is warned about and left as it is; a merge of
``main`` into it, as GitHub's "Update branch" makes, is neither
(:func:`update_python_versions.proposals`). Nor does it propose a run older than the
one ``main``'s page names now. Standard library, its sibling
scripts and the :program:`gh` and :program:`git` CLIs only; ``--publish`` needs
:program:`gh` signed in, or ``GH_TOKEN``.

"""

from __future__ import annotations

import argparse
import difflib
import os
import pathlib
import re
# The gh and git CLIs, with a fixed argument list and no shell.
import subprocess  # nosec B404
import sys
from typing import TYPE_CHECKING, NamedTuple

try:  # #2047: run as `python util/<script>.py`, with util/ first on sys.path
    import _actions
    import update_python_versions
except ImportError:  # imported as util.<script> from the repository root
    from util import _actions, update_python_versions

if TYPE_CHECKING:
    from typing import Optional, Sequence

#: The checkout the script reads and writes.
ROOT = pathlib.Path(__file__).resolve().parents[1]
#: The repository whose runs the page links, unless ``$GITHUB_REPOSITORY`` names one.
REPO = 'JarryShaw/PyPCAPKit'
#: The page, as git and the contents API name it.
PATH = 'docs/source/engines.rst'
#: The page, in this checkout.
PAGE = ROOT / PATH
#: The snippets ``native.sh`` writes, as ``report.py``'s ``--rst-out`` and
#: ``--versions-rst-out`` name them.
RATIOS, VERSIONS = 'table.rst', 'table-versions.rst'
#: The three sections, in the order the page holds them.
ENVIRONMENT, RESULTS, RELATIVE = 'Test Environment', 'Test Results', 'Test Results (Relative)'
#: A section heading: a title line, then an underline of one repeated character.
HEADING = re.compile(r'(?m)^(\S[^\n]*)\n([=\-~^"])\2+\n')
#: A hyperlink target at the margin, such as the page's closing ``.. _libpcap:`` or a
#: bare ``:ref:`` label.
TARGET = re.compile(r'(?m)^\.\. _[^:\n]+:(?: |$)')
#: A comment at the margin: ``..`` and no directive, footnote, substitution or target.
COMMENT = re.compile(r'\.\.(?:$| (?![_\[|])(?!\S+::))')
#: The run a page's Test Environment names, as :func:`run_row` writes it.
RUN_ID = re.compile(r'(?m)^     - Engine Benchmark run `(\d+)$')
#: A literal row marker, or the legend explaining one, as ``report.py`` wrote them
#: before #2142 made them footnotes.
LITERAL_MARK = re.compile(r'(?m)^``[\w-]+`` [†‡¶]|^``[†‡¶]``')
#: The runner the snippet's Image row names, as ``benchmark.yml`` passes ``--image``.
RUNNER = re.compile(r'``GitHub-hosted (\S+), image ')
#: A row of a simple table: the engine, and the relative time and observed range.
ROW = re.compile(r'^``([\w-]+)``(?: \[[^\]]*\]_)?\s+(\S+)\s+(\S+)\s+\d+\s*$')

#: The branch the workflow proposes a refresh on, and the one it targets.
BRANCH = 'bot/engine-benchmark'
BASE = 'main'
#: The commit's subject and the pull request's title.
TITLE = "docs: refresh engines.rst's benchmark tables"
#: The commit trailer naming the run whose tables a commit proposes.
TRAILER = 'Engine-Benchmark-Run'
#: The repository's pull request template, which the body fills in.
TEMPLATE = ROOT / '.github' / 'PULL_REQUEST_TEMPLATE.md'
#: What a push says when moving the branch would change a workflow file, which
#: the App's token has no permission to do.
WORKFLOWS_REFUSAL = 'without `workflows` permission'

class Claim(NamedTuple):
    """A prose claim about the engines' order."""

    #: The file stating it, from the repository root.
    file: 'str'
    #: Its text, whitespace flattened, as the file holds it.
    text: 'str'
    #: The engines it says run faster than ``pcapkit``'s own engine, and slower.
    faster: 'tuple[str, ...]'
    slower: 'tuple[str, ...]'


#: The third-party engines but PyShark, as ``engine=`` spells them in the ratio table.
_FASTER = ('scapy', 'dpkt', 'pypcap', 'pcap_ct', 'pypcapfile')
#: Each prose claim about the order, found by grepping ``engines.rst``, ``index.rst``
#: and ``README.md`` for it (#4412); ``README.md`` makes none. A claim holds where the
#: whole observed range of each engine it names is on its side of ``pcapkit``'s 1.
CLAIMS = (
    Claim(PATH, "engine is slower than every third-party engine below except `PyShark`_",
          _FASTER, ('pyshark',)),
    Claim('docs/source/index.rst', 'every one of them but `PyShark`_ is faster', _FASTER, ('pyshark',)),
    # #4408: develop's page, which reaches main with the next minor or major release.
    Claim('docs/source/choosing.rst', ':term:`default engine` is slower per frame than DPKT', ('dpkt',), ()),
)


def run(*argv: 'str', check: 'bool' = True) -> 'subprocess.CompletedProcess[str]':
    """``argv`` in :data:`ROOT`; a failure raises :exc:`RuntimeError` unless ``check`` is false."""
    proc = subprocess.run(list(argv), cwd=ROOT, capture_output=True, text=True, check=False)  # nosec B603 B607
    if check and proc.returncode != 0:
        raise RuntimeError(f'{argv[0]} {argv[1]} failed ({proc.returncode}): {proc.stderr.strip()}')
    return proc


def spans(text: 'str', titles: 'Sequence[str]') -> 'list[tuple[int, int]]':
    """Where ``text``'s sections ``titles`` are, each from its heading to the next one's, in that order.

    The last runs to the next heading or margin hyperlink target, else to the end.

    """
    found = [(match.group(1), match.start(), match.end()) for match in HEADING.finditer(text)]
    names = [name for name, _, _ in found]
    if not set(titles) <= set(names):
        raise ValueError(f'no {sorted(set(titles) - set(names))} section')
    first = names.index(titles[0])
    last = first + len(titles)
    if names[first:last] != list(titles):
        raise ValueError(f'the sections {list(titles)} are not consecutive')
    starts = [start for _, start, _ in found[first:last]]
    after = found[last][1] if last < len(found) else len(text)
    target = TARGET.search(text, found[last - 1][2])
    ends = [*starts[1:], min(after, target.start()) if target else after]
    # What leads the next heading, such as its :ref: label, stays with it.
    return [(start, kept_from(text, heading, end))
            for start, (_, _, heading), end in zip(starts, found[first:last], ends)]


def kept_from(text: 'str', start: 'int', end: 'int') -> 'int':
    """Where the run of blank lines, hyperlink targets and comments ending ``text[start:end]`` begins."""
    cut, held = end, 0
    for line in reversed(text[start:end].splitlines(keepends=True)):
        if line.strip() and line[0] in ' \t':
            held += len(line)  # a body, kept only under a target or a comment
        elif not line.strip() and held:
            held += len(line)  # a blank line within that body
        elif not line.strip():
            cut -= len(line)
        elif line.strip() and (TARGET.match(line) or COMMENT.match(line)):
            cut, held = cut - held - len(line), 0
        else:
            break
    return cut


def split(text: 'str', titles: 'Sequence[str]') -> 'list[str]':
    """``text``'s sections ``titles``, as :func:`spans` finds them."""
    return [text[start:end] for start, end in spans(text, titles)]


def run_row(run_id: 'str', runner: 'str', repo: 'str') -> 'str':
    """The Test Environment row naming run ``run_id`` on ``runner``."""
    return (f'   * - Run\n     - Engine Benchmark run `{run_id}\n'
            f'       <https://github.com/{repo}/actions/runs/{run_id}>`__, on\n'
            f"       GitHub's hosted ``{runner}`` runner\n")


def render(page: 'str', results: 'pathlib.Path', run_id: 'str', repo: 'str' = REPO) -> 'str':
    """``page`` with its three sections replaced by those of the run whose snippets are in ``results``."""
    ratios = (results / RATIOS).read_text(encoding='utf-8')
    versions = (results / VERSIONS).read_text(encoding='utf-8')
    for name, text in ((RATIOS, ratios), (VERSIONS, versions)):
        if LITERAL_MARK.search(text):
            raise ValueError(f'{name} marks a row with a literal symbol, as report.py did before #2142; '
                             'render the run again with this tree\'s examples/benchmark/report.py')
    environment, relative = split(ratios, (ENVIRONMENT, RELATIVE))
    (results_section,) = split(versions, (RESULTS,))
    where = spans(page, (ENVIRONMENT, RESULTS, RELATIVE))
    old_environment = page[where[0][0]:where[0][1]]

    marker = '.. list-table::\n\n'
    if marker not in environment or marker not in old_environment:
        raise ValueError(f'a {ENVIRONMENT} section without a list-table')
    match = RUNNER.search(environment)
    if match is None:
        raise ValueError(f'{RATIOS}\'s Image row names no GitHub-hosted runner')
    # The page's own lead stays; the table is the run's, led by a row naming it.
    lead = old_environment[:old_environment.index(marker)]
    table = environment[environment.index(marker) + len(marker):]
    sections = [lead + marker + run_row(run_id, match.group(1), repo) + table, results_section, relative]
    pieces, at = [], 0
    for (start, end), section in zip(where, sections):
        pieces += [page[at:start], section.rstrip('\n') + '\n']
        at = end
    return ''.join(pieces) + page[at:]


def run_of(page: 'str') -> 'Optional[int]':
    """The run ``page``'s Test Environment names, if it names one."""
    match = RUN_ID.search(page)
    return None if match is None else int(match.group(1))


def ratios_of(text: 'str') -> 'dict[str, tuple[float, float]]':
    """Each measured engine's observed range in the Test Results (Relative) section of ``text``."""
    (relative,) = split(text, (RELATIVE,))
    found = {}
    for line in relative.splitlines():
        match = ROW.match(line)
        if match is None:
            continue
        engine, median, spread = match.groups()
        if median == '1' and spread == '*baseline*':
            continue
        try:
            low, _, high = spread.partition('-')
            found[engine] = (float(low), float(high or low))
        except ValueError:
            continue  # *not measured*
    return found


def broken(text: 'str', root: 'pathlib.Path' = ROOT,
           claims: 'Sequence[Claim]' = CLAIMS) -> 'list[str]':
    """Each of ``claims`` the page ``text`` does not bear out, with why, for the pull request body.

    A claim on the page is read from ``text``, any other from its file under ``root``.

    """
    ranges = ratios_of(text)
    found = []
    for claim in claims:
        if claim.file != PATH and not (root / claim.file).is_file():
            continue  # #4408: a page this tree does not have yet
        stated = ' '.join((text if claim.file == PATH else
                           (root / claim.file).read_text(encoding='utf-8')).split())
        if claim.text not in stated:
            found.append(f'{claim.file}: "{claim.text}" is no longer there, so this script checks nothing; '
                         'update CLAIMS in util/benchmark_tables.py')
            continue
        why = []
        for engine in claim.faster:
            if engine not in ranges:
                why.append(f'`{engine}` was not measured')
            elif ranges[engine][1] >= 1:
                why.append(f'`{engine}` ran at {ranges[engine][0]:g}-{ranges[engine][1]:g} of `pcapkit`')
        for engine in claim.slower:
            if engine not in ranges:
                why.append(f'`{engine}` was not measured')
            elif ranges[engine][0] <= 1:
                why.append(f'`{engine}` ran at {ranges[engine][0]:g}-{ranges[engine][1]:g} of `pcapkit`')
        if why:
            found.append(f'{claim.file}: "{claim.text}" -- ' + '; '.join(why))
    return found


def open_pull_request(repo: 'str') -> 'Optional[str]':
    """The open pull request from ``repo``'s own :data:`BRANCH` into :data:`BASE`, by number."""
    numbers = run('gh', 'pr', 'list', '--repo', repo, '--head', BRANCH, '--base', BASE, '--state', 'open',
                  '--json', 'number,isCrossRepository',
                  '--jq', '.[] | select(.isCrossRepository | not) | .number').stdout.split()
    return numbers[0] if numbers else None


def body(run_url: 'str', claims: 'Sequence[str]') -> 'str':
    """The pull request template, ``docs`` ticked, filled in for the run at ``run_url``."""
    text = TEMPLATE.read_text(encoding='utf-8')
    text = re.sub(r'(?m)^- \[ \] `docs`', '- [x] `docs`', text)
    text = re.sub(r'(?m)^(- \[ \] `make test` passes.*)$', r"\1 -- not run here; this pull request's checks run it",
                  text)
    # The changelog box, found by its link rather than by the wording around it.
    text = re.sub(r'(?m)^(- \[ \] .*\[changelog entry\].*)$', r'\1 — N/A — centralised in #657', text)
    found = '\n'.join(f'- {claim}' for claim in claims) if claims else '- none'
    description = (f'Refreshes the Test Environment, Test Results and Test Results (Relative) sections of `{PATH}` '
                   f'from Engine Benchmark run {run_url}, with `python util/benchmark_tables.py`. Opened by the '
                   'Engine Benchmark workflow; each later scheduled run force-pushes this branch and rewrites this '
                   'body, unless a commit pushed here by hand, other than a merge of `main`, holds it until this '
                   'pull request merges or closes.\n\n'
                   f'Ordering claims this run no longer bears out, left as written:\n\n{found}')
    placeholder = re.search(r'(?m)^&emsp; Explanation of your \*pull request\*.*$', text)
    if placeholder is None:
        return text.rstrip('\n') + '\n\n' + description + '\n'
    return text[:placeholder.start()] + description + text[placeholder.end():].rstrip('\n') + '\n'


def push(lease: 'str') -> 'subprocess.CompletedProcess[str]':
    """``HEAD`` to ``origin``'s :data:`BRANCH`, if that is still at ``lease`` (``''``: absent)."""
    return run('git', 'push', f'--force-with-lease=refs/heads/{BRANCH}:{lease}', 'origin',
               f'HEAD:refs/heads/{BRANCH}', check=False)


def hold(why: 'str') -> 'int':
    """Warn that :data:`BRANCH` is left as it is, and why; the job still passes."""
    _actions.annotate('warning', why, title=f'Not updating {BRANCH}')
    return 0


def raw(repo: 'str', ref: 'str') -> 'subprocess.CompletedProcess[str]':
    """:data:`PATH` as ``repo``'s ``ref`` holds it now."""
    return run('gh', 'api', '-H', 'Accept: application/vnd.github.raw', f'repos/{repo}/contents/{PATH}?ref={ref}',
               check=False)


def publish(repo: 'str', text: 'str', run_id: 'str', claims: 'Sequence[str]') -> 'int':
    """Commit ``text``, run ``run_id``'s tables, as :data:`PATH` on :data:`BRANCH`, push it, and open or update
    its pull request."""
    slug = os.environ.get('APP_SLUG', '')
    if not re.fullmatch(r'[\w-]+', slug):
        raise ValueError(f'APP_SLUG {slug!r} is not an App slug')
    bot_id = os.environ.get('APP_BOT_ID', '')
    email = f'{bot_id}+{slug}[bot]@users.noreply.github.com' if bot_id.isdigit() else \
        f'{slug}[bot]@users.noreply.github.com'
    run_url = f'https://github.com/{repo}/actions/runs/{run_id}'
    # main as it is now, not the checkout: a re-run keeps the run's own commit.
    now = raw(repo, BASE)
    if now.returncode:
        raise RuntimeError(f'cannot read {PATH} on {BASE}: {now.stderr.strip()}')
    if now.stdout == text:  # a re-run after its pull request merged
        print(f'{BASE} already holds these tables; nothing to propose')
        return 0
    newest = run_of(now.stdout)
    if newest is not None and newest > int(run_id):
        return hold(f'{PATH} already holds run {newest}\'s tables, newer than run {run_id}\'s.')
    run('git', 'add', '--', PATH)
    if run('git', 'diff', '--cached', '--quiet', check=False).returncode == 0:
        print(f'{PATH} already holds these tables; nothing to propose')
        return 0

    # As cron-python-versions.yml's `pr`: the lease is the tip whose commits were read.
    # A hand fix amended into its commit keeps the trailer but not its committer.
    found = update_python_versions.ahead(ROOT, BRANCH, trailer=TRAILER, committer=email)
    lease = '' if found is None else found[0]
    number = None if found is None else open_pull_request(repo)
    if number is not None:
        held = found[1]
        if update_python_versions.foreign(held):
            return hold(f'it holds commits this workflow did not make; merge or close pull request #{number}, '
                        f'or delete the branch, to have run {run_id} proposed.')
        proposed = max((int(ran) for ran in held if ran and ran.isdigit()), default=0)
        if proposed > int(run_id):
            return hold(f'pull request #{number} proposes run {proposed}, newer than run {run_id}.')
        # What it already proposes, such as a re-run's, is not pushed again.
        tables = raw(repo, BRANCH)
        if tables.returncode == 0 and tables.stdout == text:
            print(f'pull request #{number} already proposes these tables')
            return 0
    run('git', '-c', f'user.name={slug}[bot]', '-c', f'user.email={email}', 'commit', '--quiet',
        '-m', TITLE, '-m', f'From Engine Benchmark run {run_url}.', '-m', f'{TRAILER}: {run_id}')

    pushed = push(lease)
    if pushed.returncode and lease and WORKFLOWS_REFUSAL in pushed.stderr:
        # main changed a workflow file since the branch was cut; a new branch moves
        # none. The lease is the tip read above, so nothing else is deleted.
        print(f'recreating {BRANCH}, which this token cannot move past a workflow change; '
              'its open pull request, if any, closes and a new one opens')
        run('git', 'push', f'--force-with-lease=refs/heads/{BRANCH}:{lease}', 'origin', f':refs/heads/{BRANCH}')
        pushed = push('')
        number = None
    if pushed.returncode:
        raise RuntimeError(f'git push failed ({pushed.returncode}): {pushed.stderr.strip()}')

    if number is not None:
        run('gh', 'pr', 'edit', number, '--repo', repo, '--body', body(run_url, claims))
        print(f'updated pull request #{number}')
    else:
        url = run('gh', 'pr', 'create', '--repo', repo, '--base', BASE, '--head', BRANCH, '--title', TITLE,
                  '--body', body(run_url, claims)).stdout.strip()
        print(f'opened {url}')
    return 0


def main(argv: 'Optional[list[str]]' = None) -> 'int':
    parser = argparse.ArgumentParser(description="Refresh engines.rst's benchmark tables from an "
                                                 'Engine Benchmark run.')
    parser.add_argument('results', type=pathlib.Path,
                        help=f'the directory native.sh wrote, holding {RATIOS} and {VERSIONS}')
    parser.add_argument('--run-id', required=True, help='the Engine Benchmark run the tables come from')
    parser.add_argument('--repo', default=os.environ.get('GITHUB_REPOSITORY') or REPO,
                        help=f'repository the run belongs to (default: $GITHUB_REPOSITORY, else {REPO})')
    parser.add_argument('--page', type=pathlib.Path, default=PAGE, help='the page to rewrite')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--check', action='store_true', help='write nothing; exit 1 where the page would change')
    mode.add_argument('--publish', action='store_true',
                      help=f'also commit the page on {BRANCH} and open or update its pull request')
    args = parser.parse_args(argv)
    if not args.run_id.isdigit():
        parser.error(f'--run-id {args.run_id!r} is not a run id')

    page = args.page.read_text(encoding='utf-8')
    try:
        text = render(page, args.results, args.run_id, args.repo)
    except (OSError, ValueError) as error:
        print(f'benchmark_tables.py: {error}', file=sys.stderr)
        return 2
    claims = broken(text)
    for claim in claims:
        print(f'claim no longer holds: {claim}')

    if args.check:
        diff = list(difflib.unified_diff(page.splitlines(keepends=True), text.splitlines(keepends=True),
                                         f'{args.page} (now)', f'{args.page} (run {args.run_id})'))
        sys.stdout.writelines(diff)
        return 1 if diff else 0
    args.page.write_text(text, encoding='utf-8')
    print(f'{args.page}: tables of run {args.run_id}' + ('' if text != page else ', unchanged'))
    if args.publish:
        return publish(args.repo, text, args.run_id, claims)
    return 0


if __name__ == '__main__':
    sys.exit(main())
