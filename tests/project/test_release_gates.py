# -*- coding: utf-8 -*-
"""Tests that nothing in the workflows that publish does so ungated or unpublished.

Covers :file:`.github/workflows/create-release.yml` (everything up to
:class:`TestYAMLAgreesWithTheScanner`) and :file:`.github/workflows/cron-conda.yml`,
whose conda build bumps #1632 found neither tagged nor uploaded. The two share only
the scanner, the expression evaluator and the cascade model below.

#641: a publishing job with no ``environment:`` -- a ``pypi`` job whose
``environment: release`` is commented out while the same snippet's ``id-token:
write`` stays live, or a ``conda`` job with none at all. A scheduled vendor crawl
that bumps the version enters that workflow, so both package indexes are then
reachable with no human in the path. A missing ``environment:`` fails, warns and
shows nothing in a run, and a line missing from a commented block reads as disabled
on purpose, so only an assertion over the file can notice it.

The rule is not a copy of the file: **every job in that workflow that runs a
publishing action or pushes to git must declare an** ``environment:``, which also
catches a new, renamed or reordered job. It generalises over job *identity*, not
publishing *mechanism*: :data:`PUBLISHING_MARKERS` is a hand-maintained list of
substrings, so a route it does not name -- ``twine upload``, a renamed fork of a
pinned action, a ``curl`` at an index -- passes while ungated.
:class:`TestMarkersStillMatch` keeps the existing markers from going blind but
cannot add one; a new publishing route needs its marker added here.

Deliberately untested, because a unit-tier test cannot:

* **Whether the environments exist and have required reviewers.** That is
  repository settings: an ``environment:`` naming a missing environment is created
  implicitly with no protection rules, so passing here is necessary, not
  sufficient. Checking needs an authenticated ``GET
  /repos/{owner}/{repo}/environments``, and the unit tier runs on a fresh clone with
  no network and no token, so the workflow's own comment and #641 record it.
* **Whether GitHub requests one approval per environment or per matrix leg.** That
  is runner behaviour, observable only in a real run, and moot while ``pypi``, the
  release's one matrix job, has no required reviewer (#887). It matters only if a
  matrix job is gated by its own environment.

:mod:`yaml` comes only with the ``test`` extra, so the scanner is hand-rolled and
:class:`TestYAMLAgreesWithTheScanner` checks it against :func:`yaml.safe_load`,
skipping without that extra -- the split
``test_the_rewritten_date_is_a_string_and_not_a_yaml_date`` in
:file:`tests/project/test_bump_version.py` makes.

#888: one guard for every job past ``version_check`` -- "the ``v*`` tag exists" as
a proxy for "this version was published" -- diverges when a release half-completes,
and every downstream job then skips while the run reports green.
:class:`TestEvidenceBasedGating` checks that ``tag``, ``pypi`` and ``conda`` each read
their own evidence, and that their ``if:`` conditions bypass the default status
check with ``!cancelled()``: otherwise a job whose ``needs:`` includes a
legitimately skipped predecessor is skipped before its ``if:`` is evaluated.
:func:`declared_if` reads an ``if:``, folded-scalar form included, the same textual
way the rest of this module reads ``environment:`` and ``needs:``.

#905's cross-review of #888 found two defects no string assertion can catch,
because neither shows until the workflow runs:

* **``release_status`` demanding uniformity across the release jobs** reads a
  self-heal -- ``github``/``tag`` skipping because their artefacts exist,
  ``pypi``/``conda`` succeeding because theirs did not -- as #888's stranded
  partial, and errors on the run that fixes it.
  :class:`TestReleaseStatusScriptExecutesCorrectly` runs the step's script over the
  shapes a real run can take; the uniformity bug fails the self-heal row.
* **``python3`` source indented by its YAML block scalar** compiles only on Python
  3.14; 3.9 through 3.13 each raise ``IndentationError: unexpected indent``,
  measured. A snippet that runs before ``actions/setup-python`` gets the runner
  image's ``python3`` -- 3.12 on ``ubuntu-latest`` when #905 measured it.
  :class:`TestPythonSnippetsSurviveOlderInterpreters` runs each snippet under an
  interpreter older than 3.14 found on ``PATH``, skipping otherwise, since compiling
  under a 3.14 test runner proves nothing.

#962: the same argument holds one layer up, for the ``if:`` expressions. On #961
each strengthened text assertion was defeated by a mutation it had not anticipated,
because vocabulary is not structure and structure is not meaning.
:class:`TestGateExpressionsEvaluateCorrectly` **evaluates** each gate over the
scenarios a real run can be in, so a mutation that changes the truth table is
caught however it is spelled: reversed operands, ``contains(fromJSON(...))``, a
``!=`` negation, a ``true ||`` prefix, a one-character ``&&``-to-``||`` slip.

The text assertions **stay**, settled on #962: they cost nothing, their failure
names the clause rather than a scenario row, and without them an evaluator bug would
leave the gates unpinned -- #962's failure one layer down. The layers catch
different things, and :class:`TestGateMutationsChangeTheTruthTable` records which
rejects which: a ``true ||`` prefix is invisible to the text layer and obvious to
the evaluator, while reversed operands leave the truth table unchanged, so only the
text layer sees them.

#967: rows holding every evidence output at ``'true'`` or ``'false'`` cannot tell
``<evidence> == 'false'`` from ``<evidence> != 'true'``, and the text layer never
checks which comparison is made, so that edit is invisible to both layers. The two
diverge only on an output that is neither, in the dangerous direction: ``!=
'true'`` publishes where ``== 'false'`` skips. :func:`gate_rows` therefore carries,
per gated job, a row with that job's evidence at ``null`` -- the only row that
mutation fails.

:func:`evaluate_condition` implements only the subset this workflow uses: ``!``,
``&&``, ``||``, parentheses, ``==``/``!=`` against single-quoted literals, integer
literals, ``startsWith``, ``contains``, ``fromJSON``, ``case``, the status-check functions,
and ``needs.<job>.result`` / ``needs.<job>.outputs.<NAME>`` / ``github.*`` lookups.
``contains``, ``fromJSON`` and ``always()`` appear in no gate; they exist so the
mutation table is *evaluated* rather than rejected, since a parse error would look
like a caught mutation. ``case`` evaluates ``conda-update``'s ``report-attempt``
output (:issue:`3987`). Anything else raises :exc:`UnsupportedExpression`, and
``test_every_declared_if_is_evaluable`` makes the file outgrowing the subset a loud
failure.

Two pieces of runner behaviour stay out of the evaluator and are modelled beside
it, by :func:`cascade_skipped_by` and :func:`job_runs`, for the jobs that turn on
them (#1632):

* **The implicit ``success()``** Actions prepends to an ``if:`` that calls no
  status-check function. It applies to ``github``, which is why
  ``test_github_runs_when_its_own_v_tag_is_missing`` says it evaluates the
  *declared* condition; ``tag``/``pypi``/``conda`` all open with ``!cancelled()``,
  so for them the declared condition is the whole gate.
* **The cascade-skip** of such a job, before its ``if:`` is evaluated, once a
  ``needs:`` ancestor skipped or failed. ``!cancelled()`` exists to escape it, and
  ``test_evidence_gated_jobs_survive_a_legitimately_skipped_predecessor`` pins that
  textually.

#1632 is a job that does not escape it, so for :file:`cron-conda.yml` the cascade is
evaluated, not only asserted. That workflow runs on ``workflow_run`` (#731) and
skips its own ``unit-tests`` gate on that event; ``conda-update`` escapes with
``!cancelled()`` and commits a build bump, and a ``conda-tag`` or ``conda-dist``
calling no status-check function is skipped behind it by the implicit
``success()`` -- how the bumps #1632 lists were committed but neither tagged nor
uploaded. Measured on run 38325136710: ``Update requirements.txt`` succeeded with
its Bump, Commit and Push steps green (pushing ``f4f94bcad``), and both downstream
jobs reported ``skipped``.

Both conditions evaluated **true** on that run, so the defect sits below an
``if:``, where no evaluation of one can see it -- #962's argument one layer down.
:class:`TestCondaBumpIsTaggedAndUploaded` therefore goes through :func:`job_runs`,
which composes the declared condition with :func:`cascade_skipped_by`'s model of
the implicit check, and :class:`TestTheCascadeModel` pins that model on fixtures,
#1632's condition text included, so it cannot drift into agreeing with the file.

A second hazard: two runs can compute the same bump from one checkout, and the
second reports the bump the first already pushed, so a ``conda-tag`` reading that
report re-creates an existing tag and fails. Run 38325153882 was one: raised by
``Unit Tests`` 38323026585 for 01151b13f, 12 s after 38325136710 was raised by
38323045571 for 9083163f5, both on ``main``'s tip 2e941bbb7 -- two runs in a merge
wave, not one ``workflow_run`` firing twice. ``conda-update``'s ``CONDA_CHANGED``
therefore reads its Push Changes step's verdict on what landed, so the rows carry
*step* outputs that :func:`resolve_outputs` maps through the job's declared
``outputs:``, and :class:`TestCondaPushReportsWhatLanded` runs that step's script
against a local origin.

A third hazard (#1643's review): a Push Changes that rebases onto whatever ``main``
then holds, and a Conda Tag that tags ``main``'s tip after a ``git pull``, let a
commit landing mid-run be tagged and uploaded with no ``Unit Tests`` verdict of its
own. So Push Changes pushes only when what its rebase brings in is covered by
:file:`util/verdict_covers_checkout.py`'s rule, and Conda Tag tags the
``CONDA_COMMIT`` it pushed; :class:`TestCondaTagTagsWhatWasPushed` runs Conda Tag's
own steps after it.

The ``unit-tests`` gate and the ``verdict`` job belong to :file:`cron-head.yml`
(#1967), which ``cron-conda.yml`` calls as its ``head`` job. The rows say whether
each runs, :data:`HEAD_JOBS` are decided against that file, and the jobs of
``cron-conda.yml`` read ``head``'s result and its ``verified`` output.

"""

from __future__ import annotations

import itertools
import json
import os
import pathlib
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from typing import TYPE_CHECKING

from tests._support import bash_argv, disable_git_maintenance, scale_timeout

if TYPE_CHECKING:
    from typing import Optional

#: Test tier (#1958): checks the release and conda workflows' gates.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]

#: The workflow #641 is about, and the one every test above
#: :class:`TestCondaBumpIsTaggedAndUploaded` reads.
#:
#: Not the only one that publishes (#1632): :file:`cron-conda.yml` uploads to
#: anaconda.org and attaches the same packages to a GitHub Release, from its
#: ``conda-dist`` job (``anaconda/actions/upload-package`` and
#: ``ncipollo/release-action``, :file:`cron-conda.yml` at the end of the
#: file). It is read through :data:`CONDA_WORKFLOW` below, for whether a bump
#: reaches those uploads at all; the ``environment:`` rule in this module is
#: asserted over *this* file only. ``conda-dist`` names ``anaconda`` (#1968),
#: but for its ``ANACONDA_TOKEN`` rather than as an approval gate, which
#: :mod:`tests.project.test_secret_environments_1968` checks.
#:
#: :file:`cron-vendor.yml` does build and commit without uploading, and
#: :file:`deploy-pages.yml` publishes documentation rather than a package,
#: which is a separate question from #641 and is not gated here.
WORKFLOW = ROOT / '.github' / 'workflows' / 'create-release.yml'

#: Strings whose presence in a job means that job has an effect outside the run,
#: each mapped to what it does, so a failure can say *why* the job needed a gate.
#:
#: Matched as substrings of the job's source with comments stripped, which is
#: coarse on purpose -- an action pinned to a different version, or reached through
#: a different input, still matches. ``git push`` is here because the ``tag`` job's
#: write to ``main`` does not go through an action at all, and its ``permissions:
#: {}`` makes the job look inert while the deploy key it loads does the writing.
#:
#: **Extend this when a new publishing route is added to the workflow.** Being an
#: allowlist, it is silent about a mechanism it does not name -- see the limitation
#: spelled out in this module's docstring.
PUBLISHING_MARKERS = {
    'pypa/gh-action-pypi-publish': 'uploads a distribution to PyPI or TestPyPI',
    'anaconda/actions/upload-package': 'uploads a package to anaconda.org',
    'softprops/action-gh-release': 'creates a public GitHub Release, and the tag it names',
    # ``pypi`` and ``conda`` attach their files with ``gh release upload``
    # (#1634), which util/release_upload.py runs (#1967).
    'util/release_upload.py': 'attaches a file to a public GitHub Release',
    'git push': 'pushes a commit or a tag to the repository',
}

#: A top-level job header, i.e. a mapping key at two spaces of indent.
_JOB_HEADER = re.compile(r'^ {2}([A-Za-z_][A-Za-z0-9_-]*):[ \t]*(?:#.*)?$')
#: A job-level ``environment:`` key, i.e. at four spaces of indent. A commented
#: ``#environment:`` cannot match this, which is the whole point -- that is the
#: exact shape #641 was.
_ENVIRONMENT = re.compile(r'^ {4}environment:[ \t]*(.*)$')
#: The ``name:`` of an ``environment:`` written in its mapping form.
_ENVIRONMENT_NAME = re.compile(r'^ {6}name:[ \t]*(\S+)')
#: A job-level ``needs:`` key written as a single-line inline list, i.e.
#: ``needs: [ a, b ]``. The only form this workflow uses -- confirmed by
#: :class:`TestYAMLAgreesWithTheScanner` -- so, like :data:`PUBLISHING_MARKERS`,
#: extending it to the multi-line ``needs:\n  - a`` form is a maintenance
#: obligation for whoever adds one, not something this scan infers.
_NEEDS = re.compile(r'^ {4}needs:[ \t]*\[([^\]]*)\][ \t]*(?:#.*)?$')
#: A job-level ``if:`` key, either inline (``if: ${{ ... }}``) or opening a
#: folded block scalar (``if: >-``, continued below at six spaces), the form
#: ``tag``/``pypi``/``conda``'s conditions take since they run past one
#: comfortable line (#888); :func:`declared_if` handles both.
_IF = re.compile(r'^ {4}if:[ \t]*(.*)$')
#: A job-level ``steps:`` key anchored (``&name``) or aliased (``*name``) whole,
#: the form a KTLO twin shares its target's steps in (#1738, #3691).
_STEPS_ALIAS = re.compile(r'^ {4}steps:[ \t]+([&*])([A-Za-z_][A-Za-z0-9_-]*)[ \t]*(?:#.*)?$')


def strip_comments(text: 'str') -> 'str':
    """``text`` with YAML comments removed, for substring matching only.

    Naive -- it would also cut a ``#`` inside a scalar -- and that is acceptable
    here because the result is never parsed, only searched for the literals in
    :data:`PUBLISHING_MARKERS`. Doing it at all matters: without it, a comment
    *explaining* why a job is gated would count as evidence that it publishes.

    """
    return '\n'.join(re.sub(r'(?:(?<=\s)|^)#.*$', '', line) for line in text.splitlines())


def job_blocks(text: 'str', source: 'Optional[pathlib.Path]' = None) -> 'dict[str, str]':
    """``{job name: the job's own lines}`` for a workflow's top-level ``jobs:``.

    Indentation-based rather than a YAML parse, so that this module keeps working
    on a fresh clone without the ``test`` extra, where PyYAML is not installed.
    :class:`TestYAMLAgreesWithTheScanner` is what stops the two from drifting.

    ``source`` only names the file in the failure message, and defaults to
    :data:`WORKFLOW` for the callers scanning that one -- a message naming
    ``create-release.yml`` for a scan of ``cron-conda.yml`` (#1632) would send
    the reader to the wrong file.

    """
    lines = text.splitlines()

    try:
        start = next(i for i, line in enumerate(lines) if line.rstrip() == 'jobs:')
    except StopIteration:
        raise AssertionError(
            f'no top-level `jobs:` mapping found in {source or WORKFLOW}') from None

    blocks = {}  # type: dict[str, list[str]]
    current = None  # type: Optional[str]
    for line in lines[start + 1:]:
        stripped = line.strip()
        # A blank line or a comment belongs to whatever block is open; neither
        # carries indentation that can be trusted to end one.
        if stripped and not stripped.startswith('#') and not line.startswith('  '):
            break  # dedented back to a top-level key, so `jobs:` is over

        header = _JOB_HEADER.match(line)
        if header is not None:
            current = header.group(1)
            blocks[current] = []
            continue
        if current is not None:
            blocks[current].append(line)

    # #3691: a job's ``steps: *name`` is the steps another's ``steps: &name``
    # anchors, as YAML reads it, so a twin's publishing steps are scanned too.
    anchored = {}  # type: dict[str, list[str]]
    for body in blocks.values():
        for index, line in enumerate(body):
            match = _STEPS_ALIAS.match(line)
            if match is not None and match.group(1) == '&':
                steps = list(itertools.takewhile(
                    lambda nested: not nested.strip() or nested.lstrip().startswith('#')
                    or len(nested) - len(nested.lstrip(' ')) > 4, body[index + 1:]))
                while steps and (not steps[-1].strip() or steps[-1].lstrip().startswith('#')):
                    steps.pop()  # the next job's own comments
                anchored[match.group(2)] = ['    steps:', *steps]
    for name, body in blocks.items():
        for index, line in enumerate(body):
            match = _STEPS_ALIAS.match(line)
            if match is not None and match.group(1) == '*':
                blocks[name] = body[:index] + anchored[match.group(2)] + body[index + 1:]
                break

    return {name: '\n'.join(body) for name, body in blocks.items()}


def declared_environment(block: 'str') -> 'Optional[str]':
    """The environment a job block declares, or :data:`None` for an ungated job.

    Handles both spellings: ``environment: pypi`` and the mapping form that
    carries a ``url:`` alongside its ``name:``.

    """
    lines = block.splitlines()
    for index, line in enumerate(lines):
        match = _ENVIRONMENT.match(line)
        if match is None:
            continue

        inline = match.group(1).split('#')[0].strip()
        if inline:
            return inline.strip('\'"')

        for nested in lines[index + 1:]:
            name = _ENVIRONMENT_NAME.match(nested)
            if name is not None:
                return name.group(1).strip('\'"')
            if nested.strip() and not nested.startswith(' ' * 6):
                break
        raise AssertionError(f'`environment:` declared with no name:\n{line!r}')
    return None


def declared_needs(block: 'str') -> 'list[str]':
    """The job names in this job's ``needs: [ ... ]`` list, empty if it has none.

    ``version_check`` has no ``needs:`` at all and correctly returns ``[]``
    rather than raising, since it is the root of the graph this module walks,
    ahead of ``unit-tests`` (#1052).

    """
    for line in block.splitlines():
        match = _NEEDS.match(line)
        if match is not None:
            return [name.strip() for name in match.group(1).split(',') if name.strip()]
    return []


def declared_if(block: 'str') -> 'str':
    """The job's own ``if:`` condition, flattened to one line; ``''`` if it has none.

    Handles both the single-line ``if: ${{ ... }}`` form used elsewhere in this
    file and the folded block-scalar form (``if: >-``, continued below at six
    spaces) that ``tag``, ``pypi`` and ``conda`` use for conditions running
    past one line (#888).

    Folding here is "join each continuation line with a single space", which is
    what YAML does to a ``>``/``>-`` scalar whose content lines all sit at the
    block's own indentation -- true of every condition in
    :file:`create-release.yml`, which is why
    :class:`TestYAMLAgreesWithTheScanner` compares the two exactly.

    It is an *approximation* where a continuation line is indented deeper than
    the block, as ``conda-update``'s is in :file:`cron-conda.yml` (#1632): YAML
    calls those "more indented lines" and keeps the breaks around them as
    literal newlines, extra spaces included, so a real parse of that value
    carries ``\\n`` where this returns ``' '``. Measured rather than assumed --
    it is what made :class:`TestYAMLAgreesWithTheCondaScanner` compare the two
    modulo whitespace. Nothing downstream can tell the difference: Actions'
    expression grammar and :func:`_tokenize` both treat any run of whitespace
    as one separator, and every text assertion here either compacts the
    whitespace out or matches a clause containing none.

    """
    lines = block.splitlines()
    for index, line in enumerate(lines):
        match = _IF.match(line)
        if match is None:
            continue

        inline = match.group(1).split('#')[0].strip()
        if inline and inline not in ('>', '>-', '|', '|-'):
            return inline

        parts = []
        for nested in lines[index + 1:]:
            if nested.strip() and not nested.startswith(' ' * 6):
                break
            if nested.strip():
                parts.append(nested.strip())
        return ' '.join(parts)
    return ''


def with_condition(block: 'str', condition: 'str') -> 'str':
    """``block`` with its job-level ``if:`` replaced by ``condition``, inline.

    Only used to run a *mutated* condition through :func:`job_runs`, which
    reads the block rather than a condition string -- so a mutation has to be
    applied where that function will look for it. Rewriting the key in the
    single-line form rather than editing inside a folded scalar keeps the
    result readable by :func:`declared_if` whichever spelling the original
    used, and ``test_replacing_a_condition_round_trips`` is what checks that
    claim instead of assuming it.

    Raises rather than appending an ``if:`` to a block that has none: a
    silently-added key would make a mutation test pass while mutating nothing.

    """
    lines = block.splitlines()
    out = []  # type: list[str]
    index = 0
    replaced = False
    while index < len(lines):
        line = lines[index]
        index += 1
        if _IF.match(line) is None:
            out.append(line)
            continue

        out.append(f'    if: {condition}')
        replaced = True
        # Drop whatever continued the original value: a folded scalar's
        # continuation lines sit at six spaces, and a blank line inside one
        # belongs to it as well. The next job-level key is at four, which ends
        # the loop.
        while index < len(lines) and (not lines[index].strip()
                                      or lines[index].startswith(' ' * 6)):
            index += 1

    if not replaced:
        raise AssertionError(f'no job-level `if:` to replace in:\n{block}')
    return '\n'.join(out)


def needs_closure(jobs: 'dict[str, str]', name: str) -> 'set[str]':
    """Every job ``name`` depends on, directly or transitively.

    A plain graph walk over :func:`declared_needs`, not a topological sort --
    nothing here needs an order, only membership. A dependency that is not a
    key of ``jobs`` (there is none in this workflow, but a rename could produce
    one) is walked as if it declared no ``needs:`` of its own, rather than
    raising, so a scanner bug surfaces as a missing closure member instead of
    an exception unrelated to what the caller is checking.

    """
    seen = set()  # type: set[str]
    stack = list(declared_needs(jobs[name]))
    while stack:
        dep = stack.pop()
        if dep in seen:
            continue
        seen.add(dep)
        stack.extend(declared_needs(jobs.get(dep, '')))
    return seen


def publishing_reasons(block: 'str') -> 'list[str]':
    """Why this job has an effect outside the run, empty when it has none."""
    body = strip_comments(block)
    return [reason for marker, reason in sorted(PUBLISHING_MARKERS.items()) if marker in body]


#: A job-level ``run:`` key opening a literal block scalar (``run: |``), at
#: whatever indent the step it belongs to happens to sit -- unlike
#: :data:`_ENVIRONMENT`/:data:`_NEEDS`/:data:`_IF`, this one is not pinned to
#: a fixed column, since a step's ``run:`` is one level deeper than a job's
#: own keys and this module has no reason to otherwise care how deep.
_RUN_LITERAL = re.compile(r'^(\s*)run:\s*\|\s*$')


def block_scalar_after(block: 'str', key: 're.Pattern[str]') -> 'str':
    """The dedented body of the literal block scalar (``|``) opened by the
    first line in ``block`` matching ``key``.

    Only used for :data:`_RUN_LITERAL` against a block holding exactly one
    ``run:`` -- a single step narrowed by :func:`step_block` -- since it is
    ambiguous for a block with more than one, which is why this is not the
    general-purpose ``run:`` extractor the rest of this module reaches for. Dedents by the
    body's *own* first line, the same rule a real YAML literal block scalar
    follows, rather than assuming a fixed indent.

    """
    lines = block.splitlines()
    for index, line in enumerate(lines):
        if key.match(line) is None:
            continue

        base_indent = None  # type: Optional[int]
        body = []
        for nested in lines[index + 1:]:
            if not nested.strip():
                body.append('')
                continue
            indent = len(nested) - len(nested.lstrip(' '))
            if base_indent is None:
                base_indent = indent
            if indent < base_indent:
                break
            body.append(nested[base_indent:])
        return '\n'.join(body)
    raise AssertionError(f'no line in the block matches {key.pattern!r}')


#: A ``printf '%s\n' "line" "line" ... | python3 -`` snippet, #905's fix for
#: feeding Python source through a `python3 -c "..."` argument whose
#: indentation only ``compile()``s on 3.14 -- see this module's docstring.
#: Matches the exact shape :func:`printf_python_snippets` was written
#: against; a differently-formatted equivalent (different quoting, `printf`
#: on one line, ...) would need this pattern extended, same maintenance
#: obligation as :data:`PUBLISHING_MARKERS`.
_PRINTF_PYTHON_SNIPPET = re.compile(
    r"printf '%s\\n' \\\n"
    r"(?P<lines>(?:[ \t]*\"[^\"\n]*\"[ \t]*\\\n)+)"
    r"[ \t]*\|[ \t]*python3 -",
)
_PRINTF_LINE = re.compile(r'"([^"\n]*)"')


def printf_python_snippets(text: 'str') -> 'list[str]':
    """Every :data:`_PRINTF_PYTHON_SNIPPET` in ``text``, reconstructed as the
    Python source ``python3 -`` actually receives on stdin -- each snippet's
    lines joined with ``\\n``, carrying none of the YAML block scalar's own
    indentation, since that indentation is exactly what this scan is for:
    confirming it never reaches the Python source itself.

    """
    snippets = []
    for match in _PRINTF_PYTHON_SNIPPET.finditer(text):
        lines = _PRINTF_LINE.findall(match.group('lines'))
        snippets.append('\n'.join(lines))
    return snippets


def pre_314_interpreter() -> 'Optional[str]':
    """A Python executable older than 3.14, or :data:`None` if none is found.

    Only 3.14 tolerates the leading-whitespace-on-``-c``-source hazard
    :class:`TestPythonSnippetsSurviveOlderInterpreters` exists to catch --
    measured directly against 3.9 through 3.14, see this module's docstring.
    :data:`sys.executable` is exactly that hazard's blind spot whenever *this*
    test suite happens to be running under 3.14 itself, which is why this
    looks for another interpreter on ``PATH`` rather than trusting its own.

    """
    if sys.version_info < (3, 14):
        return sys.executable
    for minor in (13, 12, 11, 10, 9):
        candidate = shutil.which(f'python3.{minor}')
        if candidate:
            return candidate
    return None


class UnsupportedExpression(Exception):
    """Expression syntax :func:`evaluate_condition` does not implement.

    #962 asks for an evaluator over the subset the gates in this workflow
    actually use, and explicitly not for a GitHub Actions expression
    implementation. The two agree only while the file stays inside that
    subset, so leaving it has to be loud: a condition this module cannot parse
    is a condition it is not checking, and quietly treating one as true or as
    false would leave the gates unpinned while the suite still reported green
    -- which is #962's own failure mode, reintroduced one layer down.

    """


class _Null:
    """GitHub Actions' ``null``, which an unset context property evaluates to.

    Kept distinct from :data:`None` so that a scenario row holding ``None`` by
    mistake cannot be read as a deliberate unset, and so a failure message
    spells the value the way Actions does.

    """

    __slots__ = ()

    def __repr__(self) -> 'str':
        return 'null'


#: Actions' ``null``, compared by identity. An unset context property is this
#: rather than ``''``: ``null == 'false'`` is false, which is what makes a
#: *skipped* ``version_check`` -- a job that published no outputs at all --
#: stop the gates below it rather than being read as "evidence says incomplete".
NULL = _Null()

#: The key under which an evaluation context carries the status-check
#: functions' answers. Spelled with parentheses so no lookup can reach it:
#: :data:`_EXPR_TOKEN` cannot produce ``status()`` as a name, so this cannot
#: collide with a real Actions context root however the workflow grows.
STATUS = 'status()'

#: One token of the expression subset. ``!=`` precedes ``!`` because a regex
#: alternation is ordered and ``!`` would otherwise swallow the ``!`` of
#: ``!=``, turning ``a != b`` into a negation followed by a stray ``=``.
#: Property paths are tokenised whole, dots and hyphens included, since
#: ``needs.unit-tests.result`` is one lookup and not an arithmetic expression.
#: A property of a call's value, as ``fromJSON(...).python-version``, is a
#: ``member`` token of its own (#4492).
#: A number is a non-negative integer only, which is what a step's ``timeout-minutes``
#: needs (#1660), so ``1.5`` or ``-1`` still raises.
_EXPR_TOKEN = re.compile(
    r"""  (?P<space>\s+)
        | (?P<op>&&|\|\||==|!=|\(|\)|,|!)
        | (?P<string>'(?:[^']|'')*')
        | (?P<number>\d+)
        | (?P<name>[A-Za-z_][A-Za-z0-9_.-]*)
        | (?P<member>\.[A-Za-z_][A-Za-z0-9_-]*)
    """,
    re.VERBOSE,
)

#: A whole-value interpolation, which is the only form any ``if:`` in this
#: workflow uses. Actions also accepts a bare expression for ``if:``, which
#: :func:`parse_condition` allows; what it does not allow is a *template* --
#: two interpolations, or text around one -- since concatenating a condition
#: out of fragments is outside the subset and must not be guessed at.
_INTERPOLATION = re.compile(r'^\$\{\{(?P<body>.*)\}\}$', re.DOTALL)

#: ``{name: argument count}`` for the functions evaluated here, matched
#: case-insensitively the way Actions matches them. ``success`` and ``failure``
#: are parsed but have no answer without a scenario that says what they
#: return, so :func:`_call` raises for them rather than guessing -- no gate in
#: this workflow calls either, and a fabricated answer would quietly decide a
#: row that nothing had actually modelled.
_FUNCTIONS = {
    'always': 0,
    'cancelled': 0,
    'success': 0,
    'failure': 0,
    'startswith': 2,
    'contains': 2,
    'fromjson': 1,
    # Any odd count from three: `case(pred1, val1, ..., default)` (#3987).
    'case': 3,
    # One or two: `join(array, optionalSeparator)` (#4492).
    'join': 1,
}


def _tokenize(body: 'str') -> 'list[tuple[str, str]]':
    """``[(kind, text)]`` for ``body``, with whitespace dropped.

    Raises at the first character no token matches rather than skipping it: a
    dropped character silently turns the expression under test into a
    different expression, which is the one outcome this module must not have.

    """
    tokens = []  # type: list[tuple[str, str]]
    position = 0
    while position < len(body):
        match = _EXPR_TOKEN.match(body, position)
        if match is None:
            raise UnsupportedExpression(
                f'cannot tokenise {body[position:position + 24]!r} at offset {position} '
                f'of {body!r}; see this module\'s docstring for the subset implemented'
            )
        position = match.end()
        if match.lastgroup != 'space':
            tokens.append((str(match.lastgroup), match.group()))
    return tokens


class _Parser:
    """Recursive-descent parser for the subset, producing a tuple tree.

    A tree rather than evaluating as it goes, for two reasons. One parse then
    serves every row of a scenario table, which is most of what the table
    costs. And ``&&``/``||`` can short-circuit *evaluation* without also
    short-circuiting the parse, which has to consume its right operand's
    tokens either way -- conflating the two is how a parser silently accepts
    an expression it never looked at.

    Precedence, tightest first: ``!``, then ``==``/``!=``, then ``&&``, then
    ``||``. That is Actions' own order, and it is the whole reason a
    ``&&``-to-``||`` slip is a weakening rather than a syntax error.

    """

    def __init__(self, tokens: 'list[tuple[str, str]]') -> None:
        self.tokens = tokens
        self.index = 0

    def parse(self) -> 'tuple':
        """The whole token list as one tree, or raise if any token is left over."""
        node = self.disjunction()
        if self.index != len(self.tokens):
            raise UnsupportedExpression(
                f'{self.tokens[self.index][1]!r} is left over after a complete '
                f'expression, at token {self.index} of {self.tokens!r}'
            )
        return node

    def _peek(self) -> 'Optional[tuple[str, str]]':
        if self.index < len(self.tokens):
            return self.tokens[self.index]
        return None

    def _accept(self, text: 'str') -> 'bool':
        token = self._peek()
        if token is not None and token[1] == text:
            self.index += 1
            return True
        return False

    def _expect(self, text: 'str') -> None:
        if not self._accept(text):
            raise UnsupportedExpression(f'expected {text!r}, found {self._peek()!r}')

    def disjunction(self) -> 'tuple':
        node = self.conjunction()
        while self._accept('||'):
            node = ('or', node, self.conjunction())
        return node

    def conjunction(self) -> 'tuple':
        node = self.comparison()
        while self._accept('&&'):
            node = ('and', node, self.comparison())
        return node

    def comparison(self) -> 'tuple':
        node = self.unary()
        for operator, kind in (('==', 'eq'), ('!=', 'ne')):
            if self._accept(operator):
                return (kind, node, self.unary())
        return node

    def unary(self) -> 'tuple':
        if self._accept('!'):
            return ('not', self.unary())
        return self.primary()

    def primary(self) -> 'tuple':
        token = self._peek()
        if token is None:
            raise UnsupportedExpression('the expression ends where a term was expected')

        kind, text = token
        if text == '(':
            self.index += 1
            node = self.disjunction()
            self._expect(')')
            return node

        if kind == 'string':
            self.index += 1
            # Actions escapes a single quote inside a single-quoted literal by
            # doubling it, so `'it''s'` is one literal and not two.
            return ('lit', text[1:-1].replace("''", "'"))

        if kind == 'number':
            self.index += 1
            return ('lit', int(text))

        if kind == 'name':
            self.index += 1
            lowered = text.casefold()
            if lowered in ('true', 'false'):
                return ('lit', lowered == 'true')
            if lowered == 'null':
                return ('lit', NULL)
            if self._accept('('):
                node = ('call', lowered, self._arguments(text))
                # #4492: a property of the call's value, as `fromJSON(...).python-version`.
                while self._peek() is not None and self._peek()[0] == 'member':  # type: ignore[index]
                    node = ('member', node, self.tokens[self.index][1][1:])
                    self.index += 1
                return node
            return ('path', text)

        raise UnsupportedExpression(f'unexpected {text!r} where a term was expected')

    def _arguments(self, name: 'str') -> 'list[tuple]':
        """The argument list of ``name(...)``, with its arity checked here.

        Checked at parse time rather than at evaluation time so that an
        unknown function, or a known one called wrongly, fails once for the
        whole scenario table instead of once per row.

        """
        arguments = []  # type: list[tuple]
        if not self._accept(')'):
            arguments.append(self.disjunction())
            while self._accept(','):
                arguments.append(self.disjunction())
            self._expect(')')

        lowered = name.casefold()
        if lowered not in _FUNCTIONS:
            raise UnsupportedExpression(
                f'`{name}()` is outside the subset this module implements; see '
                f'the module docstring'
            )
        if lowered == 'join':
            if len(arguments) not in (1, 2):
                raise UnsupportedExpression(f'`{name}()` takes 1 or 2 arguments, called with {len(arguments)}')
        elif lowered == 'case':
            if len(arguments) < 3 or len(arguments) % 2 == 0:
                raise UnsupportedExpression(
                    f'`{name}()` takes an odd count of three or more arguments, called with '
                    f'{len(arguments)}'
                )
        elif len(arguments) != _FUNCTIONS[lowered]:
            raise UnsupportedExpression(
                f'`{name}()` takes {_FUNCTIONS[lowered]} argument(s), called with '
                f'{len(arguments)}'
            )
        return arguments


def parse_condition(condition: 'str') -> 'tuple':
    """``condition`` -- an ``if:`` value -- as a tree :func:`_evaluate` can walk.

    Strips the surrounding ``${{ ... }}`` when there is one. A value holding
    more than one interpolation, or text outside it, raises: that is template
    concatenation rather than an expression, and nothing in this workflow uses
    it.

    """
    body = condition.strip()
    match = _INTERPOLATION.match(body)
    if match is not None:
        body = match.group('body')
    if '${{' in body or '}}' in body:
        raise UnsupportedExpression(
            f'{condition!r} is not a single whole-value expression; an `if:` built '
            f'out of several interpolations is outside the subset'
        )
    return _Parser(_tokenize(body)).parse()


def _truthy(value: 'object') -> 'bool':
    """Actions' own truthiness: ``false``, ``''``, ``0`` and ``null`` are false.

    This is what an ``if:`` is finally reduced to, so it is also where a
    mutation that keeps every token and changes only the *shape* of the
    expression shows up as a different answer.

    """
    if value is NULL:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value != ''
    if isinstance(value, (int, float)):
        return value != 0
    return True  # an array or object, e.g. from `fromJSON`, is truthy


def _as_string(value: 'object') -> 'str':
    """``value`` cast to a string the way Actions casts it."""
    if value is NULL:
        return ''
    if isinstance(value, bool):
        return 'true' if value else 'false'
    return str(value)


def _as_number(value: 'object') -> 'float':
    """``value`` cast to a number the way Actions casts it for a comparison.

    A non-numeric string becomes ``NaN``, which is never equal to anything --
    including to itself. That is not a detail: it is why ``'true' == true`` is
    *false* in Actions, and getting it wrong here would make the evaluator
    disagree with the runner on exactly the kind of mixed comparison a
    mutation is likely to introduce.

    """
    if value is NULL:
        return 0.0
    if isinstance(value, bool):
        return 1.0 if value else 0.0
    if isinstance(value, str):
        if not value.strip():
            return 0.0
        try:
            return float(value.strip())
        except ValueError:
            return float('nan')
    if isinstance(value, (int, float)):
        return float(value)
    return float('nan')  # an array or object never equals a scalar


def _loose_eq(left: 'object', right: 'object') -> 'bool':
    """``left == right`` under Actions' rules.

    Same-type operands compare directly, and **string comparison is
    case-insensitive** -- Actions documents that, and every literal in this
    workflow is lower case, so it changes no answer here and is implemented
    only so that the evaluator does not diverge from the runner on a mutation
    that changes case. Mixed types are cast to a number first, per
    :func:`_as_number`.

    """
    if isinstance(left, str) and isinstance(right, str):
        return left.casefold() == right.casefold()
    if isinstance(left, bool) and isinstance(right, bool):
        return left is right
    if left is NULL and right is NULL:
        return True
    return _as_number(left) == _as_number(right)


def _lookup(path: 'str', context: 'dict[str, object]') -> 'object':
    """The value at a dotted context ``path``, or :data:`NULL` if unset.

    An unset *property* is ``null``, which is what Actions serves and what a
    skipped job's outputs actually look like. An unknown context *root*
    raises instead: ``steps.foo.bar`` in a job-level ``if:`` is not an unset
    property, it is an expression this module has never modelled, and
    answering ``null`` for it would decide a scenario row by accident.

    """
    parts = path.split('.')
    if parts[0] not in context:
        raise UnsupportedExpression(
            f'`{path}` reads the context root `{parts[0]}`, which no scenario here '
            f'models; known roots are {sorted(context)}'
        )

    current = context  # type: object
    for part in parts:
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return NULL
    return current


def _call(name: 'str', arguments: 'list[object]', context: 'dict[str, object]') -> 'object':
    """One function call, its arguments already evaluated."""
    if name == 'always':
        return True
    if name in ('cancelled', 'success', 'failure'):
        status = context.get(STATUS, {})
        if not isinstance(status, dict) or name not in status:
            raise UnsupportedExpression(
                f'this condition calls `{name}()`, which no scenario row says the '
                f'answer to -- add it to `release_context` rather than letting the '
                f'row be decided by a default'
            )
        return bool(status[name])
    if name == 'fromjson':
        return json.loads(_as_string(arguments[0]))
    if name == 'join':
        # Each item cast to a string, between the separator, `,` by default; a
        # string is returned as it is.
        items, separator = arguments[0], _as_string(arguments[1]) if len(arguments) > 1 else ','
        return separator.join(map(_as_string, items)) if isinstance(items, list) else _as_string(items)
    if name == 'startswith':
        # `startsWith` is case-insensitive and casts both operands, same as `==`.
        return _as_string(arguments[0]).casefold().startswith(_as_string(arguments[1]).casefold())
    if name == 'contains':
        haystack, needle = arguments
        if isinstance(haystack, list):
            return any(_loose_eq(item, needle) for item in haystack)
        return _as_string(needle).casefold() in _as_string(haystack).casefold()
    raise UnsupportedExpression(f'`{name}()` is parsed but not evaluated')  # pragma: no cover


def _evaluate(node: 'tuple', context: 'dict[str, object]') -> 'object':
    """One tree node, returning the *value* and not its truthiness.

    ``&&`` and ``||`` return an operand rather than a boolean, which is what
    Actions does, and it matters for the ``true ||`` mutation: the answer to
    ``true || <anything>`` is ``true`` without ``<anything>`` being looked at
    at all.

    """
    kind = node[0]
    if kind == 'lit':
        return node[1]
    if kind == 'path':
        return _lookup(node[1], context)
    if kind == 'member':
        value = _evaluate(node[1], context)
        return value[node[2]] if isinstance(value, dict) and node[2] in value else NULL
    if kind == 'not':
        return not _truthy(_evaluate(node[1], context))
    if kind == 'and':
        left = _evaluate(node[1], context)
        return _evaluate(node[2], context) if _truthy(left) else left
    if kind == 'or':
        left = _evaluate(node[1], context)
        return left if _truthy(left) else _evaluate(node[2], context)
    if kind == 'eq':
        return _loose_eq(_evaluate(node[1], context), _evaluate(node[2], context))
    if kind == 'ne':
        return not _loose_eq(_evaluate(node[1], context), _evaluate(node[2], context))
    if kind == 'call' and node[1].casefold() == 'case':
        # The first true predicate's value, else the last argument, looking at
        # no other value, as `&&` and `||` do.
        arguments = node[2]
        for predicate, value in zip(arguments[:-1:2], arguments[1::2]):
            if _truthy(_evaluate(predicate, context)):
                return _evaluate(value, context)
        return _evaluate(arguments[-1], context)
    if kind == 'call':
        return _call(node[1], [_evaluate(argument, context) for argument in node[2]], context)
    raise UnsupportedExpression(f'no evaluation rule for {node!r}')  # pragma: no cover


def evaluate_expression(expression: 'str', context: 'dict[str, object]') -> 'object':
    """The value ``expression`` evaluates to in ``context``, not only its truthiness.

    What a ``with:`` input receives, such as #1634's ``token:``, whose ``||``
    returns an operand rather than a boolean.

    """
    return _evaluate(parse_condition(expression), context)


def evaluate_condition(condition: 'str', context: 'dict[str, object]') -> 'bool':
    """Whether a job carrying this ``if:`` would run in ``context``.

    The answer an ``if:`` finally reduces to, which is the thing #962 asks to
    be checked -- as opposed to the text that produced it.

    """
    return _truthy(evaluate_expression(condition, context))


#: The four values a job's ``needs.<job>.result`` can take. The axis #962 is
#: about: a gate can be weakened without any of these changing what its *text*
#: says, and walking all four is what notices.
JOB_RESULTS = ('success', 'failure', 'cancelled', 'skipped')

#: ``{job: output}``, naming the ``version_check`` output each gated job reads
#: as its own evidence. #888's whole point is that these are different
#: questions rather than spellings of one -- see
#: :class:`TestEvidenceBasedGating`. The mapping is what lets a scenario row
#: set one output to ``'true'`` and the rest to ``'false'``, so a gate reading
#: somebody else's evidence reads the opposite answer and the row fails.
GATE_EVIDENCE = {
    'github': 'PCAPKIT_TAG_EXISTS',
    'tag': 'PCAPKIT_CONDA_TAG_EXISTS',
    'pypi': 'PCAPKIT_PYPI_COMPLETE',
    'conda': 'PCAPKIT_CONDA_COMPLETE',
}
#: #4517: ``pypi``'s KTLO legs (#3691), which install the wheel ``pypi`` published and
#: publish nothing, so they are gated by needing it.
PYPI_KTLO = 'pypi-ktlo'
#: Its ``if:``, which escapes the cascade a skipped ``github`` or ``vendor_update`` starts (#1632).
PYPI_KTLO_IF = "${{ !cancelled() && needs.pypi.result == 'success' }}"

#: ``{job: predecessors}``, naming the *publishing* predecessors each gated job
#: holds to the ``== 'success' || == 'skipped'`` equality pair.
#: ``version_check`` is deliberately absent: it is a direct
#: dependency of each of them and is held to the stricter ``== 'success'`` alone,
#: which is the distinction #960 found the workflow's own comment had blurred.
#: ``test_the_table_covers_every_declared_dependency`` is what stops this from
#: going stale against the file's real ``needs:``.
PUBLISHING_PREDECESSORS = {
    'tag': ('github',),
    'pypi': ('github',),
    'conda': ('github', 'tag'),
}

#: ``{job: predecessors}`` a gated job holds to ``== 'success'`` alone, as it does
#: :data:`STRICT_PREDECESSORS`: #3133's ``conda-build``, which built the file
#: ``conda`` publishes, and ``conda-test``, whose supported legs installed it. A
#: skip admitted here would publish nothing built, or a file no leg tested.
ARTIFACT_PREDECESSORS = {
    'conda': ('conda-build', 'conda-test'),
}

#: The direct dependencies every downstream gate holds to ``== 'success'``
#: alone, with no ``|| 'skipped'``: ``version_check`` because it produces the
#: evidence they read, and -- #1052 -- ``unit-tests`` because it is the
#: release test gate, which skips whenever nothing is publishable and so
#: does not gate by sitting first in the chain. A
#: skipped gate admitted here would publish untested.
STRICT_PREDECESSORS = ('version_check', 'unit-tests')

#: #4492: a KTLO tier holding a CPython, as ``conda-test-ktlo``'s matrix and ``if:``
#: read it; any non-empty list, since only whether it is empty decides a row.
CONDA_KTLO = '["3.10"]'
#: The clause by which ``conda-test-ktlo`` skips while that list is empty, reading it
#: from ``{job}``'s outputs, the ones its matrix reads.
CONDA_KTLO_SKIP = "join(fromJSON(needs.{job}.outputs.PYTHON_CONDA_KTLO)) != ''"

#: ``github.actor_id`` of a person, and ``vars.RELEASE_APP_BOT_ID``, the release
#: App's bot (#1634). Made up: only whether the two are equal matters.
HUMAN_ACTOR_ID = '1000001'
RELEASE_APP_BOT_ID = '2000002'

#: #1748's shape: a run created for ``0cdd3cdd1``, while ``v1.5.0b12`` names
#: ``2025da5e5``, the commit whose run tagged it.
RUN_COMMIT = '0cdd3cdd1d47f76344f62e739c598ae3b78a83eb'
TAGGED_COMMIT = '2025da5e57dc82b1a399ea4de7dd5be06c96ad88'


def release_context(version_check: 'str' = 'success',
                    unit_tests: 'str' = 'success',
                    github: 'str' = 'success',
                    tag: 'str' = 'success',
                    ref_name: 'str' = 'main',
                    complete: 'tuple[str, ...]' = (),
                    unknown: 'tuple[str, ...]' = (),
                    cancelled: 'bool' = False,
                    outputs_present: 'bool' = True,
                    event_name: 'str' = 'workflow_run',
                    workflow_run_conclusion: 'str' = 'success',
                    actor_id: 'str' = HUMAN_ACTOR_ID,
                    release_app_bot_id: 'str' = RELEASE_APP_BOT_ID,
                    released_elsewhere: 'str' = 'false',
                    vendor_update: 'str' = 'success',
                    vendor_updated: 'object' = 'true',
                    dev_release: 'str' = 'false',
                    conda_build: 'str' = 'success',
                    conda_test: 'str' = 'success',
                    conda_ktlo: 'object' = CONDA_KTLO) -> 'dict[str, object]':
    """The ``needs``/``github``/status context one scenario row stands for.

    Every default is a value that, on its own, lets a gate run, so a row
    changes exactly the one thing its name says it changes. That is deliberate
    and it is what makes a row discriminating: a row holding two clauses false
    passes for any mutation that keeps either of them, which is how a truth
    table ends up proving less than it looks like it does.

    ``complete`` names the evidence outputs that say *already published*
    (``'true'``); every other output says ``'false'``. Naming the true ones
    rather than passing a whole mapping is what makes the cross-evidence trap
    free: a row that marks only ``PCAPKIT_PYPI_COMPLETE`` complete leaves the
    others incomplete, so a gate reading the wrong one reads the opposite
    answer.

    ``unknown`` names the outputs that say *neither*, i.e. that hold
    :data:`NULL` -- the value Actions serves for an output a job never set. One
    output at ``null`` while the rest hold literals is the shape a third-party
    action returning nothing leaves behind, and -- #967 -- the only shape on
    which ``== 'false'`` and ``!= 'true'`` disagree. An output named in both
    ``complete`` and ``unknown`` is ``null``: ``unknown`` is applied second, and
    is written that way so the resolution is stated rather than incidental.

    ``outputs_present=False`` is the shape a *skipped* ``version_check``
    leaves behind -- no outputs at all, which Actions serves as ``null``
    rather than as ``''`` or as a zero. ``ref_name`` defaults to ``main``
    because a ``workflow_run`` trigger runs against the default branch;
    ``v1.5.0`` is the other real value, from this workflow's ``push: tags:
    ['v*']`` trigger.

    ``actor_id`` is a person's by default, and the release App's bot id is set
    (#1634). ``release_app_bot_id=''`` is the variable unset, which the
    ``vars`` docs give as "an empty string", not ``null``.

    #1748: ``released_elsewhere`` is ``PCAPKIT_RELEASED_ELSEWHERE``, whether the
    ``v*`` tag names a commit other than this run's -- ``'false'``, the value
    that lets every gate run, unless a row says otherwise, and ``null`` when
    named in ``unknown``. ``vendor_update`` is that job's result, ``'skipped'``
    on a ``push``; ``vendor_updated`` is its ``updated``: ``'true'``,
    ``'false'`` for a Vendor Update that skipped ``vendor-update``, or
    :data:`NULL` for one it could not read or a ``vendor_update`` that skipped.

    Owner ruling, 2026-10-30: ``dev_release`` is ``PCAPKIT_DEV_RELEASE``,
    whether ``__version__`` carries a PEP 440 dev-release suffix -- ``'false'``,
    the value that lets every gate run, unless a row says otherwise, and
    ``null`` when named in ``unknown``, the same treatment as
    ``released_elsewhere``.

    #3133: ``conda_build`` and ``conda_test`` are :data:`ARTIFACT_PREDECESSORS`'
    results, ``'success'`` unless a row says otherwise.

    """
    outputs = {}  # type: dict[str, object]
    if outputs_present:
        outputs = {name: ('true' if name in complete else 'false')
                   for name in GATE_EVIDENCE.values()}
        outputs['PCAPKIT_RELEASED_ELSEWHERE'] = released_elsewhere
        outputs['PCAPKIT_DEV_RELEASE'] = dev_release
        outputs.update({name: NULL for name in unknown})
        outputs['PCAPKIT_VERSION'] = '1.5.0'
        outputs['PCAPKIT_PRERELEASE'] = 'false'
        outputs['PCAPKIT_CONDA_LABEL'] = 'main'
        outputs['PYTHON_CONDA_KTLO'] = conda_ktlo

    return {
        'needs': {
            'vendor_update': {'result': vendor_update, 'outputs': {'updated': vendor_updated}},
            'unit-tests': {'result': unit_tests},
            'version_check': {'result': version_check, 'outputs': outputs},
            'github': {'result': github},
            'tag': {'result': tag},
            'pypi': {'result': 'success'},
            'conda-build': {'result': conda_build},
            'conda-test': {'result': conda_test},
            'conda': {'result': 'success'},
        },
        'github': {
            'ref_name': ref_name,
            'event_name': event_name,
            'actor_id': actor_id,
            'event': {'workflow_run': {'conclusion': workflow_run_conclusion}},
        },
        'vars': {'RELEASE_APP_BOT_ID': release_app_bot_id},
        STATUS: {'cancelled': cancelled},
    }


def gate_rows(job: 'str') -> 'list[tuple[str, dict[str, object], bool]]':
    """``[(row name, context, whether the gate must run)]`` for a gated job.

    One axis per row, with everything else held at a running value -- see
    :func:`release_context`. The rows, and what each is for:

    * **``version_check`` over all four results**, with its outputs still
      *present*. #962's own axis, and the load-bearing row of the set: a
      failed job does publish the outputs of the steps that already ran, so
      holding them present is both realistic and the only way the row notices
      the clause being deleted outright rather than merely reworded.
    * **The same four, with its outputs gone**, which is what a *skipped*
      ``version_check`` actually leaves. Weaker as a guard, and kept because
      it is the shape the retry case takes.
    * **``unit-tests`` over all four results**, #1052's axis. Only
      ``success`` runs: the release test gate skips whenever nothing is
      publishable, so a ``skipped`` gate is a normal result, and a publisher
      that admitted one would publish untested.
    * **Each publishing predecessor over all four results.** ``success`` and a
      legitimate ``skipped`` both run -- that is #888's escape hatch, and the
      ``skipped`` row is what stops it being quietly removed -- while
      ``failure`` and ``cancelled`` do not. ``cancelled`` is the one
      ``!= 'failure'`` would admit.
    * **A cancelled run**, twice: once with everything else running, and once
      on a ``v*`` tag push with this job's evidence already complete. Either
      alone catches ``!cancelled()`` becoming ``always()``; the second also
      catches a ``true ||`` prefix on a row where every inner clause is true.
    * **All four corners of the ``startsWith(github.ref_name, 'v') ||
      <evidence> == 'false'`` disjunction**, with the other evidence
      outputs inverted so that a gate reading the wrong one fails the row.
    * **This job's own evidence at ``null``**, on a non-``v`` ref and with
      ``version_check`` otherwise successful. #967: the one shape on which
      ``== 'false'`` and ``!= 'true'`` disagree, and the only row of this table
      that tells them apart. Every row above holds the evidence outputs at a
      literal, where the two spellings agree; the ``its outputs never
      published`` rows do hold them at ``null``, but only alongside a
      non-``success`` ``version_check``, where the gate is already false before
      the evidence clause is reached. The other outputs stay ``'false'``,
      so a gate reading somebody else's evidence runs where this row demands a
      skip, and the row keeps the cross-evidence trap the rows above set.
    * **#1748's rows: the version tagged at another commit**, on ``main``
      (skip) and on a ``v*`` push (run, into #1634's check), with this job's own
      evidence still incomplete so that the released-elsewhere clause alone
      decides; and
      ``PCAPKIT_RELEASED_ELSEWHERE`` at ``null``, which runs -- the one row that
      tells ``!= 'true'`` from ``== 'false'`` for it.
    * **Owner ruling, 2026-10-30: ``PCAPKIT_DEV_RELEASE=true`` on both ``main``
      and a ``v*`` push**, with this job's own evidence otherwise favourable so
      that the dev-release clause alone decides -- unlike the released-elsewhere
      and evidence clauses above, this one carries no ``startsWith(github.ref_name,
      'v')`` exemption, so it has to block a direct ``v*`` tag push too; and
      ``PCAPKIT_DEV_RELEASE`` at ``null``, which runs -- the same ``!= 'true'``
      spelling convention as ``PCAPKIT_RELEASED_ELSEWHERE``, but not the same
      stakes: this row's job is one of the four publishers, so an unset output
      here does not merely cost a wasted run the way an unset evidence output
      on the release test gate would -- it lets this publisher through
      unguarded, risking a dev version actually being tagged or published for
      real.

    Held false in every row but the two cancellation rows: ``cancelled()``.
    Holding it *true* elsewhere would make each row pass for any mutation that
    keeps ``!cancelled()``, which is most of them.

    The ``null`` row guards a future change rather than a present bug, and is
    kept on those terms. Neither curl-based evidence check can produce an empty
    output as the workflow stands: :file:`util/release_published.py` writes
    ``PCAPKIT_PYPI_COMPLETE`` and ``PCAPKIT_CONDA_COMPLETE`` as ``true`` or
    ``false`` alone, ``false`` for a count it cannot read. ``PCAPKIT_TAG_EXISTS``
    and ``PCAPKIT_CONDA_TAG_EXISTS`` are the ones not in this repository's hands:
    they come from ``mukunku/tag-exists-action@v1.7.0``, in ``version_check``'s
    ``check_tag`` and ``check_conda_tag`` steps, and ``tag``'s gate reads the
    second of them. So for ``tag`` the shape is a third party's to produce, and
    for ``pypi`` and ``conda`` it is one rewritten step away.

    """
    evidence = GATE_EVIDENCE[job]
    rows = []  # type: list[tuple[str, dict[str, object], bool]]

    for result in JOB_RESULTS:
        rows.append((f'version_check={result}',
                     release_context(version_check=result),
                     result == 'success'))
        if result != 'success':
            rows.append((f'version_check={result}, its outputs never published',
                         release_context(version_check=result, outputs_present=False),
                         False))

    for result in JOB_RESULTS:
        rows.append((f'unit-tests={result}',
                     release_context(unit_tests=result),
                     result == 'success'))

    for predecessor in PUBLISHING_PREDECESSORS[job]:
        for result in JOB_RESULTS:
            rows.append((f'{predecessor}={result}',
                         release_context(**{predecessor: result}),
                         result in ('success', 'skipped')))

    for predecessor in ARTIFACT_PREDECESSORS.get(job, ()):
        for result in JOB_RESULTS:
            rows.append((f'{predecessor}={result}',
                         release_context(**{predecessor.replace('-', '_'): result}),
                         result == 'success'))

    rows.append(('the run was cancelled', release_context(cancelled=True), False))
    rows.append((f'the run was cancelled on a v* tag push with {evidence}=true',
                 release_context(cancelled=True, ref_name='v1.5.0', complete=(evidence,)),
                 False))

    others = tuple(name for name in GATE_EVIDENCE.values() if name != evidence)
    for ref_name in ('main', 'v1.5.0'):
        for already in (False, True):
            rows.append((
                f'ref_name={ref_name}, {evidence}={str(already).lower()}',
                release_context(ref_name=ref_name,
                                complete=(evidence,) if already else others),
                ref_name.startswith('v') or not already,
            ))

    rows.append((f'ref_name=main, {evidence}=null',
                 release_context(unknown=(evidence,)), False))

    for ref_name in ('main', 'v1.5.0'):
        rows.append((f'ref_name={ref_name}, v1.5.0 tagged at another commit',
                     release_context(ref_name=ref_name, released_elsewhere='true'),
                     ref_name.startswith('v')))
    rows.append(('ref_name=main, PCAPKIT_RELEASED_ELSEWHERE=null',
                 release_context(unknown=('PCAPKIT_RELEASED_ELSEWHERE',)), True))

    # Owner ruling, 2026-10-30: a dev-release version must never publish,
    # unconditionally -- checked on both ref shapes, since this clause carries
    # no `startsWith(github.ref_name, 'v')` exemption.
    for ref_name in ('main', 'v1.5.0'):
        rows.append((f'ref_name={ref_name}, PCAPKIT_DEV_RELEASE=true',
                     release_context(ref_name=ref_name, dev_release='true'), False))
    rows.append(('ref_name=main, PCAPKIT_DEV_RELEASE=null',
                 release_context(unknown=('PCAPKIT_DEV_RELEASE',)), True))
    return rows


def gate_violations(condition: 'str', job: 'str') -> 'list[str]':
    """Every row of :func:`gate_rows` on which ``condition`` disagrees with the gate.

    Returns the disagreements rather than asserting them, so the same table
    can be run against a deliberately mutated condition. That is what lets
    :class:`TestGateMutationsChangeTheTruthTable` *show* these rows failing
    without the clauses they protect, instead of asserting that they would.

    """
    tree = parse_condition(condition)
    violations = []  # type: list[str]
    for name, context, expected in gate_rows(job):
        if _truthy(_evaluate(tree, context)) != expected:
            violations.append(
                f'{name}: expected the gate to '
                f'{"run" if expected else "skip"}, it did not'
            )
    return violations


def text_gate_violations(condition: 'str', job: 'str') -> 'list[str]':
    """The existing text layer for a gated job, as a list rather than as assertions.

    A deliberate mirror of the assertions
    :class:`TestEvidenceBasedGating` makes about these conditions -- the
    evidence it reads, its treatment of each publishing predecessor, and each of
    :data:`STRICT_PREDECESSORS` having strictly succeeded. The mirror exists so that
    :class:`TestGateMutationsChangeTheTruthTable` can report *which* layer
    rejects each mutation; #962 settled that the text assertions themselves
    stay as #961 wrote them, so they are copied here rather than refactored
    into a helper the real tests then call.
    ``test_the_real_conditions_violate_neither_layer`` is what keeps the
    mirror from drifting away from the original.

    Only the downstream gates, since those are the ones the mirrored
    assertions are about; ``github`` is the deliberate asymmetry they exist to
    preserve rather than another case of it.

    """
    violations = []  # type: list[str]

    if GATE_EVIDENCE[job] not in condition:
        violations.append(f'does not read its own evidence output {GATE_EVIDENCE[job]}')
    if 'PCAPKIT_TAG_EXISTS ==' in condition:
        violations.append("reads github's v* tag as its gating evidence")
    if 'cancelled()' not in condition and 'always()' not in condition:
        violations.append('calls no status-check function, so a skipped predecessor '
                          'cascade-skips it before this condition is even evaluated')

    for predecessor in PUBLISHING_PREDECESSORS[job]:
        if f"needs.{predecessor}.result == 'success'" not in condition:
            violations.append(f'does not explicitly accept {predecessor} succeeding')
        if f"needs.{predecessor}.result == 'skipped'" not in condition:
            violations.append(f'does not explicitly accept {predecessor} having skipped')
        if f"needs.{predecessor}.result != 'failure'" in condition:
            violations.append(f"checks {predecessor} with != 'failure', which admits cancelled")

    compact = re.sub(r'\s+', '', condition)
    for strict in ARTIFACT_PREDECESSORS.get(job, ()):
        if f"&&needs.{strict}.result=='success'&&" not in compact:
            violations.append(f'does not require {strict} to have succeeded as a '
                              'top-level && conjunct')
        if compact.count(f'.{strict}.result') != 1:
            violations.append(f'refers to {strict}.result more than once')
    for strict in STRICT_PREDECESSORS:
        if f"&&needs.{strict}.result=='success'&&" not in compact:
            violations.append(f'does not require {strict} to have succeeded as a '
                              'top-level && conjunct')
        if compact.count(f'.{strict}.result') != 1:
            violations.append(f'refers to {strict}.result more than once')

    return violations


#: :file:`cron-conda.yml`, the second workflow this module covers (#1632).
#: Kept separate from :data:`WORKFLOW` rather than folded into it: the two
#: files share the scanner, the evaluator and the cascade model, and nothing
#: else -- every expectation above this point is about ``create-release.yml``'s
#: own job graph.
CONDA_WORKFLOW = ROOT / '.github' / 'workflows' / 'cron-conda.yml'
#: :file:`cron-head.yml`, which ``cron-conda.yml``'s ``head`` job calls (#1967).
HEAD_WORKFLOW = ROOT / '.github' / 'workflows' / 'cron-head.yml'

#: A call to one of Actions' four status-check functions. Their presence
#: anywhere in a job's ``if:`` is what replaces the implicit ``success()``
#: every test above calls by that name, and which GitHub's own reference calls
#: a default: "A default status check of ``success()`` is applied unless you
#: include one of these functions" -- "Evaluate expressions in workflows and
#: actions", *Status check functions* (read 2026-10-12).
#:
#: Written to require the parentheses, because the bare word ``success``
#: appears in nearly every condition in either file as the *literal*
#: ``'success'``, and reading that as an opt-out would make the model below
#: answer "escaped" for every job in both.
_STATUS_CHECK_CALL = re.compile(r'\b(?:always|cancelled|success|failure)\s*\(\s*\)')


def calls_status_check(condition: 'str') -> 'bool':
    """Whether ``condition`` opts its job out of the implicit ``success()``.

    Coarse, like the rest of this module's scanning, and safe to be: the
    argument is the ``if:`` *value* that :func:`declared_if` returns, so a
    comment sitting next to the key cannot contribute a match.

    """
    return _STATUS_CHECK_CALL.search(condition) is not None


def cascade_skipped_by(jobs: 'dict[str, str]', name: 'str',
                       results: 'dict[str, object]') -> 'Optional[str]':
    """The ancestor whose result makes Actions skip ``name`` before that job's
    own ``if:`` is evaluated, or :data:`None` when nothing does.

    The rule, which #1632 is a bug in: an ``if:`` calling no status-check
    function is evaluated as though ``success()`` had been conjoined onto it --
    "A default status check of ``success()`` is applied unless you include one
    of these functions", quoted from the reference cited on
    :data:`_STATUS_CHECK_CALL` -- and that check is false once a job this one
    depends on skipped, failed or was cancelled.

    It reads the whole chain, not only the direct ``needs:`` entries -- the
    part #1632 cost, and documented: "If a run contains a series of jobs that
    need each other, a failure or skip applies to all jobs in the dependency
    chain from the point of failure or skip onwards" ("Workflow syntax for
    GitHub Actions", ``jobs.<job_id>.needs``, read 2026-10-12). Run
    38325136710 corroborates it: ``unit-tests`` skipped, ``conda-update``
    escaped the skip with ``!cancelled()`` and succeeded, and ``conda-tag`` --
    whose ``needs:`` names only ``conda-update`` -- still reported
    ``skipped``. A job that escaped the cascade therefore does not absorb it on
    its dependents' behalf, which is why this walks :func:`needs_closure` and
    not ``declared_needs``.

    Walked in sorted order so the ancestor named in a failure message is stable
    rather than an artefact of the walk; which one is named cannot change the
    answer, since one is enough.

    """
    for ancestor in sorted(needs_closure(jobs, name)):
        if ancestor not in results:
            raise UnsupportedExpression(
                f'`{name}` depends on `{ancestor}`, whose result no scenario here '
                f'models; known results are {sorted(results)}'
            )
        if results[ancestor] != 'success':
            return ancestor
    return None


#: A job-level ``outputs:`` key, and one ``NAME: value`` entry of its mapping.
_OUTPUTS = re.compile(r'^ {4}outputs:[ \t]*(?:#.*)?$')
_OUTPUT_ENTRY = re.compile(r'^ {6}([A-Za-z_][A-Za-z0-9_-]*):[ \t]*(\S.*?)[ \t]*$')


def declared_outputs(block: 'str') -> 'dict[str, str]':
    """``{output name: value expression}`` from the job's own ``outputs:``.

    Comment lines inside the mapping are skipped, and anything else this cannot
    read raises -- an output dropped here would be served as ``null`` and
    decide a row by accident.

    """
    lines = block.splitlines()
    for index, line in enumerate(lines):
        if _OUTPUTS.match(line) is None:
            continue
        outputs = {}  # type: dict[str, str]
        for nested in lines[index + 1:]:
            stripped = nested.strip()
            if not stripped:
                continue
            if not nested.startswith(' ' * 6):
                break
            if stripped.startswith('#'):
                continue
            match = _OUTPUT_ENTRY.match(nested)
            if match is None:
                raise AssertionError(f'cannot read the `outputs:` entry {nested!r}')
            outputs[match.group(1)] = match.group(2)
        return outputs
    return {}


def resolve_outputs(block: 'str', steps: 'dict[str, object]') -> 'dict[str, object]':
    """The job's declared ``outputs:``, evaluated against its ``steps`` context.

    What lets a row state *step* facts -- what a run's log shows each step
    wrote -- and leave to the file which of them a job output carries. #1632's
    second-run row depends on it: run 38325153882's ``files_changed``
    was ``'true'`` and its push landed nothing, so the answer turns on which of
    the two ``CONDA_CHANGED`` is mapped to, and a row holding the job output
    directly would assume that instead of reading it.

    """
    context = {'steps': steps}  # type: dict[str, object]
    return {name: _evaluate(parse_condition(value), context)
            for name, value in declared_outputs(block).items()}


def resolved_context(jobs: 'dict[str, str]', context: 'dict[str, object]') -> 'dict[str, object]':
    """``context`` with each ``needs`` entry that carries ``steps`` given the
    ``outputs`` its job's :func:`declared_outputs` make of them.

    An entry carrying both raises, since which one a row means is then a guess.

    """
    needs = context.get('needs')
    if not isinstance(needs, dict):
        return context

    resolved = {}  # type: dict[str, object]
    for job, entry in needs.items():
        if not isinstance(entry, dict) or 'steps' not in entry:
            resolved[job] = entry
            continue
        if 'outputs' in entry:
            raise AssertionError(f'`{job}` carries both `steps` and `outputs`')
        steps = entry['steps']
        assert isinstance(steps, dict)
        rest = {key: value for key, value in entry.items() if key != 'steps'}
        resolved[job] = {**rest, 'outputs': resolve_outputs(jobs[job], steps)}
    return {**context, 'needs': resolved}


#: A step's ``- name:`` line, at whatever indent the job's ``steps:`` sit.
_STEP_NAME = re.compile(r'^( *)- name:[ \t]*(.*?)[ \t]*$')


def step_block(block: 'str', name: 'str') -> 'str':
    """The lines of the step called ``name`` in a job ``block``, from its
    ``- name:`` line to the next line indented no deeper than that dash --
    the next step, a comment above one, or the job's next key.

    Narrows a job to one step, so that :func:`block_scalar_after` -- which
    takes the *first* ``run:`` it finds -- reads that step's script and not an
    earlier one.

    """
    lines = block.splitlines()
    for index, line in enumerate(lines):
        match = _STEP_NAME.match(line)
        if match is None or match.group(2) != name:
            continue
        indent = len(match.group(1))
        body = [line]
        for nested in lines[index + 1:]:
            if nested.strip() and len(nested) - len(nested.lstrip(' ')) <= indent:
                break
            body.append(nested)
        return '\n'.join(body)
    raise AssertionError(f'no step named {name!r} in the block')


#: A ``key: value`` line inside a step, at whatever indent.
_STEP_ENTRY = re.compile(r'^( +)([A-Za-z_][A-Za-z0-9_-]*):[ \t]*(.*?)[ \t]*$')


def step_mapping(step: 'str', key: 'str') -> 'dict[str, str]':
    """``{name: value}`` from the mapping under ``key:`` -- ``with:`` or ``env:``
    -- in one :func:`step_block`. Comment lines are skipped; an entry this
    cannot read raises, for :func:`declared_outputs`' reason.

    """
    lines = step.splitlines()
    for index, line in enumerate(lines):
        match = _STEP_ENTRY.match(line)
        if match is None or match.group(2) != key or match.group(3):
            continue
        indent = len(match.group(1))
        mapping = {}  # type: dict[str, str]
        for nested in lines[index + 1:]:
            stripped = nested.strip()
            if not stripped:
                continue
            if len(nested) - len(nested.lstrip(' ')) <= indent:
                break
            if stripped.startswith('#'):
                continue
            entry = _STEP_ENTRY.match(nested)
            if entry is None:
                raise AssertionError(f'cannot read the `{key}:` entry {nested!r}')
            mapping[entry.group(2)] = entry.group(3)
        return mapping
    return {}


def step_values(jobs: 'dict[str, str]', job: 'str', step: 'str', key: 'str',
                context: 'dict[str, object]',
                names: 'Optional[tuple[str, ...]]' = None) -> 'dict[str, object]':
    """:func:`step_mapping`'s entries -- those in ``names``, or all of them --
    with each whole-value ``${{ }}`` evaluated against ``context``, its step
    outputs mapped through :func:`resolved_context` first. A value holding no
    expression is returned as written, and a name the step does not declare is
    left out.

    ``names`` exists because a ``with:`` mapping also carries ``secrets.*``,
    which no context here models and :func:`_lookup` rightly refuses.

    """
    context = resolved_context(jobs, context)
    mapping = step_mapping(step_block(jobs[job], step), key)
    return {name: (_evaluate(parse_condition(value), context) if '${{' in value else value)
            for name, value in mapping.items() if names is None or name in names}


def job_runs(jobs: 'dict[str, str]', name: 'str', context: 'dict[str, object]') -> 'bool':
    """Whether the job actually runs: the cascade check first, then its ``if:``.

    :func:`evaluate_condition` answers the second question alone, which was all
    #962 needed -- every gate it was written for opens with ``!cancelled()``,
    so for those the declared condition *is* the gate. #1632 is the case where
    the first question is the whole defect: both skipped jobs' conditions
    evaluated true on run 38325136710 and neither ran. So this composes the two
    in the order Actions applies them, and a test that goes through it is
    checking what a run reports rather than what a condition says.

    A job with no ``if:`` at all is ``true`` once the cascade lets it through,
    which is Actions' own default. Outputs are read through
    :func:`resolved_context` first, so a row's step outputs reach the condition
    the way the file maps them.

    """
    context = resolved_context(jobs, context)
    condition = declared_if(jobs[name])
    if not calls_status_check(condition):
        needs = context.get('needs')
        results = {}  # type: dict[str, object]
        if isinstance(needs, dict):
            results = {job: entry.get('result') if isinstance(entry, dict) else NULL
                       for job, entry in needs.items()}
        if cascade_skipped_by(jobs, name, results) is not None:
            return False
    if not condition:
        return True
    return evaluate_condition(condition, context)


#: The jobs :file:`cron-conda.yml` declares. Named so that a scenario row can
#: be keyed on them and ``test_the_scan_found_the_jobs`` fails loudly when the
#: graph is renamed or extended, rather than leaving a new job unchecked.
#: ``head`` is the call to :data:`HEAD_WORKFLOW`, and has no ``if:`` of its own;
#: ``mode`` says whether the run publishes (#2060).
CONDA_JOBS = ('head', 'mode', 'conda-update', 'conda-tag', 'conda-build', 'conda-test', 'conda-dist')
#: The job posting the run's report (#2030). It gates nothing, so no row is
#: keyed on it; :file:`tests/project/test_cron_reports_2030.py` pins it.
CONDA_REPORTER = 'discussion'
#: #3691: ``conda-test``'s KTLO legs, which nothing gating needs, so no row is
#: keyed on it either; ``test_conda_test_ktlo_holds_nothing_back`` pins it.
CONDA_KTLO_JOB = 'conda-test-ktlo'
#: The jobs of :data:`HEAD_WORKFLOW`, which a row can be keyed on as well (#1967).
HEAD_JOBS = ('unit-tests', 'verdict')
#: The jobs whose own ``if:`` a row decides.
CONDA_DECIDED = HEAD_JOBS + CONDA_JOBS[1:]


def head_result(unit_tests: 'str', verdict: 'str') -> 'str':
    """``needs.head.result`` as a row takes it, from the results of :data:`HEAD_JOBS`.

    A failure in either is a failure, which is what ``conda-update``'s ``!=
    'failure'`` reads. How Actions reports a call whose jobs partly skipped is
    not pinned by any run here, so one where a job ran is ``success`` and one
    where none did is ``skipped``; ``conda-update`` accepts both, and
    ``test_removing_the_status_check_reproduces_the_defect`` passes ``head``
    as ``skipped`` to keep the #1632 shape.

    """
    results = (unit_tests, verdict)
    for result in ('failure', 'cancelled', 'success'):
        if result in results:
            return result
    return 'skipped'

#: What run 38325136710's Push Changes pushed, "Bumped build to 3".
PUSHED_COMMIT = 'f4f94bcad4a195f98f1bd07d4d0bc2b6be7c9d15'
#: A stand-in for the commit a ``v*`` tag names, which #2841's Find the release
#: tag writes on a publishing bump.
RELEASE_COMMIT = 'abcdef0123456789abcdef0123456789abcdef01'


def conda_context(unit_tests: 'str' = 'skipped',
                  verdict: 'str' = 'success',
                  verified: 'object' = 'true',
                  head: 'Optional[str]' = None,
                  conda_update: 'str' = 'success',
                  conda_tag: 'str' = 'success',
                  conda_dist: 'str' = 'success',
                  conda_build: 'Optional[str]' = None,
                  conda_test: 'Optional[str]' = None,
                  files_changed: 'object' = 'true',
                  pushed: 'object' = 'true',
                  commit: 'object' = None,
                  event_name: 'str' = 'workflow_run',
                  workflow_run_conclusion: 'str' = 'success',
                  workflow_run_event: 'str' = 'push',
                  head_branch: 'str' = 'main',
                  cancelled: 'bool' = False,
                  outputs_present: 'bool' = True,
                  mode: 'Optional[str]' = None,
                  publishes: 'object' = None,
                  bump: 'object' = None,
                  release: 'object' = None,
                  conda_ktlo: 'object' = CONDA_KTLO) -> 'dict[str, object]':
    """The ``needs``/``github``/status context one row of :data:`CONDA_ROWS` stands for.

    **The defaults are run 38325136710**, the broken run in #1632: a
    ``workflow_run`` raised by a successful push build of ``Unit Tests`` on
    ``main``, the ``unit-tests`` gate skipped because of that event,
    ``conda-update`` succeeded, files changed, and its push landed the bump
    (``f4f94bcad``). The row that carries the whole issue is therefore the bare
    ``conda_context()``, and every other row changes exactly the one thing its
    name says -- the same discipline :func:`release_context` follows, for the
    same reason.

    Except in one respect: ``verdict`` defaults to a verdict that covers the
    checkout. 38325136710's did not -- it was for 9083163f5 with 2e941bbb7
    checked out -- and that run's own shape is the row that skips
    ``conda-update`` (#1643). ``verified=NULL`` is a ``verdict`` that wrote no
    output.

    ``unit_tests`` and ``verdict`` are :data:`HEAD_JOBS`' results (#1967). They
    sit under ``needs.head.jobs``, which no expression reads, and make
    ``needs.head.result`` through :func:`head_result` unless ``head`` names it.

    ``conda-update`` is given as its *steps'* outputs, which
    :func:`resolved_context` maps through the job's declared ``outputs:``:
    ``files_changed`` for Verify Changed files, ``pushed`` for Push Changes.
    ``outputs_present=False`` is the shape a ``conda-update`` that never ran
    leaves behind: no step wrote anything, which Actions serves as ``null``
    rather than as ``''``. ``pushed=NULL`` is the narrower shape where Push
    Changes did not write it -- and the only one allowed when ``bump`` is not
    ``'true'``, since that step is skipped then.

    ``commit`` is the sha Push Changes writes beside ``pushed=true`` and only
    then; left out, it is :data:`PUSHED_COMMIT` when ``pushed`` is ``'true'``
    and ``NULL`` otherwise.

    ``mode``, ``publishes`` and ``bump`` are #2060's. ``mode`` is the result of
    the job of that name, which skips a pull request's Unit Tests run and
    succeeds otherwise unless a row says so; ``publishes`` its output, left out
    'true' but on ``workflow_dispatch``, where it is 'false' -- a manual run
    without ``publish`` -- and :data:`NULL` when ``mode`` did not succeed.
    ``bump`` is Decide whether to bump's output, ``files_changed`` when left
    out; a manual run with ``publish`` sets it 'true' over a 'false' one.

    ``release`` is the commit #2841's Check the release tag's dependencies
    hands on, which it does on a publishing bump whose version has a ``v*`` tag
    naming ``main``'s dependencies: left out, it is :data:`RELEASE_COMMIT` there
    and :data:`NULL` otherwise. ``NULL`` on a publishing bump is a version with
    no such tag, or a tag naming other dependencies.

    ``conda_build`` and ``conda_test`` are #3133's jobs' results, left out
    ``conda_dist``'s, as ``conda-build`` decides what ``conda-dist`` did before.

    """
    if conda_build is None:
        conda_build = conda_dist
    if conda_test is None:
        conda_test = conda_build
    if mode is None:
        mode = 'skipped' if event_name == 'workflow_run' and workflow_run_event != 'push' else 'success'
    if publishes is None:
        publishes = NULL if mode != 'success' else 'false' if event_name == 'workflow_dispatch' else 'true'
    if bump is None:
        bump = files_changed
    if bump != 'true' and pushed is not NULL:
        raise AssertionError(
            f'Push Changes is skipped unless bump is \'true\', so it cannot '
            f'have written pushed={pushed!r} with bump={bump!r}'
        )
    if commit is None:
        commit = PUSHED_COMMIT if pushed == 'true' else NULL
    if pushed != 'true' and commit is not NULL:
        raise AssertionError(
            f'Push Changes writes commit only when it pushes, so it cannot have '
            f'written commit={commit!r} with pushed={pushed!r}'
        )
    if release is None:
        release = RELEASE_COMMIT if bump == 'true' and publishes == 'true' else NULL

    steps = {}  # type: dict[str, object]
    if outputs_present:
        steps = {
            'verify-changed-files': {'outputs': {'files_changed': files_changed}},
            'bump': {'outputs': {'bump': bump}},
            'release-tag': {'outputs': {} if release is NULL else {'tag': 'v1.5.0b9', 'commit': release}},
            'release-deps': {'outputs': {} if release is NULL else
                             {'same': 'true', 'tag': 'v1.5.0b9', 'commit': release}},
            'push-changes': {'outputs': {'pushed': pushed, 'commit': commit}},
            # The values runs 38325136710 and 38325153882 both produced, for
            # the same reason the results above are a real run's: a row reads
            # as a run that happened rather than as a shape invented here.
            'get_version': {'outputs': {
                'PCAPKIT_VERSION': '1.5.0b9',
                'PCAPKIT_CONDA_LABEL': 'dev',
                'PCAPKIT_BUILD': '3',
            }},
            # #4492: what ``conda-test-ktlo`` reads, a tier holding a version unless a row says not.
            'python-versions': {'outputs': {'conda-ktlo': conda_ktlo}},
        }

    return {
        'needs': {
            'head': {
                'result': head_result(unit_tests, verdict) if head is None else head,
                'outputs': {} if verified is NULL else {'verified': verified},
                'jobs': {'unit-tests': {'result': unit_tests}, 'verdict': {'result': verdict}},
            },
            'mode': {'result': mode, 'outputs': {} if publishes is NULL else {'publishes': publishes}},
            'conda-update': {'result': conda_update, 'steps': steps},
            'conda-tag': {'result': conda_tag},
            'conda-build': {'result': conda_build},
            'conda-test': {'result': conda_test},
            'conda-dist': {'result': conda_dist},
        },
        'github': {
            'event_name': event_name,
            # No condition in this file reads it, and it is here anyway because
            # :func:`_lookup` only raises for an unknown context *root*: a
            # future clause reading `github.ref_name` would otherwise be served
            # a silent ``null``. ``main`` is the only value this workflow sees,
            # from both its schedule and the push builds it chains off.
            'ref_name': 'main',
            'event': {
                'workflow_run': {
                    'conclusion': workflow_run_conclusion,
                    'event': workflow_run_event,
                    'head_branch': head_branch,
                },
            },
        },
        STATUS: {'cancelled': cancelled},
    }


#: ``[(row name, context, {job: whether that job runs})]`` for
#: :file:`cron-conda.yml`.
#:
#: A row names only the jobs it is actually about, so that it says nothing by
#: accident about a job whose inputs it never set -- and the results it hands
#: the rest of the chain agree with those expectations, which
#: ``test_each_row_is_internally_consistent`` is what enforces. Without that
#: agreement a row describes a run that cannot happen (a job expected to skip
#: while its result is handed downstream as ``success``), and then it passes or
#: fails for reasons unrelated to the gate under test.
CONDA_ROWS = [
    # The issue itself. Without `!cancelled()`, `conda-tag` and `conda-dist` are
    # cascade-skipped here while their own conditions are true.
    ('run 38325136710: workflow_run, the gate skipped, a bump committed',
     conda_context(),
     {'unit-tests': False, 'verdict': True, 'conda-update': True, 'conda-tag': True,
      'conda-dist': True}),
    # #1643: what 38325136710 should have done, its verdict being for 9083163f5.
    ('run 38325136710 itself: the verdict is for an older commit than the checkout',
     conda_context(verified='false', conda_update='skipped', conda_tag='skipped',
                   conda_dist='skipped', outputs_present=False),
     {'verdict': True, 'conda-update': False, 'conda-tag': False, 'conda-dist': False}),
    # A second run from the same checkout, with run 38325153882's step outputs
    # -- `files_changed` 'true', build 3 -- whose rebase dropped the bump the
    # run above had already pushed ("skipped previously applied commit",
    # "Everything up-to-date"). `pushed` is what Push Changes decides on that
    # state, which `TestCondaPushReportsWhatLanded` reproduces. With
    # `CONDA_CHANGED` mapped to `files_changed` instead, `conda-tag` runs here
    # and fails re-creating `conda-1.5.0b9+3`. 38325153882 itself was raised by
    # a different `Unit Tests` run from 38325136710's, for 01151b13f, so its
    # `verdict` refuses it (#1643) -- the row after this one.
    ('a second run on a tip another run already bumped (38325153882\'s steps)',
     conda_context(pushed='false', conda_tag='skipped', conda_dist='skipped'),
     {'unit-tests': False, 'conda-update': True, 'conda-tag': False, 'conda-dist': False}),
    ('run 38325153882 itself: the verdict is for 01151b13f, not the checkout',
     conda_context(verified='false', conda_update='skipped', conda_tag='skipped',
                   conda_dist='skipped', outputs_present=False),
     {'verdict': True, 'conda-update': False, 'conda-tag': False, 'conda-dist': False}),
    # #1643's review: the verdict covered the checkout, but a commit with no
    # verdict of its own landed on `main` during the run. Push Changes refuses
    # to rebase onto it and writes `pushed` 'false' and no `commit`, which
    # `TestCondaPushReportsWhatLanded` runs the step to show.
    ('main moved on to a human commit during the run, so nothing was pushed',
     conda_context(pushed='false', conda_tag='skipped', conda_dist='skipped'),
     {'verdict': True, 'conda-update': True, 'conda-tag': False, 'conda-dist': False}),
    # The case that rule lets through: only bot commits to conda/ came in, and
    # the bump was rebased onto them and pushed as a new commit, which is what
    # `conda-tag` checks out and tags.
    ('main moved on by bot commits to conda/ only, so the rebased bump was pushed',
     conda_context(commit='0123456789abcdef0123456789abcdef01234567'),
     {'verdict': True, 'conda-update': True, 'conda-tag': True, 'conda-dist': True}),
    ('the Saturday schedule, the gate green',
     conda_context(event_name='schedule', unit_tests='success', verdict='skipped', verified=NULL),
     {'unit-tests': True, 'verdict': False, 'mode': True, 'conda-update': True, 'conda-tag': True,
      'conda-dist': True}),
    ('the Saturday schedule, the gate failed',
     conda_context(event_name='schedule', unit_tests='failure', verdict='skipped', verified=NULL,
                   conda_update='skipped', conda_tag='skipped', conda_dist='skipped',
                   outputs_present=False),
     {'conda-update': False, 'conda-tag': False, 'conda-dist': False}),
    ('no file changed, so no build was bumped',
     conda_context(files_changed='false', pushed=NULL, conda_tag='skipped',
                   conda_dist='skipped'),
     {'conda-update': True, 'conda-tag': False, 'conda-dist': False}),
    ('conda-update never ran, so it published no outputs',
     conda_context(conda_update='skipped', conda_tag='skipped', conda_dist='skipped',
                   outputs_present=False),
     {'conda-tag': False, 'conda-dist': False}),
    # `pushed`, and so `CONDA_CHANGED`, at null rather than at `'false'`: the
    # one shape on which `== 'true'` and `!= 'false'` disagree, which is #967's
    # argument applied to this chain's own evidence output.
    ('conda-update ran but Push Changes never set pushed',
     conda_context(pushed=NULL, conda_tag='skipped', conda_dist='skipped'),
     {'conda-tag': False, 'conda-dist': False}),
    # Outputs left *present* on purpose: a job that failed still publishes the
    # outputs of the steps that already ran, so this row is decided by the
    # result check and not by the evidence check.
    ('conda-update failed after committing the bump',
     conda_context(conda_update='failure', conda_tag='skipped', conda_dist='skipped'),
     {'conda-tag': False, 'conda-dist': False}),
    ('conda-update was cancelled',
     conda_context(conda_update='cancelled', conda_tag='skipped', conda_dist='skipped'),
     {'conda-tag': False, 'conda-dist': False}),
    ('conda-tag failed, so the tag conda-dist checks out does not exist',
     conda_context(conda_tag='failure', conda_dist='skipped'),
     {'conda-dist': False}),
    ('conda-tag was cancelled',
     conda_context(conda_tag='cancelled', conda_dist='skipped'),
     {'conda-dist': False}),
    ('conda-tag skipped even though a bump was committed',
     conda_context(conda_tag='skipped', conda_dist='skipped'),
     {'conda-dist': False}),
    ('the whole run was cancelled',
     conda_context(cancelled=True, conda_update='cancelled', conda_tag='skipped',
                   conda_dist='skipped', outputs_present=False),
     {'conda-update': False, 'conda-tag': False, 'conda-dist': False}),
    ("a pull request's Unit Tests completed",
     conda_context(workflow_run_event='pull_request', verdict='skipped', verified=NULL,
                   conda_update='skipped', conda_tag='skipped', conda_dist='skipped',
                   outputs_present=False),
     {'verdict': False, 'mode': False, 'conda-update': False, 'conda-tag': False,
      'conda-dist': False}),
    ('Unit Tests failed on main',
     conda_context(workflow_run_conclusion='failure', verdict='skipped', verified=NULL,
                   conda_update='skipped', conda_tag='skipped', conda_dist='skipped',
                   outputs_present=False),
     {'verdict': False, 'conda-update': False, 'conda-tag': False, 'conda-dist': False}),
    ('Unit Tests completed on a branch that is not main',
     conda_context(head_branch='dependabot/pip/scapy-2.6.2', verdict='skipped', verified=NULL,
                   conda_update='skipped', conda_tag='skipped', conda_dist='skipped',
                   outputs_present=False),
     {'verdict': False, 'conda-update': False, 'conda-tag': False, 'conda-dist': False}),
    # #2060: a manual run. Without `publish` it builds what `conda-update`
    # left and tags nothing; with it from `main`, the build is bumped
    # although nothing changed, then tagged and uploaded as the schedule's
    # is; with it from another ref, `mode` fails and nothing runs.
    ('a manual run without publish, nothing changed',
     conda_context(event_name='workflow_dispatch', unit_tests='success', verdict='skipped',
                   verified=NULL, files_changed='false', pushed=NULL, conda_tag='skipped'),
     {'unit-tests': True, 'verdict': False, 'mode': True, 'conda-update': True,
      'conda-tag': False, 'conda-dist': True}),
    ('a manual run with publish on main, nothing changed, so the bump is forced',
     conda_context(event_name='workflow_dispatch', unit_tests='success', verdict='skipped',
                   verified=NULL, publishes='true', files_changed='false', bump='true'),
     {'unit-tests': True, 'mode': True, 'conda-update': True, 'conda-tag': True,
      'conda-dist': True}),
    # #2841: a bump of a version no `v*` tag names, as before its release, or
    # whose tag names other dependencies than main, is pushed, and neither
    # tagged nor uploaded, since only a tag's tree is built.
    ('a bump with no v tag to build, so it is pushed but not tagged or uploaded',
     conda_context(release=NULL, conda_tag='skipped', conda_dist='skipped'),
     {'conda-update': True, 'conda-tag': False, 'conda-dist': False}),
    ('a manual run with publish off main, which mode refuses',
     conda_context(event_name='workflow_dispatch', unit_tests='success', verdict='skipped',
                   verified=NULL, mode='failure', conda_update='skipped', conda_tag='skipped',
                   conda_dist='skipped', outputs_present=False),
     {'conda-update': False, 'conda-tag': False, 'conda-dist': False}),
]


def _built_and_tested(rows: 'list[tuple[str, dict[str, object], dict[str, bool]]]',
                      ) -> 'list[tuple[str, dict[str, object], dict[str, bool]]]':
    """``rows`` with #3133's jobs expected: ``conda-build`` decides what ``conda-dist`` did,
    ``conda-test`` follows it, and ``conda-dist`` publishes on a publishing run alone."""
    found = []
    for name, context, expected in rows:
        expected = dict(expected)
        if 'conda-dist' in expected:
            expected['conda-build'] = expected['conda-test'] = expected['conda-dist']
            needs = context['needs']
            assert isinstance(needs, dict)
            if needs['mode'].get('outputs', {}).get('publishes') != 'true':
                expected['conda-dist'] = False
                context = dict(context, needs=dict(needs, **{'conda-dist': {'result': 'skipped'}}))
        found.append((name, context, expected))
    return found


#: #3133: the rows above with the build and the test matrix decided, and the two
#: ways those stop an upload of their own.
CONDA_ROWS = _built_and_tested(CONDA_ROWS) + [
    ('conda-build failed, so nothing is tested or uploaded',
     conda_context(conda_build='failure', conda_test='skipped', conda_dist='skipped'),
     {'conda-test': False, 'conda-dist': False}),
    ('a supported conda-test leg failed, so nothing is uploaded',
     conda_context(conda_test='failure', conda_dist='skipped'),
     {'conda-dist': False}),
]


class WorkflowMixin:
    """Reads and scans the workflow once per test."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.text = WORKFLOW.read_text(encoding='utf-8')  # type: ignore[attr-defined]
        cls.jobs = job_blocks(cls.text)  # type: ignore[attr-defined]


class TestPublishingJobsAreGated(WorkflowMixin, unittest.TestCase):
    """The rule #641 asks for: publish, and you declare an environment."""

    def test_the_scan_found_the_jobs(self) -> None:
        """A scanner that finds nothing would pass every test below it."""
        self.assertEqual(
            sorted(self.jobs),
            ['conda', 'conda-build', 'conda-test', 'conda-test-ktlo', 'github', 'pypi', 'pypi-ktlo', 'release_status',
             'tag', 'unit-tests',
             'vendor_update',
             'version_check'],
            'the job list moved; if that is intended, the expectations in this '
            'module need revisiting rather than this line being updated alone',
        )

    def test_every_publishing_job_declares_an_environment(self) -> None:
        """No job may reach PyPI, Anaconda, a Release or a git push unapproved.

        An ``environment:`` is what lets Actions hold a job for a human, but
        only ``github-release``'s actually does (#887) -- ``conda-tag``,
        ``pypi`` and ``anaconda`` are environments with no reviewer on them,
        and their jobs are held instead by depending on ``github`` through
        ``needs:``. This test only checks that the line is present, not that
        it still carries a reviewer or that the dependency exists;
        :class:`TestGatedJobsDependOnGithub` below is what checks the latter.
        Without either, the job runs the moment its ``needs:`` are met, which
        for this workflow means "whenever a version bump lands".

        """
        ungated = {
            name: reasons
            for name, block in self.jobs.items()
            if (reasons := publishing_reasons(block)) and declared_environment(block) is None
        }
        self.assertEqual(
            ungated, {},
            'these jobs publish with no `environment:`, so nothing holds them for '
            'approval: ' + '; '.join(
                f'{name} ({", ".join(reasons)})' for name, reasons in sorted(ungated.items())
            ),
        )

    def test_the_gated_jobs_are_the_publishing_ones(self) -> None:
        """Stated the other way round, so a gate on the wrong job is visible too."""
        gated = {name for name, block in self.jobs.items()
                 if declared_environment(block) is not None}
        publishing = {name for name, block in self.jobs.items() if publishing_reasons(block)}
        self.assertEqual(gated, publishing)
        self.assertEqual(gated, {'github', 'tag', 'pypi', 'conda'})


class TestEnvironmentsAreNotShared(WorkflowMixin, unittest.TestCase):
    """One environment per target, which is a decision and not an accident."""

    def test_each_gated_job_has_its_own_environment(self) -> None:
        """Approval is granted to an environment, so sharing one merges two gates.

        A single ``release`` environment approved once would release PyPI
        *and* Anaconda together, which is the outcome #641 is about, renamed
        rather than prevented. Different credentials reach the two
        indexes -- OIDC trusted publishing and ``ANACONDA_TOKEN`` -- and
        ``tag``'s write to ``main`` uses a third, so sharing one environment
        would still merge those blast radii even though only
        ``github-release`` carries a reviewer of its own (#887); the other
        gated jobs are held by depending on it instead. That each *does*
        depend on it is :class:`TestGatedJobsDependOnGithub`'s check, not
        this one -- this test only stops the gates from being collapsed into
        one.

        """
        environments = {}  # type: dict[str, list[str]]
        for name, block in sorted(self.jobs.items()):
            environment = declared_environment(block)
            if environment is not None:
                environments.setdefault(environment, []).append(name)

        shared = {env: jobs for env, jobs in environments.items() if len(jobs) > 1}
        self.assertEqual(
            shared, {},
            'these environments gate more than one job, so one approval releases '
            f'all of them: {shared}',
        )

    def test_pypi_and_anaconda_are_separate(self) -> None:
        """Named explicitly, because these two are the ones #641 is about."""
        pypi = declared_environment(self.jobs['pypi'])
        anaconda = declared_environment(self.jobs['conda'])
        self.assertIsNotNone(pypi)
        self.assertIsNotNone(anaconda)
        self.assertNotEqual(pypi, anaconda)

    def test_the_pypi_ktlo_legs_publish_nothing_and_need_pypi(self) -> None:
        """#4517: ``pypi-ktlo`` installs the wheel ``pypi`` published, so it reads alone and runs behind ``pypi``.

        No environment and no ``id-token``, and ``pypi``'s success is its one gate,
        so it holds to every gate of ``pypi``.

        """
        twin = self.jobs[PYPI_KTLO]
        self.assertEqual(publishing_reasons(twin), [])
        self.assertIsNone(declared_environment(twin))
        self.assertEqual(step_mapping(twin, 'permissions'), {'contents': 'read'})
        self.assertEqual(declared_needs(twin), ['pypi', 'version_check'])
        self.assertEqual(declared_if(twin), PYPI_KTLO_IF)
        self.assertEqual(step_mapping(self.jobs['pypi'], 'permissions').get('id-token'), 'write')

    def test_the_pypi_ktlo_legs_run_behind_any_pypi_that_succeeded(self) -> None:
        """#4517: ``vendor_update`` skips on a push and ``github`` on a re-run, while ``pypi`` succeeds.

        The implicit ``success()`` reads that whole chain (#1632), so without
        ``!cancelled()`` the legs would skip behind either, as the mutation shows.

        """
        mutant = dict(self.jobs)
        mutant[PYPI_KTLO] = with_condition(mutant[PYPI_KTLO], "${{ needs.pypi.result == 'success' }}")
        for skipped in ('vendor_update', 'github'):
            for pypi, runs in (('success', True), ('skipped', False), ('failure', False), ('cancelled', False)):
                context = release_context(**{skipped: 'skipped'})
                context['needs']['pypi'] = {'result': pypi}  # type: ignore[index]
                with self.subTest(skipped=skipped, pypi=pypi):
                    self.assertIs(job_runs(self.jobs, PYPI_KTLO, context), runs)
                    self.assertFalse(job_runs(mutant, PYPI_KTLO, context))


class TestGatedJobsDependOnGithub(WorkflowMixin, unittest.TestCase):
    """#887: with only ``github-release`` holding a required reviewer, the
    other gated jobs have to reach it through ``needs:`` instead, or they run
    with no reviewer of their own, ungated in every sense that matters.

    Nothing above this class reads ``needs:`` at all -- :class:`WorkflowMixin`
    aside, every test in :class:`TestPublishingJobsAreGated` and
    :class:`TestEnvironmentsAreNotShared` passes identically with ``tag``'s
    ``needs:`` as ``[ version_check ]``, which is the exact shape #887 is
    about. This is the one test in the module that catches it.

    """

    def test_every_gated_job_depends_on_github(self) -> None:
        """Every ``environment:``-declaring job but ``github`` itself must
        have ``github`` in its ``needs:`` closure, directly or transitively.

        """
        for name, block in sorted(self.jobs.items()):
            if name == 'github' or declared_environment(block) is None:
                continue
            with self.subTest(job=name):
                closure = needs_closure(self.jobs, name)
                self.assertIn(
                    'github', closure,
                    f'`{name}` declares an environment but its `needs:` closure '
                    f'{sorted(closure)} does not include `github` -- removing '
                    f'its own required reviewer (#887) would let it run before '
                    f'the one approval left to gate it',
                )


#: The disjunct of the release test gate's ``if:`` that is not about evidence.
#: Named so that :meth:`TestNothingPublishesWithoutTheGate.test_dropping_any_gate_clause_is_caught`
#: can drop it, alongside each evidence clause, from a scratch copy.
_GATE_REF_CLAUSE = "startsWith(github.ref_name, 'v') ||"


def gate_coverage_violations(gate: 'str', jobs: 'dict[str, str]') -> 'list[str]':
    """Every evidence state in which a publisher would run and the gate would not.

    Walks both refs, every ``'true'``/``'false'``/``null`` assignment of the
    evidence outputs and of ``PCAPKIT_RELEASED_ELSEWHERE`` (#1748), and
    ``github``/``tag`` at ``success`` and at ``skipped``, with
    ``version_check`` and ``unit-tests`` themselves at
    ``success``, since the question is what the gate's own ``if:`` decides.
    ``github``'s condition is evaluated as declared; its implicit ``success()``
    only ever makes it run *less*, so this over-approximates when it runs,
    which is the safe direction for a coverage check.

    """
    names = tuple(GATE_EVIDENCE.values())
    gate_tree = parse_condition(gate)
    publishers = {name: parse_condition(declared_if(jobs[name])) for name in GATE_EVIDENCE}
    violations = []  # type: list[str]
    # #1748: and ``PCAPKIT_RELEASED_ELSEWHERE`` over the same three values.
    for ref_name in ('main', 'v1.5.0'):
        for states in itertools.product(('true', 'false', 'null'), repeat=len(names)):
            for elsewhere in ('true', 'false', 'null'):
                for github, tag in itertools.product(('success', 'skipped'), repeat=2):
                    context = release_context(
                        ref_name=ref_name, github=github, tag=tag,
                        complete=tuple(n for n, v in zip(names, states) if v == 'true'),
                        unknown=tuple(n for n, v in zip(names, states) if v == 'null')
                        + (('PCAPKIT_RELEASED_ELSEWHERE',) if elsewhere == 'null' else ()),
                        released_elsewhere=elsewhere,
                    )
                    running = sorted(name for name, tree in publishers.items()
                                     if _truthy(_evaluate(tree, context)))
                    if running and not _truthy(_evaluate(gate_tree, context)):
                        violations.append(
                            f'ref_name={ref_name}, github={github}, tag={tag}, '
                            f'released elsewhere={elsewhere}, '
                            f'{dict(zip(names, states))}: {running} would run, the gate would not'
                        )
    return violations


class TestNothingPublishesWithoutTheGate(WorkflowMixin, unittest.TestCase):
    """#1052: the release test gate skips when nothing is publishable, and
    no release may skip it.

    A gate at the root of the graph would reach every job through
    ``version_check``'s implicit ``success()``, so no publisher would have to
    name it. ``unit-tests`` runs *after* ``version_check`` and only when a
    release will happen, so a ``skipped`` gate is routine and position gates
    nothing. Two independent halves keep "nothing publishes without a passing
    gate" true, and each is asserted here on its own, so that losing either is
    a failure even while the other still holds:

    * **Every publisher requires the gate's success.** Directly, by name --
      either an explicit ``needs.unit-tests.result == 'success'`` conjunct, or
      for ``github``, whose ``if:`` keeps the implicit ``success()``, a direct
      ``needs:`` on it. This is the half that makes a drifted predicate fail
      *closed*.
    * **The gate runs whenever any publisher would.** Checked exhaustively over
      the evidence states rather than by row, so a release can never be
      blocked by a gate that wrongly skipped.

    """

    def test_every_gated_job_depends_on_the_gate(self) -> None:
        for name, block in sorted(self.jobs.items()):
            if declared_environment(block) is None:
                continue
            with self.subTest(job=name):
                self.assertIn('unit-tests', needs_closure(self.jobs, name))

    def test_every_gated_job_requires_the_gate_to_have_succeeded(self) -> None:
        """Transitive ``needs:`` is not enough on its own.

        ``tag``, ``pypi`` and ``conda`` accept a ``skipped`` ``github``, so a
        gate reached only through ``github`` would be waved through exactly
        when it skipped. A job that opts out of the implicit ``success()`` must
        name the gate in its condition; a job that keeps it must list the gate
        in its own ``needs:``, which is what that implicit check reads.

        """
        for name, block in sorted(self.jobs.items()):
            if declared_environment(block) is None:
                continue
            with self.subTest(job=name):
                condition = declared_if(block)
                compact = re.sub(r'\s+', '', condition)
                if 'cancelled()' in condition or 'always()' in condition:
                    self.assertIn(
                        "&&needs.unit-tests.result=='success'&&", compact,
                        f'`{name}` opts out of the implicit `success()` but does '
                        f'not require the release test gate to have succeeded',
                    )
                else:
                    self.assertIn(
                        'unit-tests', declared_needs(block),
                        f'`{name}` relies on the implicit `success()`, which reads '
                        f'only its direct `needs:`, and the gate is not among them',
                    )

    def test_a_gate_that_did_not_pass_stops_every_downstream_publisher(self) -> None:
        """On the one ref and evidence state where they would otherwise run."""
        for job in ('tag', 'pypi', 'conda'):
            condition = declared_if(self.jobs[job])
            self.assertTrue(evaluate_condition(condition, release_context(ref_name='v1.5.0')))
            for result in ('failure', 'cancelled', 'skipped'):
                with self.subTest(job=job, gate=result):
                    self.assertFalse(evaluate_condition(
                        condition, release_context(ref_name='v1.5.0', unit_tests=result)))

    def test_the_gate_runs_whenever_any_publisher_would(self) -> None:
        violations = gate_coverage_violations(declared_if(self.jobs['unit-tests']), self.jobs)
        self.assertEqual(
            violations, [],
            f'the release test gate skips in {len(violations)} state(s) where a '
            f'publisher would run -- which then skips behind it, losing the '
            f'release: ' + '; '.join(violations[:5]),
        )

    def test_the_gate_skips_when_everything_is_already_published(self) -> None:
        """The point of #1052, and only safe because no publisher runs there."""
        context = release_context(complete=tuple(GATE_EVIDENCE.values()))
        self.assertFalse(evaluate_condition(declared_if(self.jobs['unit-tests']), context))
        for job in GATE_EVIDENCE:
            with self.subTest(job=job):
                self.assertFalse(evaluate_condition(declared_if(self.jobs[job]), context))

    def test_a_version_tagged_elsewhere_releases_nothing_off_a_v_tag(self) -> None:
        """#1748: the gate and every publisher skip for ``v1.5.0b12``'s shape.

        Its tag names ``2025da5e5`` and Anaconda holds 1 of its 10 files, so
        without a ``PCAPKIT_RELEASED_ELSEWHERE`` clause ``conda`` would run on
        every later commit -- after the gate -- and fail #1634's check on each
        leg. ``github`` skips there regardless, the tag existing; its copy of the
        clause is for a tag pushed between ``check_tag`` and ``owner``, which
        :meth:`test_the_gate_runs_whenever_any_publisher_would` finds without it.
        A ``v*`` push of it still reaches that check.

        """
        shape = dict(released_elsewhere='true',
                     complete=('PCAPKIT_TAG_EXISTS', 'PCAPKIT_CONDA_TAG_EXISTS', 'PCAPKIT_PYPI_COMPLETE'))
        context = release_context(**shape)  # type: ignore[arg-type]
        for job in ('unit-tests',) + tuple(GATE_EVIDENCE):
            with self.subTest(job=job):
                self.assertFalse(evaluate_condition(declared_if(self.jobs[job]), context))
        pushed = release_context(ref_name='v1.5.0', **shape)  # type: ignore[arg-type]
        for job in ('unit-tests', 'github', 'conda'):
            with self.subTest(job=job, ref_name='v1.5.0'):
                self.assertTrue(evaluate_condition(declared_if(self.jobs[job]), pushed))

    def test_dropping_any_gate_clause_is_caught(self) -> None:
        """The coverage check above has to be able to fail.

        Each of the gate's disjuncts is removed in turn from a scratch
        copy; every removal must leave some state in which a publisher runs
        and the gate does not.

        """
        gate = declared_if(self.jobs['unit-tests'])
        clauses = [_GATE_REF_CLAUSE] + [
            f"needs.version_check.outputs.{name} != 'true' ||" for name in
            list(GATE_EVIDENCE.values())[:-1]
        ] + [f"|| needs.version_check.outputs.{list(GATE_EVIDENCE.values())[-1]} != 'true'"]
        for clause in clauses:
            with self.subTest(dropped=clause):
                self.assertIn(clause, gate)
                mutant = gate.replace(clause, '')
                self.assertTrue(gate_coverage_violations(mutant, self.jobs))


#: ``version_check``'s PyPI and Anaconda evidence checks (#1967).
EVIDENCE_SCRIPT = 'util/release_published.py'

#: A shell assignment of ``PCAPKIT_DEV_RELEASE``, and the jobs of each workflow
#: making one: Create Release's and Conda Update's own (#2452, #2458), and Conda
#: Dry Run's copy of Create Release's (#3917).
DEV_RELEASE_SET = re.compile(r'\bPCAPKIT_DEV_RELEASE=')
DEV_RELEASE_JOBS = {'conda-dry-run.yml': ['version_check'], 'create-release.yml': ['version_check'],
                    'cron-conda.yml': ['conda-update']}


def dev_release_violations(texts: 'dict[str, str]') -> 'list[str]':
    """Where ``texts``, each workflow's text by name, sets ``PCAPKIT_DEV_RELEASE``
    from anything but ``is_devrelease``, or in other jobs; empty where it holds."""
    found, setters = [], {}  # type: list[str], dict[str, list[str]]
    for name, text in sorted(texts.items()):
        for job, block in sorted(job_blocks(strip_comments(text), WORKFLOW.parent / name).items()):
            for line in block.splitlines():
                if DEV_RELEASE_SET.search(line) is None:
                    continue
                setters.setdefault(name, []).append(job)
                if ('PCAPKIT_DEV_RELEASE=$(python -c ' not in line or 'is_prerelease' in line
                        or 'Version(pcapkit.__version__).is_devrelease' not in line):
                    found.append(f'{name}\'s {job} sets {line.strip()!r}, not from is_devrelease')
    if setters != DEV_RELEASE_JOBS:
        found.append(f'PCAPKIT_DEV_RELEASE is set in {setters}, not {DEV_RELEASE_JOBS}')
    return found


class TestEvidenceBasedGating(WorkflowMixin, unittest.TestCase):
    """#888: ``tag``, ``pypi`` and ``conda`` read their own evidence,
    not ``PCAPKIT_TAG_EXISTS`` -- the tag ``github`` creates, which
    answers "was this tagged" and not "was this published", and those diverge
    exactly when a release half-completes.

    """

    def test_github_still_gates_on_the_v_tag_it_creates(self) -> None:
        """The one job for which ``PCAPKIT_TAG_EXISTS`` *is* the right question.

        ``github``'s own artefact is the ``v*`` tag that output answers for,
        so this is deliberate asymmetry, not a leftover of the bug -- this
        test is what stops a future "fix" from making it symmetric by mistake.

        """
        condition = declared_if(self.jobs['github'])
        self.assertIn('PCAPKIT_TAG_EXISTS', condition)

    def test_tag_gates_on_its_own_conda_tag_evidence(self) -> None:
        condition = declared_if(self.jobs['tag'])
        self.assertIn('PCAPKIT_CONDA_TAG_EXISTS', condition)
        self.assertNotIn(
            'PCAPKIT_TAG_EXISTS ==', condition,
            '`tag` still reads the v* tag as its gating evidence, which is '
            "github's artefact, not tag's",
        )

    def test_pypi_gates_on_its_own_file_count_evidence(self) -> None:
        condition = declared_if(self.jobs['pypi'])
        self.assertIn('PCAPKIT_PYPI_COMPLETE', condition)
        self.assertNotIn('PCAPKIT_TAG_EXISTS ==', condition)

    def test_conda_gates_on_its_own_aggregate_evidence(self) -> None:
        condition = declared_if(self.jobs['conda'])
        self.assertIn('PCAPKIT_CONDA_COMPLETE', condition)
        self.assertNotIn('PCAPKIT_TAG_EXISTS ==', condition)

    def test_evidence_gated_jobs_survive_a_legitimately_skipped_predecessor(self) -> None:
        """The half of the gating that has nothing to do with *which* evidence is read.

        ``tag``, ``pypi`` and ``conda`` each depend (directly) on ``github``,
        and ``conda`` also on ``tag``. GitHub Actions skips a job whose
        ``needs:`` included a job that itself skipped -- before that job's own
        ``if:`` is even evaluated -- unless the ``if:`` itself calls a
        status-check function. ``github`` legitimately skips whenever its own
        tag already exists, which is exactly the retry case #888 is about, so
        without this escape hatch the evidence checks above would never get a
        chance to run: a correctly-computed "not yet on PyPI, please run"
        would still be silently discarded by the default ``success()`` check.

        The escape hatch has to be a real status-check function
        (``!cancelled()``, ``always()``, ...), not just the *word* appearing
        in a comment -- so this greps the condition text itself, the same
        coarse substring style :data:`PUBLISHING_MARKERS` already uses.

        Each dependency has to be checked for ``== 'success' || == 'skipped'``
        explicitly, not merely ``!= 'failure'``: the latter still admits
        ``cancelled``, and a cancelled ``tag`` would send ``conda`` into its
        check that ``conda-<version>+0`` names this run's commit (#1634), for a
        tag ``tag`` never pushed -- a failed step standing in for a clean skip,
        which #905's cross-review found beside the defects the module docstring
        lists.

        """
        direct_deps = {
            'tag': ['github'],
            'pypi': ['github'],
            'conda': ['github', 'tag'],
        }
        for name, deps in sorted(direct_deps.items()):
            with self.subTest(job=name):
                condition = declared_if(self.jobs[name])
                self.assertTrue(
                    'cancelled()' in condition or 'always()' in condition,
                    f'`{name}`\'s `if:` ({condition!r}) calls neither `cancelled()` '
                    f'nor `always()`, so the default `success()` check GitHub Actions '
                    f'prepends will skip it the moment any direct dependency skips -- '
                    f'including a dependency that skipped for the legitimate #888 '
                    f'reason that its own artefact already exists',
                )
                for dep in deps:
                    self.assertIn(
                        f"needs.{dep}.result == 'success'", condition,
                        f'`{name}` does not explicitly accept `{dep}` (a direct '
                        f'dependency) succeeding',
                    )
                    self.assertIn(
                        f"needs.{dep}.result == 'skipped'", condition,
                        f'`{name}` does not explicitly accept `{dep}` (a direct '
                        f'dependency) having legitimately skipped',
                    )
                    self.assertNotIn(
                        f"needs.{dep}.result != 'failure'", condition,
                        f'`{name}` checks `{dep}` with `!= \'failure\'`, which still '
                        f'admits `cancelled` -- see this test\'s own docstring',
                    )

    def test_version_check_must_strictly_succeed(self) -> None:
        """``version_check`` is not one of the *publishing* predecessors the
        equality-pair escape hatch above exists for -- it produces the
        evidence ``tag``, ``pypi`` and ``conda`` read, so a skipped or
        cancelled ``version_check`` must stop them rather than being waved
        through the way a legitimately-skipped ``github`` or ``tag`` is.

        #960: the equality pair does not apply to "each of their own direct
        dependencies" -- not to ``version_check``, a direct dependency of each
        of them, required to have *strictly* succeeded, with no
        ``|| 'skipped'``.

        An ``assertNotIn`` over known-bad spellings cannot pin this, because a
        weakening can keep the ``== 'success'`` literal while meaning the
        opposite -- ``(!= 'failure' || == 'success')`` is just
        ``!= 'failure'``, which admits both ``skipped`` and ``cancelled``.
        Hence two assertions instead: the clause must appear as a top-level
        ``&&`` conjunct, since vocabulary is not structure and a
        one-character ``&&``-to-``||`` slip keeps every token while nullifying
        the gate; and ``version_check.result`` must be referenced exactly
        once, which closes the rest, since anything added alongside the real
        clause raises the count however it is spelled.

        Whitespace is stripped first so the pattern cannot be defeated by
        padding around the property dots. That trade is deliberate: it closes
        a hole that fails *open*, at the cost of reading an identifier or a
        literal split across the folded scalar's line break as though it were
        whole -- which fails *closed*, since Actions rejects the real
        expression and nothing publishes.

        **Not closed by this test:** a top-level ``||`` outside the conjunction
        chain. Appending ``|| github.event_name == 'workflow_dispatch'`` to the
        end of the condition, or wrapping it in ``true || ...``, bypasses the
        gate while leaving the compacted clause byte-identical. Conjunction is
        monotone, so *adding* ``&&`` conjuncts can only strengthen the gate and
        needs no guard; disjunction is the only remaining weakening, and
        catching it needs the expression evaluated rather than matched.
        :class:`TestGateExpressionsEvaluateCorrectly` is where #962 does that,
        and ``TestGateMutationsChangeTheTruthTable.MUTATIONS`` is where the
        ``true ||`` prefix is recorded as caught by the evaluator and missed
        here. This test stays as #961 wrote it: it fails with a message naming
        the clause rather than a scenario row, and it catches the one thing the
        evaluator cannot -- operands reversed, which keeps the truth table
        intact.

        """
        for name in ('tag', 'pypi', 'conda'):
            with self.subTest(job=name):
                compact = re.sub(r'\s+', '', declared_if(self.jobs[name]))
                self.assertIn(
                    "&&needs.version_check.result=='success'&&", compact,
                    f'`{name}` does not require `version_check` to have '
                    f'succeeded as a top-level `&&` conjunct -- a disjunct or '
                    f'a negation keeps the same tokens while nullifying the '
                    f'gate',
                )
                self.assertEqual(
                    compact.count('version_check.result'), 1,
                    f'`{name}` refers to `version_check.result` more than '
                    f"once; the gate is one comparison, `== 'success'`, and a "
                    f'second reference can only weaken it',
                )

    def test_the_release_test_gate_must_strictly_succeed(self) -> None:
        """#1052: the same bar, for ``unit-tests``.

        ``version_check`` runs first and the gate skips whenever nothing is
        publishable, so a ``skipped`` gate is routine and its place in the chain
        carries it to no publisher -- and these jobs open with
        ``!cancelled()``, which opts them out of the implicit check that would
        otherwise stop them. Hence an explicit
        top-level ``needs.unit-tests.result == 'success'`` conjunct, referenced
        exactly once, for the reasons the test above gives.

        """
        for name in ('tag', 'pypi', 'conda'):
            with self.subTest(job=name):
                compact = re.sub(r'\s+', '', declared_if(self.jobs[name]))
                self.assertIn(
                    "&&needs.unit-tests.result=='success'&&", compact,
                    f'`{name}` does not require the release test gate to have '
                    f'succeeded as a top-level `&&` conjunct, so a skipped or '
                    f'cancelled gate would let it publish untested',
                )
                self.assertEqual(compact.count('unit-tests.result'), 1)

    def test_conda_checks_its_own_leg_before_uploading(self) -> None:
        """The correctness half for ``conda``: ``anaconda/actions/upload-package``
        has no ``skip-existing``, so the job-level evidence above is only a cost
        saver -- the job has to check for itself, just before it uploads.

        """
        block = self.jobs['conda']
        # #1967: the step runs util/release_conda.py, which reads release_published.py's endpoint.
        self.assertIn('run: python3 util/release_conda.py leg ', block)
        self.assertIn('release_published.ANACONDA_URL',
                      (ROOT / 'util' / 'release_conda.py').read_text(encoding='utf-8'))
        self.assertIn("ANACONDA_URL = 'https://api.anaconda.org/release/jarryshaw/pypcapkit/'",
                      (ROOT / EVIDENCE_SCRIPT).read_text(encoding='utf-8'))
        self.assertIn('PCAPKIT_LEG_EXISTS', block)
        self.assertIn(
            "steps.check_leg.outputs.PCAPKIT_LEG_EXISTS != 'true'", block,
            "the 'Upload conda packages to Anaconda' step has no `if:` gating "
            'it on the per-leg evidence check, so a leg that already has this '
            'exact distribution would fail outright on retry instead of skipping',
        )

    def test_a_predicted_skip_is_announced(self) -> None:
        """#888's other half: a skip must never be silent.

        ``conda``'s skip gets its own ``::notice`` at the point of the skip,
        since ``release_status`` only sees the job's aggregate result.

        """
        # #1967: util/release_conda.py's, which the step runs.
        self.assertIn('run: python3 util/release_conda.py leg ', self.jobs['conda'])
        self.assertIn('::notice title=conda leg already published',
                      (ROOT / 'util' / 'release_conda.py').read_text(encoding='utf-8'))

    def test_version_check_exposes_the_new_evidence_outputs(self) -> None:
        """The outputs the jobs above actually read have to exist for
        them to read anything at all -- a typo'd output name fails silently
        (an empty string, not an error), so this is worth asserting directly.

        """
        block = self.jobs['version_check']
        for output in ('PCAPKIT_CONDA_TAG_EXISTS', 'PCAPKIT_PYPI_COMPLETE', 'PCAPKIT_CONDA_COMPLETE',
                      'PCAPKIT_DEV_RELEASE'):
            with self.subTest(output=output):
                self.assertIn(f'{output}:', block)

    def test_every_dev_release_flag_reads_is_devrelease_not_is_prerelease(self) -> None:
        """Owner ruling, 2026-10-30: ``PCAPKIT_DEV_RELEASE`` has to come from
        ``Version(...).is_devrelease``, never ``.is_prerelease``, in every workflow.

        The two differ exactly on a deliberately-tagged alpha/beta/rc, which
        this project has shipped for real (e.g. ``1.5.0b14``): ``is_prerelease``
        is ``True`` for it too, so gating on that would silently block a
        legitimate release. ``is_devrelease`` is ``True`` only for a PEP 440
        dev release (``X.Y.Z.devN``). Each assignment line is read alone, since
        ``PCAPKIT_PRERELEASE`` and ``PCAPKIT_CONDA_LABEL`` read ``is_prerelease``
        beside it.

        """
        texts = {path.name: path.read_text(encoding='utf-8') for path in sorted(WORKFLOW.parent.glob('*.yml'))}
        self.assertEqual(dev_release_violations(texts), [])
        for name, (job,) in sorted(DEV_RELEASE_JOBS.items()):
            for label, old, new in (('reads is_prerelease', '.is_devrelease)', '.is_prerelease)'),
                                    ('is set in no job', 'PCAPKIT_DEV_RELEASE=$(', 'PCAPKIT_DEV=$(')):
                with self.subTest(workflow=name, job=job, mutation=label):
                    self.assertEqual(texts[name].count(old), 1)
                    self.assertTrue(dev_release_violations({**texts, name: texts[name].replace(old, new)}))

    def test_all_four_publishers_gate_on_dev_release(self) -> None:
        """Owner ruling, 2026-10-30: a scheduled Vendor Update is enough to
        reach this workflow and carry a version under active development --
        ``__version__`` carrying a PEP 440 dev-release suffix -- all the way to
        ``github-release``'s one reviewer approval (see the module docstring).
        That approval exists, but it is one person approving a diff for
        reasons usually unrelated to the version string, so a stray ``.devN``
        is easy to miss there, and a re-run of a job that already skipped
        ``github`` once does not ask for a fresh approval at all -- so a dev
        release must never be tagged or published regardless. Checked as a
        top-level ``&&`` conjunct, for the same reason
        ``test_version_check_must_strictly_succeed`` is: a disjunct or a
        negation could keep the same tokens while nullifying the gate.

        Unlike :data:`GATE_EVIDENCE`, this clause is the same for all four
        publishing jobs, ``github`` included -- there is no reason a human
        hand-pushing a ``v*`` tag naming a dev-release version should be let
        through either, so it carries none of the other clauses'
        ``startsWith(github.ref_name, 'v')`` exemption.

        """
        for name in ('github', 'tag', 'pypi', 'conda'):
            with self.subTest(job=name):
                compact = re.sub(r'\s+', '', declared_if(self.jobs[name]))
                self.assertIn(
                    "&&needs.version_check.outputs.PCAPKIT_DEV_RELEASE!='true'&&", compact,
                    f'`{name}` does not gate on PCAPKIT_DEV_RELEASE as a top-level '
                    f'`&&` conjunct, so a dev-release version (__version__ carrying a '
                    f'.devN suffix) could be tagged or published on the strength of a '
                    f'single reviewer approval that was not actually about the version',
                )
                self.assertEqual(
                    compact.count('PCAPKIT_DEV_RELEASE'), 1,
                    f'`{name}` refers to PCAPKIT_DEV_RELEASE more than once; the gate '
                    f"is one comparison, != 'true', and a second reference can only "
                    f'weaken it',
                )

    def test_dev_release_output_wiring_matches_character_for_character(self) -> None:
        """A typo'd output name leaves ``PCAPKIT_DEV_RELEASE`` unset forever,
        which every job's ``!= 'true'`` comparison then reads as "not a dev
        release" -- a gate that looks present in the YAML but never actually
        fires. The same silent-open shape
        :mod:`tests.project.test_release_tags_the_run_sha_1634`'s
        ``TestTheOwnerStep.test_both_outputs_reach_the_jobs`` guards
        ``PCAPKIT_RELEASED_ELSEWHERE`` against; ``PCAPKIT_DEV_RELEASE`` comes
        from ``version_check``'s ``get_version`` step, not its ``owner`` step,
        so it is checked here instead of there.

        :meth:`test_all_four_publishers_gate_on_dev_release` already compares
        the compacted (whitespace-stripped) ``if:`` text; this checks the
        producer side too -- ``version_check``'s own ``outputs:`` block has to
        name the step that actually sets it -- and pins the consumer text
        verbatim, uncompacted.

        """
        self.assertIn(
            'PCAPKIT_DEV_RELEASE: ${{ steps.get_version.outputs.PCAPKIT_DEV_RELEASE }}',
            self.jobs['version_check'],
            "`version_check`'s `outputs:` block does not wire PCAPKIT_DEV_RELEASE "
            'to the `get_version` step that computes it, so every job reading '
            '`needs.version_check.outputs.PCAPKIT_DEV_RELEASE` sees an empty string',
        )
        for name in ('github', 'tag', 'pypi', 'conda'):
            with self.subTest(job=name):
                self.assertIn(
                    "needs.version_check.outputs.PCAPKIT_DEV_RELEASE != 'true'",
                    self.jobs[name],
                    f'`{name}` does not reference PCAPKIT_DEV_RELEASE exactly as '
                    f'`version_check` names it',
                )
        # `release_status` reads the same output through its own `env:`, to
        # report a dev-release skip as a deliberate no-op rather than #888.
        self.assertIn(
            'PCAPKIT_DEV_RELEASE: ${{ needs.version_check.outputs.PCAPKIT_DEV_RELEASE }}',
            self.jobs['release_status'],
        )

    def test_dev_release_gate_names_is_devrelease_not_is_prerelease(self) -> None:
        """The other way this gate silently fails open: swapping in
        ``PCAPKIT_PRERELEASE`` (``is_prerelease``) by mistake. That output is
        ``true`` for a deliberately-tagged alpha/beta/rc this project has
        shipped for real (e.g. ``1.5.0b14``) as well as for a dev release, so
        gating on it would block a legitimate release -- the owner ruling
        :meth:`test_every_dev_release_flag_reads_is_devrelease_not_is_prerelease`
        already pins at the source. This checks the *consumer* side: every job
        that gates on the dev-release output names ``PCAPKIT_DEV_RELEASE``, not
        ``PCAPKIT_PRERELEASE``, which reads identically to a careless search
        and replace, so it is worth asserting directly rather than trusting
        the variable name in the ``if:`` alone.

        """
        for name in ('github', 'tag', 'pypi', 'conda'):
            with self.subTest(job=name):
                condition = declared_if(self.jobs[name])
                self.assertIn('PCAPKIT_DEV_RELEASE', condition)
                self.assertNotIn('PCAPKIT_PRERELEASE', condition)

    def test_pypi_evidence_reads_the_per_version_endpoint(self) -> None:
        """Not ``releases[<version>]``: that field was empty on every live
        request made while building this check, including against a version
        that genuinely has all 8 files -- ``urls`` is what the per-version
        endpoint actually populates. A regression back to ``releases`` would
        make the evidence check always read 0 files.

        """
        # #1967: the step runs util/release_published.py, which holds the check.
        self.assertIn(f'run: python3 {EVIDENCE_SCRIPT} pypi ', self.jobs['version_check'])
        script = (ROOT / EVIDENCE_SCRIPT).read_text(encoding='utf-8')
        self.assertIn("PYPI_URL = 'https://pypi.org/pypi/pypcapkit/'", script)
        self.assertIn("data.get('urls'", script)

    def test_conda_evidence_checks_the_noarch_package(self) -> None:
        """#3133: one package for every platform; a tag before it reads its own ``SUBDIRS``."""
        self.assertIn(f'run: python3 {EVIDENCE_SCRIPT} anaconda ', self.jobs['version_check'])
        script = (ROOT / EVIDENCE_SCRIPT).read_text(encoding='utf-8')
        self.assertIn("SUBDIRS = 'noarch'", script)


class TestGateExpressionsEvaluateCorrectly(WorkflowMixin, unittest.TestCase):
    """#962: the gates' ``if:`` conditions *evaluated* over a scenario table,
    rather than matched as text.

    :class:`TestEvidenceBasedGating` above asserts over the conditions'
    spelling, and the review rounds on #961 showed where that ends: mutation
    after mutation of one clause, successive strengthenings, and each
    strengthening defeated by a mutation the previous round had not thought
    of. The reason is structural rather than a matter of the assertions not
    being clever enough -- a gate's job is to produce an answer, and no amount
    of matching on the text that produces it is the same as checking the
    answer.

    So this walks the scenarios instead and checks what each condition
    actually decides. A mutation is then caught when it changes the truth
    table, whatever it looks like: ``&&``-to-``||``, ``== 'success'`` to
    ``!= 'failure'``, a ``contains(fromJSON(...))`` membership test, a
    ``true ||`` prefix outside the conjunction chain -- all of them land on
    the same rows. :class:`TestGateMutationsChangeTheTruthTable` below is
    where that claim is demonstrated rather than asserted.

    """

    #: ``(row name, context, whether github must run)``, for the one gate that
    #: is deliberately asymmetric: ``github``'s own artefact *is* the ``v*``
    #: tag ``PCAPKIT_TAG_EXISTS`` answers for, so unlike the jobs below it
    #: that output is the right question for it -- see
    #: ``test_github_still_gates_on_the_v_tag_it_creates``.
    #:
    #: Its condition calls no status-check function, so Actions additionally
    #: conjoins the default ``success()`` that this evaluator does not model
    #: (see the module docstring). These rows are therefore about the declared
    #: condition only: each says "``github`` runs *as far as its own ``if:``
    #: is concerned*", which is a necessary and not a sufficient condition for
    #: the job running.
    #:
    #: ``version_check published no outputs at all`` carries more weight than
    #: its name suggests. It holds every output at ``null`` while leaving
    #: ``version_check.result`` at ``success``, which makes it the one row here
    #: that tells ``== 'false'`` from ``!= 'true'`` -- the #967 hole the
    #: downstream tables close with a ``null`` row of their own. Both halves of
    #: it are load-bearing, and
    #: ``test_githubs_own_table_tells_equal_false_from_not_equal_true`` is what
    #: records that rather than leaving it to be rediscovered.
    GITHUB_ROWS = [
        ('a fresh version, not yet tagged', release_context(), True),
        ('the v* tag already exists',
         release_context(complete=('PCAPKIT_TAG_EXISTS',)), False),
        ('a v* tag push, not yet tagged', release_context(ref_name='v1.5.0'), True),
        ('a v* tag push and the tag already exists',
         release_context(ref_name='v1.5.0', complete=('PCAPKIT_TAG_EXISTS',)), True),
        ('version_check published no outputs at all',
         release_context(outputs_present=False), False),
        # #1748: the tag pushed at another commit between ``check_tag`` and
        # ``owner``, so the two disagree; and the same on a ``v*`` push.
        ('v1.5.0 tagged at another commit after check_tag read it',
         release_context(released_elsewhere='true'), False),
        ('a v* tag push of a version tagged at another commit',
         release_context(ref_name='v1.5.0', released_elsewhere='true'), True),
        # Owner ruling, 2026-10-30: unconditional, so it blocks a v* push too.
        ('a fresh version carrying a dev-release suffix',
         release_context(dev_release='true'), False),
        ('a v* tag push of a version carrying a dev-release suffix',
         release_context(ref_name='v1.5.0', dev_release='true'), False),
        ('PCAPKIT_DEV_RELEASE unset',
         release_context(unknown=('PCAPKIT_DEV_RELEASE',)), True),
    ]

    #: ``(row name, context, whether version_check must run)``. Its ``if:``
    #: is the workflow's outermost gate -- ``version_check`` runs ahead of
    #: ``unit-tests`` (#1052): a ``workflow_run`` trigger only proceeds when
    #: the Vendor Update run that triggered it concluded ``success``, and
    #: every other trigger proceeds -- #1634 -- unless it is the ``v*`` push
    #: the release App's token makes, whose run would rerun the gate and ask
    #: for a second approval. A person's push, and a ``workflow_run``
    #: whatever its actor, still run.
    VERSION_CHECK_ROWS = [
        ('a v* tag push', release_context(event_name='push'), True),
        ("a v* tag push by the release App's bot",
         release_context(event_name='push', actor_id=RELEASE_APP_BOT_ID), False),
        ('a v* tag push, no release App set up',
         release_context(event_name='push', release_app_bot_id=''), True),
        ("Vendor Update succeeded, the actor the release App's bot",
         release_context(actor_id=RELEASE_APP_BOT_ID), True),
        ("the App's bot, but Vendor Update found nothing to update",
         release_context(actor_id=RELEASE_APP_BOT_ID, workflow_run_conclusion='skipped'), False),
        ('Vendor Update succeeded', release_context(), True),
        ('Vendor Update found nothing to update',
         release_context(workflow_run_conclusion='skipped'), False),
        ('Vendor Update failed',
         release_context(workflow_run_conclusion='failure'), False),
        ('Vendor Update was cancelled',
         release_context(workflow_run_conclusion='cancelled'), False),
        # #1748: ``vendor_update``'s reading of the triggering run.
        ('Vendor Update succeeded without running vendor-update -- run 38650191283',
         release_context(vendor_updated='false'), False),
        ("Vendor Update's jobs could not be read",
         release_context(vendor_updated=NULL), True),
        ('a v* tag push, so vendor_update skipped',
         release_context(event_name='push', vendor_update='skipped', vendor_updated=NULL), True),
    ]

    #: ``(row name, context, whether version_check runs)``, through
    #: :func:`job_runs` rather than the ``if:`` alone. ``vendor_update`` skips
    #: on every ``push``, and an ``if:`` calling no status-check function
    #: inherits that skip (:func:`cascade_skipped_by`), so only the
    #: ``!cancelled()`` opening ``version_check``'s keeps a ``v*`` push
    #: releasing. ``VERSION_CHECK_ROWS`` cannot see that: ``!cancelled()`` is
    #: true on every one of its rows.
    VERSION_CHECK_CASCADE_ROWS = [
        ('a v* tag push, vendor_update skipped',
         release_context(event_name='push', ref_name='v1.5.0', vendor_update='skipped',
                         vendor_updated=NULL), True),
        ('Vendor Update skipped vendor-update, so updated=false',
         release_context(vendor_updated='false'), False),
        ("Vendor Update's jobs could not be read, so updated is unset",
         release_context(vendor_updated=NULL), True),
        # #2942: a develop push's Unit Tests run raises Vendor Update, whose
        # `vendor-update` skips on `head_branch`; Create Release sees only that.
        ("a develop push's Vendor Update, vendor-update skipped, so updated=false",
         release_context(vendor_updated='false'), False),
    ]

    #: ``(row name, context, whether the release test gate must run)``. #1052:
    #: the gate runs only when a release will -- on a ``v*`` ref, or when any
    #: target's own evidence is not ``'true'``. The ``null`` row is the
    #: deliberate ``!= 'true'``: evidence nobody set runs the gate.
    #: :class:`TestNothingPublishesWithoutTheGate` checks the stronger claim
    #: exhaustively; these rows are the readable spot checks.
    UNIT_TESTS_ROWS = [
        ('a v* tag push, everything already published',
         release_context(ref_name='v1.5.0', complete=tuple(GATE_EVIDENCE.values())), True),
        ('nothing published yet', release_context(), True),
        ('everything already published -- the 2026-10-05 case',
         release_context(complete=tuple(GATE_EVIDENCE.values())), False),
        ('only PyPI incomplete',
         release_context(complete=('PCAPKIT_TAG_EXISTS', 'PCAPKIT_CONDA_TAG_EXISTS',
                                   'PCAPKIT_CONDA_COMPLETE')), True),
        ('only the PyPI evidence unknown',
         release_context(complete=tuple(GATE_EVIDENCE.values()),
                         unknown=('PCAPKIT_PYPI_COMPLETE',)), True),
        ('version_check failed',
         release_context(version_check='failure'), False),
        ('version_check skipped, no outputs',
         release_context(version_check='skipped', outputs_present=False), False),
        # #1748: the version is tagged at another commit, its release unfinished.
        ('v1.5.0 tagged at another commit, Anaconda incomplete',
         release_context(released_elsewhere='true',
                         complete=('PCAPKIT_TAG_EXISTS', 'PCAPKIT_CONDA_TAG_EXISTS',
                                   'PCAPKIT_PYPI_COMPLETE')), False),
        ('a v* tag push of a version tagged at another commit',
         release_context(ref_name='v1.5.0', released_elsewhere='true'), True),
        ('whether the tag names another commit unknown',
         release_context(unknown=('PCAPKIT_RELEASED_ELSEWHERE',)), True),
        # Owner ruling, 2026-10-30: a dev version can never be published, by
        # any trigger, so the ~20-minute gate is wasted on it too -- the same
        # reasoning #1052 added this job's `if:` for in the first place.
        ('main is on a dev version, nothing published yet',
         release_context(dev_release='true'), False),
        ('a v* tag push of a dev version',
         release_context(ref_name='v1.6.0.dev2', dev_release='true'), False),
        ('whether main is on a dev version unknown',
         release_context(unknown=('PCAPKIT_DEV_RELEASE',)), True),
    ]

    def _assert_rows(self, job: 'str',
                     rows: 'list[tuple[str, dict[str, object], bool]]') -> None:
        condition = declared_if(self.jobs[job])
        for name, context, expected in rows:
            with self.subTest(job=job, scenario=name):
                self.assertEqual(
                    evaluate_condition(condition, context), expected,
                    f'`{job}`\'s `if:` ({condition!r}) decides the wrong thing for '
                    f'{name!r}: it should {"run" if expected else "skip"}',
                )

    def test_the_tables_are_not_empty(self) -> None:
        """A table that generated no rows would pass every test below it.

        The same failure mode as ``test_the_scan_found_the_jobs``, and worse
        here: :func:`gate_violations` reports disagreements, so no rows means
        no disagreements means a green result for any condition at all,
        including ``if: false``. Both polarities have to be present too -- a
        table whose every row expects a skip is satisfied by a gate that never
        runs, which is #888 rather than a fix for it.

        """
        # ``conda``'s eight more are ARTIFACT_PREDECESSORS' (#3133).
        for job, expected in (('tag', 28), ('pypi', 28), ('conda', 40)):
            with self.subTest(job=job):
                rows = gate_rows(job)
                self.assertEqual(
                    len(rows), expected,
                    f'the scenario table for `{job}` generated {len(rows)} rows, '
                    f'expected {expected}; if an axis was added or removed on '
                    f'purpose, this count needs revisiting alongside it',
                )
                outcomes = {row[2] for row in rows}
                self.assertEqual(outcomes, {True, False})

    def test_the_table_covers_every_declared_dependency(self) -> None:
        """The scenario table has to name the same predecessors the file does.

        :data:`PUBLISHING_PREDECESSORS` is hand-written, so a ``needs:`` added
        to one of these jobs would otherwise be absent from every row -- held
        at a running default and never varied, which is a gate the table
        silently stops checking. :data:`STRICT_PREDECESSORS` --
        ``version_check`` and ``unit-tests`` (#1052) -- are added back here
        because they are deliberately *not* in that mapping: they are held to
        the stricter ``== 'success'`` alone, with no ``|| 'skipped'``.

        """
        for job in ('tag', 'pypi', 'conda'):
            with self.subTest(job=job):
                self.assertEqual(
                    set(declared_needs(self.jobs[job])),
                    set(PUBLISHING_PREDECESSORS[job]) | set(ARTIFACT_PREDECESSORS.get(job, ()))
                    | set(STRICT_PREDECESSORS),
                    f'`{job}`\'s `needs:` and the scenario table disagree about its '
                    f'predecessors, so at least one of them is not being varied',
                )

    def test_each_downstream_gate_agrees_with_its_truth_table(self) -> None:
        """The headline assertion: ``tag``, ``pypi`` and ``conda`` decide
        correctly on every row of :func:`gate_rows`.

        Which includes, as the four rows #962 was opened for, that each one is
        false for every value of ``needs.version_check.result`` but
        ``success``.

        """
        for job in ('tag', 'pypi', 'conda'):
            with self.subTest(job=job):
                violations = gate_violations(declared_if(self.jobs[job]), job)
                self.assertEqual(
                    violations, [],
                    f'`{job}`\'s `if:` disagrees with the release gate on '
                    f'{len(violations)} scenario(s): ' + '; '.join(violations),
                )

    def test_github_runs_when_its_own_v_tag_is_missing(self) -> None:
        """``github``'s gate, whose evidence is the ``v*`` tag it creates itself."""
        self._assert_rows('github', self.GITHUB_ROWS)

    def test_version_check_requires_a_successful_vendor_update(self) -> None:
        """``version_check``'s gate, the outermost one in the file."""
        self._assert_rows('version_check', self.VERSION_CHECK_ROWS)

    def test_version_check_runs_past_a_vendor_update_that_skipped(self) -> None:
        """#1748: whether ``version_check`` *runs*, cascade included.

        Each row's ``vendor_update`` result is checked against that job's own
        ``if:`` first, so "it skips on a push" is read from the file rather
        than assumed.

        """
        for name, context, expected in self.VERSION_CHECK_CASCADE_ROWS:
            with self.subTest(scenario=name):
                needs = context['needs']
                assert isinstance(needs, dict)
                entry = needs['vendor_update']
                assert isinstance(entry, dict)
                self.assertEqual(job_runs(self.jobs, 'vendor_update', context),
                                 entry['result'] == 'success')
                self.assertEqual(
                    job_runs(self.jobs, 'version_check', context), expected,
                    f'`version_check` should {"run" if expected else "skip"} for {name!r}',
                )

    def test_dropping_version_checks_cancelled_guard_skips_a_v_tag_push(self) -> None:
        """The mutation the cascade rows exist for, applied and run.

        Without ``!cancelled()`` the ``if:`` calls no status-check function, so
        the implicit ``success()`` applies and the skipped ``vendor_update``
        skips ``version_check`` -- and every publisher after it -- on every
        ``v*`` push. Exactly the push row has to notice.

        """
        condition = declared_if(self.jobs['version_check'])
        mutant = condition.replace('!cancelled() && ', '', 1)
        self.assertNotEqual(mutant, condition)
        jobs = {**self.jobs, 'version_check': with_condition(self.jobs['version_check'], mutant)}
        disagreements = [name for name, context, expected in self.VERSION_CHECK_CASCADE_ROWS
                         if job_runs(jobs, 'version_check', context) != expected]
        self.assertEqual(disagreements, ['a v* tag push, vendor_update skipped'], mutant)

    def test_the_release_test_gate_runs_only_when_something_is_publishable(self) -> None:
        """``unit-tests``'s gate, #1052."""
        self._assert_rows('unit-tests', self.UNIT_TESTS_ROWS)

    def test_release_status_runs_unless_the_run_was_cancelled(self) -> None:
        """``!cancelled()`` on its own, which is the whole of that condition.

        ``test_it_runs_regardless_of_what_upstream_did`` below accepts either
        ``cancelled()`` or ``always()``, as the escape hatch it checks for; the
        workflow's own comment says ``!cancelled()`` was chosen over
        ``always()`` deliberately, so that cancelling a run cancels the report
        too rather than leaving it to describe a run it cannot fully see.
        These two rows are what pin that choice.

        """
        condition = declared_if(self.jobs['release_status'])
        self.assertTrue(evaluate_condition(condition, release_context()))
        self.assertFalse(evaluate_condition(condition, release_context(cancelled=True)))

    def test_every_declared_if_is_evaluable(self) -> None:
        """Nothing in the file may leave the subset :func:`parse_condition` implements.

        The evaluator is only as good as its coverage of the file, and a
        condition it cannot parse is a condition it is not checking. Failing
        here, with the offending text in the message, is what keeps that from
        being a silent gap -- and the fix is to extend the subset, not to
        exempt the job.

        """
        for name, block in sorted(self.jobs.items()):
            condition = declared_if(block)
            if not condition:
                continue
            with self.subTest(job=name):
                try:
                    evaluate_condition(condition, release_context())
                except UnsupportedExpression as error:
                    self.fail(f'`{name}`\'s `if:` is outside the evaluated subset: {error}')


class TestGateMutationsChangeTheTruthTable(WorkflowMixin, unittest.TestCase):
    """Every mutation, applied to a scratch copy of each real condition, with
    the layer that rejects it recorded.

    A test that passes against the current file says nothing about what it
    would catch. So each mutation below is actually applied and actually run,
    against both layers -- :func:`gate_violations` (the evaluator) and
    :func:`text_gate_violations` (the assertions
    :class:`TestEvidenceBasedGating` already makes) -- and the set of layers
    that rejected it is asserted exactly rather than "at least one did".

    Asserting the exact set is what makes the two layers' division of labour a
    recorded fact instead of a hope. Two rows carry the whole argument for
    keeping both:

    * **``true ||`` prefixed onto the whole expression** is rejected by the
      evaluator alone. It is #961's one knowingly-unclosed residual -- it
      leaves the compacted clause byte-identical, so no text assertion over
      the clause can see it -- and closing it is why #962 exists.
    * **Reversed operands** are rejected by the text layer alone, and *should*
      be: ``'success' == needs.version_check.result`` has exactly the same
      truth table, so the evaluator has nothing to say about it and saying
      something anyway would be wrong. It is a readability regression rather
      than a weakening. Had the text assertions been replaced instead of kept,
      nothing would notice it at all.

    """

    #: ``(name, substring, replacement, the layers that must reject it)``.
    #: ``<evidence>`` stands for the job's own evidence output, so one row
    #: covers every job. Substitution rather than a rewrite because the
    #: mutations have to be the *small* edits a review round produces -- a
    #: regenerated condition would differ in ways nobody would have typed.
    #:
    #: The mutations #962 names come first, then this module's own, covering
    #: the clauses the issue only points at -- the publishing predecessors'
    #: equality pair, the ``startsWith`` short-circuit, and reading somebody
    #: else's evidence. The ``!= 'true'`` row is #967's: it is rejected by
    #: exactly one scenario -- the ``null`` evidence row :func:`gate_rows`
    #: carries for it -- and by no text assertion. The rows after it are
    #: #1052's, for the release test gate conjunct, and the last rows are
    #: #1748's, for its released-elsewhere conjunct.
    MUTATIONS = [
        ('the && before the version_check clause becomes ||',
         "!cancelled() && needs.version_check.result",
         "!cancelled() || needs.version_check.result",
         ('evaluator', 'text')),
        ('the && after the version_check clause becomes ||',
         "needs.version_check.result == 'success' &&",
         "needs.version_check.result == 'success' ||",
         ('evaluator', 'text')),
        ("== 'success' becomes != 'failure'",
         "needs.version_check.result == 'success'",
         "needs.version_check.result != 'failure'",
         ('evaluator', 'text')),
        ("== 'success' also admits 'skipped', unparenthesised",
         "needs.version_check.result == 'success'",
         "needs.version_check.result == 'success' || needs.version_check.result == 'skipped'",
         ('evaluator', 'text')),
        ("== 'success' also admits 'skipped', parenthesised",
         "needs.version_check.result == 'success'",
         "(needs.version_check.result == 'success' || needs.version_check.result == 'skipped')",
         ('evaluator', 'text')),
        ('the comparison operands are reversed',
         "needs.version_check.result == 'success'",
         "'success' == needs.version_check.result",
         ('text',)),
        ("contains(fromJSON(...)) admits 'skipped'",
         "needs.version_check.result == 'success'",
         'contains(fromJSON(\'["success","skipped"]\'), needs.version_check.result)',
         ('evaluator', 'text')),
        ('the whole expression is prefixed with true ||',
         '${{ ', '${{ true || ',
         ('evaluator',)),
        ('the version_check conjunct is dropped entirely',
         "needs.version_check.result == 'success' && ", '',
         ('evaluator', 'text')),
        ('!cancelled() becomes always()',
         '!cancelled()', 'always()',
         ('evaluator',)),
        ("the publishing predecessor's equality pair becomes != 'failure'",
         "(needs.github.result == 'success' || needs.github.result == 'skipped')",
         "needs.github.result != 'failure'",
         ('evaluator', 'text')),
        ('a legitimately skipped publishing predecessor is no longer accepted',
         " || needs.github.result == 'skipped'", '',
         ('evaluator', 'text')),
        ("startsWith's prefix is emptied, so every ref matches",
         "startsWith(github.ref_name, 'v')", "startsWith(github.ref_name, '')",
         ('evaluator',)),
        ("the gate reads github's v* tag as its evidence again",
         '<evidence>', 'PCAPKIT_TAG_EXISTS',
         ('evaluator', 'text')),
        ("the evidence check becomes != 'true', so unknown evidence publishes",
         "<evidence> == 'false'", "<evidence> != 'true'",
         ('evaluator',)),
        ('the release test gate conjunct is dropped entirely',
         "needs.unit-tests.result == 'success' && ", '',
         ('evaluator', 'text')),
        ("the release test gate's == 'success' becomes != 'failure'",
         "needs.unit-tests.result == 'success'",
         "needs.unit-tests.result != 'failure'",
         ('evaluator', 'text')),
        ("the release test gate's == 'success' also admits 'skipped'",
         "needs.unit-tests.result == 'success'",
         "(needs.unit-tests.result == 'success' || needs.unit-tests.result == 'skipped')",
         ('evaluator', 'text')),
        # #1748's clause, which only the evaluator reads.
        ('the released-elsewhere conjunct is dropped entirely',
         "(startsWith(github.ref_name, 'v') || needs.version_check.outputs.PCAPKIT_RELEASED_ELSEWHERE "
         "!= 'true') && ", '',
         ('evaluator',)),
        ('the released-elsewhere conjunct loses its v* exemption',
         "startsWith(github.ref_name, 'v') || needs.version_check.outputs.PCAPKIT_RELEASED_ELSEWHERE",
         'needs.version_check.outputs.PCAPKIT_RELEASED_ELSEWHERE',
         ('evaluator',)),
        ("the released-elsewhere check becomes == 'false', so an unset output skips",
         "PCAPKIT_RELEASED_ELSEWHERE != 'true'", "PCAPKIT_RELEASED_ELSEWHERE == 'false'",
         ('evaluator',)),
        # Owner ruling, 2026-10-30. The evaluator alone: text_gate_violations
        # mirrors only the #888 evidence-and-predecessor assertions this
        # module already made before this clause existed, and extending it
        # is not required for the clause to be checked -- gate_rows carries
        # the rows that catch this, and test_all_four_publishers_gate_on_dev_release
        # (TestEvidenceBasedGating) is the text-layer assertion for it, run
        # directly against the real file rather than through this mirror.
        ('the dev-release conjunct is dropped entirely',
         "needs.version_check.outputs.PCAPKIT_DEV_RELEASE != 'true' && ", '',
         ('evaluator',)),
    ]

    def _mutate(self, condition: 'str', job: 'str', old: 'str', new: 'str') -> 'str':
        """``condition`` with ``old`` replaced by ``new``, and ``<evidence>`` resolved."""
        evidence = GATE_EVIDENCE[job]
        return condition.replace(old.replace('<evidence>', evidence),
                                 new.replace('<evidence>', evidence))

    def test_the_real_conditions_violate_neither_layer(self) -> None:
        """Both layers have to be clean on the file as it stands.

        Otherwise every row below reads as "caught" for the wrong reason, and
        this is also what keeps :func:`text_gate_violations` from drifting
        away from the assertions in :class:`TestEvidenceBasedGating` it
        mirrors: if the two ever disagree about the real file, one of them
        fails here.

        """
        for job in ('tag', 'pypi', 'conda'):
            with self.subTest(job=job):
                condition = declared_if(self.jobs[job])
                self.assertEqual(gate_violations(condition, job), [])
                self.assertEqual(text_gate_violations(condition, job), [])

    def test_every_mutation_actually_changes_the_condition(self) -> None:
        """A mutation whose substring is not in the file mutates nothing.

        And a no-op mutation is reported as caught by no layer, which reads
        identically to a mutation that defeats both. So the substring has to
        be checked for presence explicitly -- this is the assertion that
        stops the table below rotting quietly as the conditions are reworded.

        """
        for job in ('tag', 'pypi', 'conda'):
            condition = declared_if(self.jobs[job])
            for name, old, new, _ in self.MUTATIONS:
                with self.subTest(job=job, mutation=name):
                    mutant = self._mutate(condition, job, old, new)
                    self.assertIn(old.replace('<evidence>', GATE_EVIDENCE[job]), condition)
                    self.assertNotEqual(mutant, condition)

    def test_each_mutation_is_rejected_by_exactly_the_layers_it_should_be(self) -> None:
        for job in ('tag', 'pypi', 'conda'):
            condition = declared_if(self.jobs[job])
            for name, old, new, expected in self.MUTATIONS:
                with self.subTest(job=job, mutation=name):
                    mutant = self._mutate(condition, job, old, new)
                    rejected = []
                    if gate_violations(mutant, job):
                        rejected.append('evaluator')
                    if text_gate_violations(mutant, job):
                        rejected.append('text')
                    self.assertEqual(
                        tuple(rejected), tuple(expected),
                        f'mutating `{job}` so that {name} is rejected by '
                        f'{rejected or "no layer at all"}, expected {list(expected)}: '
                        f'{mutant!r}',
                    )

    def test_no_mutation_survives_both_layers(self) -> None:
        """Stated as the property that actually matters, separately from the
        bookkeeping above.

        ``test_each_mutation_is_rejected_by_exactly_the_layers_it_should_be``
        is precise and therefore brittle -- a future row's expectation could
        be edited to match whatever the code does, which is how a mutation
        table stops meaning anything. This one cannot be satisfied that way:
        every mutation has to be caught by *something*.

        """
        for job in ('tag', 'pypi', 'conda'):
            condition = declared_if(self.jobs[job])
            for name, old, new, _ in self.MUTATIONS:
                with self.subTest(job=job, mutation=name):
                    mutant = self._mutate(condition, job, old, new)
                    self.assertTrue(
                        gate_violations(mutant, job) or text_gate_violations(mutant, job),
                        f'mutating `{job}` so that {name} is caught by neither layer: '
                        f'{mutant!r}',
                    )

    def test_githubs_own_table_tells_equal_false_from_not_equal_true(self) -> None:
        """#967 for ``github``, which the table above cannot reach.

        Both layers are downstream-only -- :func:`gate_rows` keys on
        :data:`PUBLISHING_PREDECESSORS`, which has no ``github`` entry, and
        :func:`text_gate_violations` says in its own docstring why ``github``
        is not another case of the assertions it mirrors. So the same question
        has to be asked of ``github``'s own table separately, and the answer
        measured rather than assumed: the hole #967 is about is *not* in this
        one.
        ``TestGateExpressionsEvaluateCorrectly.GITHUB_ROWS`` already
        discriminates, via ``version_check published no outputs at all`` --
        which holds every output at ``null`` while leaving
        ``version_check.result`` at ``success``, so this gate's evidence clause
        alone decides the row.

        That is a property of that row rather than of the gate, which is why it
        is pinned here: a row rewritten to fail ``version_check`` as well, or
        dropped as redundant, would take the discrimination with it and nothing
        else in this module would notice. The assertion is about the *declared*
        condition, per the framing on ``GITHUB_ROWS``: the mutation turns a row
        that definitely skips into one whose ``if:`` no longer says so, and
        whether the job then runs is the implicit ``success()``'s business.

        """
        condition = declared_if(self.jobs['github'])
        evidence = GATE_EVIDENCE['github']
        mutant = condition.replace(f"{evidence} == 'false'", f"{evidence} != 'true'")
        self.assertNotEqual(mutant, condition)

        rows = TestGateExpressionsEvaluateCorrectly.GITHUB_ROWS
        disagreements = [name for name, context, expected in rows
                         if evaluate_condition(mutant, context) != expected]
        self.assertTrue(
            disagreements,
            f'no row of `GITHUB_ROWS` tells `{evidence} == \'false\'` from '
            f'`{evidence} != \'true\'`, so `github`\'s gate could be weakened into '
            f'one that runs on evidence nothing established without this table '
            f'noticing: {mutant!r}',
        )


class TestTheExpressionEvaluator(unittest.TestCase):
    """The evaluator against hand-written expressions, not against the workflow.

    #962 settled that the text assertions stay partly because an evaluator bug
    would otherwise leave the gates unpinned while the suite reported green.
    This class is the other half of that answer: the semantics the gate tables
    above depend on, each pinned where a mistake in it is a failure here
    rather than a quietly wrong row there. Like
    :class:`TestScannerRecognisesTheDefect`, it reads fixtures rather than the
    repository, so it keeps meaning the same thing after the file moves on.

    """

    def evaluate(self, condition: 'str', **overrides: 'object') -> 'bool':
        return evaluate_condition(condition, release_context(**overrides))  # type: ignore[arg-type]

    def test_and_binds_tighter_than_or(self) -> None:
        """The precedence the ``&&``-to-``||`` mutations turn on.

        If ``||`` bound tighter, ``false || true && false`` would be true, and
        every row that catches a ``&&``-to-``||`` slip would be catching it by
        accident.

        """
        self.assertFalse(self.evaluate('${{ false || true && false }}'))
        self.assertTrue(self.evaluate('${{ false && false || true }}'))
        self.assertTrue(self.evaluate('${{ true || false && false }}'))
        self.assertTrue(self.evaluate('${{ (false || true) && true }}'))

    def test_not_binds_tighter_than_equality(self) -> 'None':
        """``(!x) == 'failure'`` is false where ``!(x == 'failure')`` would be true."""
        self.assertFalse(self.evaluate("${{ !needs.version_check.result == 'failure' }}"))

    def test_or_short_circuits_without_evaluating_its_right_operand(self) -> None:
        """Which is exactly what a ``true ||`` prefix does to a whole gate.

        The right operand here would raise if it were evaluated, since
        ``steps`` is a context no scenario models -- so this passing is proof
        that it was not.

        """
        self.assertTrue(self.evaluate("${{ true || steps.nope.outputs.x == 'y' }}"))
        with self.assertRaises(UnsupportedExpression):
            self.evaluate("${{ false || steps.nope.outputs.x == 'y' }}")

    def test_or_returns_an_operand_rather_than_a_boolean(self) -> 'None':
        self.assertTrue(self.evaluate("${{ (needs.nope.result || 'x') == 'x' }}"))

    def test_an_empty_string_is_false(self) -> 'None':
        self.assertFalse(self.evaluate("${{ '' }}"))

    def test_null_compares_as_zero(self) -> 'None':
        self.assertTrue(self.evaluate('${{ needs.nope.result == 0 }}'))

    def test_a_bare_expression_is_accepted_as_well_as_an_interpolated_one(self) -> None:
        """Actions accepts both for ``if:``; this workflow only uses the second."""
        self.assertTrue(self.evaluate("needs.version_check.result == 'success'"))
        self.assertTrue(self.evaluate("${{ needs.version_check.result == 'success' }}"))

    def test_string_comparison_ignores_case(self) -> None:
        """Documented Actions behaviour, and the reason the evaluator cannot
        be relied on to catch a mutation that only changes case -- which is
        why it is not claimed to.

        """
        self.assertTrue(self.evaluate("${{ 'SUCCESS' == 'success' }}"))
        self.assertTrue(self.evaluate("${{ startsWith('V1.5.0', 'v') }}"))
        self.assertTrue(self.evaluate("${{ startsWith('v1.5.0', 'V') }}"))

    def test_a_string_never_equals_a_boolean(self) -> None:
        """``'true' == true`` is false in Actions: mixed types are cast to a
        number, and a non-numeric string casts to ``NaN``.

        Worth pinning because the evidence outputs are the *strings*
        ``'true'`` and ``'false'``, so a mutation comparing one to a boolean
        literal is a plausible edit whose answer is not the obvious one.

        """
        self.assertFalse(self.evaluate("${{ 'true' == true }}"))
        self.assertFalse(self.evaluate("${{ 'false' == false }}"))
        self.assertTrue(self.evaluate("${{ 'false' == 'false' }}"))

    def test_an_unset_property_is_null_and_equals_nothing_useful(self) -> None:
        """A skipped ``version_check`` publishes no outputs at all, and the
        gates below it must not read that as "evidence says incomplete".

        """
        condition = "${{ needs.version_check.outputs.PCAPKIT_PYPI_COMPLETE == 'false' }}"
        self.assertTrue(self.evaluate(condition))
        self.assertFalse(self.evaluate(condition, outputs_present=False))
        self.assertFalse(self.evaluate("${{ needs.nope.result == 'success' }}"))

    def test_an_unknown_context_root_raises_rather_than_answering_null(self) -> None:
        """An unset property is ``null``; an unmodelled *context* is a gap.

        Answering ``null`` for ``steps.*`` or ``env.*`` would let a scenario
        row be decided by something the row never described, which is the
        quiet failure this whole module is about.

        """
        for condition in ("${{ steps.check_tag.outputs.exists == 'true' }}",
                          "${{ env.PCAPKIT_VERSION == '1.5.0' }}"):
            with self.subTest(condition=condition):
                with self.assertRaises(UnsupportedExpression):
                    self.evaluate(condition)
        with self.assertRaises(UnsupportedExpression):
            evaluate_condition('steps.x.outcome', {'matrix': {}})

    def test_contains_over_a_fromjson_array_is_a_membership_test(self) -> None:
        """Neither function appears in the workflow. Both are implemented so
        that the mutation spelling the gate as a membership test is
        *evaluated* -- a parse error there would look like a caught mutation
        while proving nothing about the truth table.

        """
        condition = ('${{ contains(fromJSON(\'["success","skipped"]\'), '
                     'needs.version_check.result) }}')
        self.assertTrue(self.evaluate(condition, version_check='skipped'))
        self.assertFalse(self.evaluate(condition, version_check='failure'))
        self.assertFalse(self.evaluate('${{ contains(fromJSON(\'["success"]\'), \'succ\') }}'))
        self.assertTrue(self.evaluate("${{ contains('conda-1.5.0+0', 'conda-') }}"))

    def test_case_returns_its_default_when_no_predicate_holds(self) -> None:
        """Compared with a non-empty default: ``null``, as a dropped default would read, equals ``''``."""
        self.assertTrue(evaluate_condition("${{ case(a.d == 'x', 'yes', 'no') == 'no' }}", {'a': {}}))

    def test_null_true_and_an_array_compare_as_actions_does(self) -> None:
        """``null`` compares as ``0`` either side and reads as ``''``, ``true`` compares as ``1``, an array as no
        number, ``startsWith`` reads only the start, ``case`` can return ``''``, and ``${{true}}`` needs no spaces."""
        for condition, expected in (("${{ contains(null, 'l') }}", False), ("${{ contains('', null) }}", True),
                                    ('${{ 0 == a.d }}', True),
                                    ('${{ true == true }}', True), ('${{ true == 1 }}', True),
                                    ('${{ 1 == true }}', True), ("${{ fromJSON('[1]') == 1 }}", False),
                                    ("${{ startsWith('a-v1', 'v') }}", False), ('${{true}}', True),
                                    ("${{ case(false, 'a', true, '', 'c') == '' }}", True)):
            with self.subTest(condition=condition):
                self.assertIs(evaluate_condition(condition, {'a': {}}), expected)

    def test_always_is_true_and_cancelled_comes_from_the_scenario(self) -> None:
        self.assertTrue(self.evaluate('${{ always() }}'))
        self.assertTrue(self.evaluate('${{ always() }}', cancelled=True))
        self.assertFalse(self.evaluate('${{ !cancelled() }}', cancelled=True))

    def test_a_status_function_no_scenario_models_raises(self) -> None:
        """``success()`` and ``failure()`` are parsed and not answered, nor is
        ``cancelled()`` in a context that leaves it out.

        No gate in this workflow calls the first two, and a fabricated answer
        would decide a scenario row that nothing had modelled. Raising says so;
        the fix would be to give :func:`release_context` a knob for it.

        """
        with self.assertRaises(UnsupportedExpression):
            self.evaluate('${{ success() }}')
        for condition in ('${{ cancelled() }}', '${{ failure() }}'):
            with self.subTest(condition=condition), self.assertRaises(UnsupportedExpression):
                evaluate_condition(condition, {})

    def test_a_doubled_quote_inside_a_literal_is_one_literal(self) -> None:
        self.assertTrue(self.evaluate("${{ 'it''s' == 'IT''S' }}"))

    def test_an_integer_literal_is_a_number(self) -> None:
        """What ``&& N || M`` returns, as a step's ``timeout-minutes`` reads it (#1660)."""
        self.assertEqual(evaluate_expression('${{ true && 25 || 360 }}', {}), 25)
        self.assertEqual(evaluate_expression('${{ false && 25 || 360 }}', {}), 360)
        self.assertFalse(self.evaluate('${{ 0 }}'))
        self.assertTrue(self.evaluate("${{ 25 == '25' }}"))

    def test_syntax_outside_the_subset_raises_rather_than_guessing(self) -> None:
        """Each of these is a real Actions expression this module does not
        implement, and each has to fail loudly rather than be approximated.

        """
        for condition in ('${{ 1 > 2 }}',                       # no ordering operators
                          '${{ 1.5 }}',                         # an integer is the only number
                          '${{ -1 }}',
                          "${{ join(needs.*.result, ',') }}",   # no `*` and no `join`
                          '${{ toJSON(needs) }}',               # not in the subset
                          '${{ needs.version_check.result == }}',
                          '${{ startsWith(github.ref_name) }}',  # wrong arity
                          "${{ case(true, 'a', false, 'b') }}",  # no default
                          "${{ 'a' }} && ${{ 'b' }}"):          # a template, not an expression
            with self.subTest(condition=condition):
                with self.assertRaises(UnsupportedExpression):
                    self.evaluate(condition)


class TestMarkersStillMatch(WorkflowMixin, unittest.TestCase):
    """:data:`PUBLISHING_MARKERS` has to keep matching the file it describes."""

    def test_each_marker_matches_at_least_one_job(self) -> None:
        """A marker that matches nothing is a rule that has stopped being checked.

        This is the failure mode of the test above: bump ``action-gh-release`` to a
        fork under another name, or replace the ``git push`` with an action, and
        ``test_every_publishing_job_declares_an_environment`` keeps passing while
        checking less. Better to fail here, where the message says which marker
        went stale.

        """
        bodies = {name: strip_comments(block) for name, block in self.jobs.items()}
        unmatched = [marker for marker in PUBLISHING_MARKERS
                     if not any(marker in body for body in bodies.values())]
        self.assertEqual(
            unmatched, [],
            'these publishing markers no longer match any job, so they are '
            f'checking nothing: {unmatched}',
        )

    def test_the_test_gate_is_not_mistaken_for_a_publisher(self) -> None:
        """``unit-tests``, ``version_check`` and ``release_status`` have no
        outward effect.

        ``unit-tests`` could not carry an ``environment:`` even if it wanted one --
        a job that calls a reusable workflow may not declare one -- so a marker
        broad enough to match it would make the rule unsatisfiable.
        ``release_status`` (#888) only reads the ``needs:`` context and prints
        ``::notice``/``::warning``/``::error`` annotations; it touches neither
        the repository nor either package index.

        """
        for name in ('unit-tests', 'version_check', 'release_status'):
            with self.subTest(job=name):
                self.assertEqual(publishing_reasons(self.jobs[name]), [])


#: ``release_status``'s step, and the script it runs (#1967).
RELEASE_STATUS_STEP = 'Report why this run did or did not release anything'
RELEASE_STATUS_SCRIPT = 'util/release_status.py'


class TestReleaseStatusReportsHonestly(WorkflowMixin, unittest.TestCase):
    """#888's other job: a run that released nothing must say why, in one
    place, regardless of which upstream job or gate made it release nothing.

    """

    def test_it_depends_directly_on_every_other_job(self) -> None:
        """Not a closure -- a *direct* ``needs:`` on each one.

        ``needs.<job>.result`` and ``needs.<job>.outputs`` are only readable
        for jobs actually named in this job's own ``needs:``; a transitive
        dependency (the shortcut :class:`TestGatedJobsDependOnGithub` allows
        for the gated jobs) would leave this one unable to see, say,
        ``pypi``'s result at all.

        """
        self.assertEqual(
            declared_needs(self.jobs['release_status']),
            ['vendor_update', 'unit-tests', 'version_check', 'github', 'tag', 'pypi', 'pypi-ktlo', 'conda-build',
             'conda-test', 'conda-test-ktlo', 'conda'],
        )

    def test_it_runs_regardless_of_what_upstream_did(self) -> None:
        """``unit-tests`` and ``version_check`` can each skip before any
        evidence output exists at all, so this job cannot condition on their
        outputs the way the gated jobs do -- it has to bypass the default
        status check outright.

        """
        condition = declared_if(self.jobs['release_status'])
        self.assertTrue(
            'cancelled()' in condition or 'always()' in condition,
            f'`release_status`\'s `if:` ({condition!r}) would otherwise skip '
            f'the moment anything it depends on skips, which is precisely the '
            f'situation it exists to report on',
        )

    def test_the_conda_target_reads_its_build_and_install_matrix(self) -> None:
        """#3133, #3689: each of ``conda``'s jobs reaches the step as it ended, not folded into one.

        A value derived from them hid 1.11.1's ``conda-test``, neither ``failure``
        nor ``cancelled``, behind ``conda``'s skip; the script reads each instead.

        """
        step = step_block(self.jobs['release_status'], RELEASE_STATUS_STEP)
        env = step_mapping(step, 'env')
        names = {'PCAPKIT_CONDA_BUILD_JOB': 'conda-build', 'PCAPKIT_CONDA_TEST_JOB': 'conda-test',
                 'PCAPKIT_CONDA_KTLO_JOB': 'conda-test-ktlo', 'PCAPKIT_CONDA_JOB': 'conda'}
        for results in itertools.product(JOB_RESULTS, repeat=len(names)):
            context = {'needs': {job: {'result': result} for job, result in zip(names.values(), results)}}
            with self.subTest(**dict(zip(names.values(), results))):
                self.assertEqual([evaluate_expression(env[name], context) for name in names], list(results))

    def test_the_pypi_target_reads_its_ktlo_legs_apart(self) -> None:
        """#3691: ``pypi``'s result is its supported legs', and the KTLO legs' job and outputs reach the step apart."""
        step = step_block(self.jobs['release_status'], RELEASE_STATUS_STEP)
        env = step_mapping(step, 'env')
        names = {'PCAPKIT_PYPI_JOB': 'pypi', 'PCAPKIT_PYPI_KTLO_JOB': 'pypi-ktlo'}
        for results in itertools.product(JOB_RESULTS, repeat=len(names)):
            context = {'needs': {job: {'result': result} for job, result in zip(names.values(), results)}}
            with self.subTest(**dict(zip(names.values(), results))):
                self.assertEqual([evaluate_expression(env[name], context) for name in names], list(results))
        legs = {name: value for name, value in env.items() if name.startswith('PCAPKIT_PYPI_KTLO_')
                and name != 'PCAPKIT_PYPI_KTLO_JOB'}
        self.assertTrue(legs)
        for name, value in legs.items():
            with self.subTest(env=name):
                key = 'ktlo_' + name[len('PCAPKIT_PYPI_KTLO_'):].lower()
                self.assertEqual(value, f'${{{{ needs.pypi-ktlo.outputs.{key} }}}}')

    def test_it_has_no_outward_effect(self) -> None:
        self.assertIsNone(declared_environment(self.jobs['release_status']))
        self.assertEqual(publishing_reasons(self.jobs['release_status']), [])

    def test_the_888_shape_is_reported_as_a_real_failure(self) -> None:
        """The one case this job must never let pass as green: the tag exists,
        the release is not fully out, and yet nothing ran to finish it. With
        the evidence-based guards in place this should be unreachable, but if
        it is ever reached it must fail loudly, not print a warning and exit 0
        the way every other branch does.

        """
        # #1967: the step runs util/release_status.py, whose one exit 1 is this.
        script = (ROOT / RELEASE_STATUS_SCRIPT).read_text(encoding='utf-8')
        self.assertIn(f'run: python3 {RELEASE_STATUS_SCRIPT}', self.jobs['release_status'])
        self.assertIn("say('error', 'Stranded partial release (#888)',", script)
        after = script.split("say('error', 'Stranded partial release (#888)',")[1].split('\ndef ')[0]
        self.assertEqual(after.count('return 1'), 1)

    def test_routine_skips_are_quiet(self) -> None:
        """The steady state -- nothing to release, or a release that just
        completed -- must not read as a problem.

        """
        script = (ROOT / RELEASE_STATUS_SCRIPT).read_text(encoding='utf-8')
        self.assertIn("say('notice', 'Nothing to release',", script)
        self.assertIn("say('notice', 'Release complete',", script)


class TestReleaseStatusScriptExecutesCorrectly(WorkflowMixin, unittest.TestCase):
    """Actually runs ``release_status``'s script, rather than only grepping it,
    over a table of the shapes a real run can take: the step's ``python3
    util/release_status.py`` (#1967), on this interpreter.

    A script demanding the same outcome (every release job ``skipped``, or
    every one ``success``) before treating a run as complete reads a self-heal
    -- ``github``/``tag`` skipping because their artefacts already exist,
    ``pypi``/``conda`` running and succeeding because theirs did not -- as the
    #888 shape itself, erroring on the run that just fixed it, as #905's
    cross-review of #888 found. A string assertion over the YAML executes
    nothing, so it cannot catch that.

    """

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        step = step_block(cls.jobs['release_status'], RELEASE_STATUS_STEP)  # type: ignore[attr-defined]
        run = re.search(r'^\s*run: python3 (util/\w+\.py)\s*$', step, re.M)
        assert run is not None, step
        cls.command = [sys.executable, '-B', str(ROOT / run.group(1))]

    def _run(self, overrides: 'dict[str, str]') -> 'subprocess.CompletedProcess[str]':
        env = {
            'PCAPKIT_EVENT_NAME': 'workflow_run',
            'PCAPKIT_WORKFLOW_RUN_CONCLUSION': 'success',
            'PCAPKIT_ACTOR_ID': HUMAN_ACTOR_ID,
            'PCAPKIT_RELEASE_APP_BOT_ID': RELEASE_APP_BOT_ID,
            'PCAPKIT_UNIT_TESTS': 'success',
            'PCAPKIT_VERSION_CHECK': 'success',
            'PCAPKIT_GITHUB_JOB': 'success',
            'PCAPKIT_TAG_JOB': 'success',
            'PCAPKIT_PYPI_JOB': 'success',
            'PCAPKIT_PYPI_KTLO_JOB': 'success',
            'PCAPKIT_CONDA_BUILD_JOB': 'success',
            'PCAPKIT_CONDA_TEST_JOB': 'success',
            'PCAPKIT_CONDA_KTLO_JOB': 'success',
            'PCAPKIT_CONDA_JOB': 'success',
            'PCAPKIT_VERSION': '1.5.0',
            'PCAPKIT_TAG_EXISTS': 'false',
            'PCAPKIT_CONDA_TAG_EXISTS': 'false',
            'PCAPKIT_PYPI_COMPLETE': 'false',
            'PCAPKIT_CONDA_COMPLETE': 'false',
            # #1748: the tag on this run's commit, and a Vendor Update that ran.
            'PCAPKIT_VENDOR_UPDATED': 'true',
            'PCAPKIT_RUN_SHA': RUN_COMMIT,
            'PCAPKIT_RELEASED_AT': RUN_COMMIT,
            'PCAPKIT_RELEASED_ELSEWHERE': 'false',
            'PCAPKIT_DEV_RELEASE': 'false',
        }
        env.update(overrides)
        return subprocess.run(  # type: ignore[return-value]
            self.command,  # type: ignore[attr-defined]
            env=env, capture_output=True, text=True, timeout=scale_timeout(10),
        )

    #: ``(scenario name, env overrides, expected title substring, expected exit code)``.
    #: The self-heal row is the one a same-outcome check gets wrong: mixed results, all
    #: reconciled against their own evidence.
    VECTORS = [
        (
            'vendor_update_had_nothing_to_do',
            {'PCAPKIT_VERSION_CHECK': 'skipped', 'PCAPKIT_UNIT_TESTS': 'skipped',
             'PCAPKIT_WORKFLOW_RUN_CONCLUSION': 'skipped'},
            '::notice title=Nothing to release',
            0,
        ),
        (
            'vendor_update_itself_broke',
            {'PCAPKIT_VERSION_CHECK': 'skipped', 'PCAPKIT_UNIT_TESTS': 'skipped',
             'PCAPKIT_WORKFLOW_RUN_CONCLUSION': 'failure'},
            '::warning title=Release skipped',
            0,
        ),
        (
            # #1634: the tag the release App's token made starts a push run
            # that version_check skips by design, which is routine.
            'release_app_pushed_the_tag',
            {'PCAPKIT_VERSION_CHECK': 'skipped', 'PCAPKIT_UNIT_TESTS': 'skipped',
             'PCAPKIT_EVENT_NAME': 'push', 'PCAPKIT_WORKFLOW_RUN_CONCLUSION': '',
             'PCAPKIT_ACTOR_ID': RELEASE_APP_BOT_ID},
            '::notice title=Nothing to release',
            0,
        ),
        (
            # A person's push that version_check skipped is still unexpected.
            'a_persons_tag_push_was_skipped',
            {'PCAPKIT_VERSION_CHECK': 'skipped', 'PCAPKIT_UNIT_TESTS': 'skipped',
             'PCAPKIT_EVENT_NAME': 'push', 'PCAPKIT_WORKFLOW_RUN_CONCLUSION': ''},
            '::warning title=Release skipped for an unexpected reason',
            0,
        ),
        (
            # With no App set up, an empty actor id matches nothing.
            'no_release_app_and_no_actor',
            {'PCAPKIT_VERSION_CHECK': 'skipped', 'PCAPKIT_UNIT_TESTS': 'skipped',
             'PCAPKIT_EVENT_NAME': 'push', 'PCAPKIT_WORKFLOW_RUN_CONCLUSION': '',
             'PCAPKIT_ACTOR_ID': '', 'PCAPKIT_RELEASE_APP_BOT_ID': ''},
            '::warning title=Release skipped for an unexpected reason',
            0,
        ),
        (
            'version_check_failed',
            {
                'PCAPKIT_VERSION_CHECK': 'failure', 'PCAPKIT_UNIT_TESTS': 'skipped',
                'PCAPKIT_GITHUB_JOB': 'skipped', 'PCAPKIT_TAG_JOB': 'skipped',
                'PCAPKIT_PYPI_JOB': 'skipped', 'PCAPKIT_CONDA_JOB': 'skipped',
            },
            '::warning title=Release blocked before it could start',
            0,
        ),
        (
            # #1052: the gate runs after version_check, so its failure
            # is reported with the evidence already in hand.
            'release_test_gate_failed',
            {
                'PCAPKIT_UNIT_TESTS': 'failure',
                'PCAPKIT_GITHUB_JOB': 'skipped', 'PCAPKIT_TAG_JOB': 'skipped',
                'PCAPKIT_PYPI_JOB': 'skipped', 'PCAPKIT_CONDA_JOB': 'skipped',
            },
            '::warning title=Release blocked by the test gate',
            0,
        ),
        (
            # #1052: the 2026-10-05 shape -- a successful Vendor Update with
            # nothing publishable. The gate skips, and that is quiet.
            'release_test_gate_skipped_nothing_publishable',
            {
                'PCAPKIT_UNIT_TESTS': 'skipped',
                'PCAPKIT_GITHUB_JOB': 'skipped', 'PCAPKIT_TAG_JOB': 'skipped',
                'PCAPKIT_PYPI_JOB': 'skipped', 'PCAPKIT_CONDA_JOB': 'skipped',
                'PCAPKIT_TAG_EXISTS': 'true', 'PCAPKIT_CONDA_TAG_EXISTS': 'true',
                'PCAPKIT_PYPI_COMPLETE': 'true', 'PCAPKIT_CONDA_COMPLETE': 'true',
            },
            '::notice title=Nothing to release',
            0,
        ),
        (
            # #1052: a gate predicate that drifted and skipped with PyPI still
            # incomplete. Every publisher skips behind it, and it must be loud.
            'release_test_gate_skipped_with_work_outstanding',
            {
                'PCAPKIT_UNIT_TESTS': 'skipped',
                'PCAPKIT_GITHUB_JOB': 'skipped', 'PCAPKIT_TAG_JOB': 'skipped',
                'PCAPKIT_PYPI_JOB': 'skipped', 'PCAPKIT_CONDA_JOB': 'skipped',
                'PCAPKIT_TAG_EXISTS': 'true', 'PCAPKIT_CONDA_TAG_EXISTS': 'true',
                'PCAPKIT_CONDA_COMPLETE': 'true',
            },
            '::error title=Stranded partial release (#888)',
            1,
        ),
        (
            'steady_state_already_fully_released',
            {
                'PCAPKIT_GITHUB_JOB': 'skipped', 'PCAPKIT_TAG_JOB': 'skipped',
                'PCAPKIT_PYPI_JOB': 'skipped', 'PCAPKIT_CONDA_JOB': 'skipped',
                'PCAPKIT_TAG_EXISTS': 'true', 'PCAPKIT_CONDA_TAG_EXISTS': 'true',
                'PCAPKIT_PYPI_COMPLETE': 'true', 'PCAPKIT_CONDA_COMPLETE': 'true',
            },
            '::notice title=Nothing to release',
            0,
        ),
        (
            'self_heal_mixed_skip_and_success',
            {
                'PCAPKIT_GITHUB_JOB': 'skipped', 'PCAPKIT_TAG_JOB': 'skipped',
                'PCAPKIT_PYPI_JOB': 'success', 'PCAPKIT_CONDA_JOB': 'success',
                'PCAPKIT_TAG_EXISTS': 'true', 'PCAPKIT_CONDA_TAG_EXISTS': 'true',
                'PCAPKIT_PYPI_COMPLETE': 'false', 'PCAPKIT_CONDA_COMPLETE': 'false',
            },
            '::notice title=Release complete',
            0,
        ),
        (
            'fresh_full_release_all_four_ran',
            {},  # every override already defaults to `success` / `false`
            '::notice title=Release complete',
            0,
        ),
        (
            'a_release_job_genuinely_failed',
            {
                'PCAPKIT_PYPI_JOB': 'failure',
                'PCAPKIT_TAG_EXISTS': 'true', 'PCAPKIT_CONDA_TAG_EXISTS': 'true',
                'PCAPKIT_CONDA_COMPLETE': 'true',
            },
            '::warning title=Release did not complete',
            0,
        ),
        (
            'stranded_partial_the_888_shape',
            {
                'PCAPKIT_GITHUB_JOB': 'skipped', 'PCAPKIT_TAG_JOB': 'skipped',
                'PCAPKIT_PYPI_JOB': 'skipped', 'PCAPKIT_CONDA_JOB': 'skipped',
                'PCAPKIT_TAG_EXISTS': 'true',  # github's own evidence: reconciled
                # everything else still incomplete, yet its job skipped anyway
            },
            '::error title=Stranded partial release (#888)',
            1,
        ),
        (
            # #1748: v1.5.0b12's shape on a later commit -- the tag names
            # another commit, Anaconda is short, and the gate and every
            # publisher skipped for it. Green, with a warning.
            'tag_on_another_commit_release_unfinished',
            {
                'PCAPKIT_UNIT_TESTS': 'skipped',
                'PCAPKIT_GITHUB_JOB': 'skipped', 'PCAPKIT_TAG_JOB': 'skipped',
                'PCAPKIT_PYPI_JOB': 'skipped', 'PCAPKIT_CONDA_JOB': 'skipped',
                'PCAPKIT_TAG_EXISTS': 'true', 'PCAPKIT_CONDA_TAG_EXISTS': 'true',
                'PCAPKIT_PYPI_COMPLETE': 'true',
                'PCAPKIT_RELEASED_ELSEWHERE': 'true', 'PCAPKIT_RELEASED_AT': TAGGED_COMMIT,
            },
            '::warning title=v1.5.0 is unfinished (#1634)',
            0,
        ),
        (
            'tag_on_another_commit_release_complete',
            {
                'PCAPKIT_UNIT_TESTS': 'skipped',
                'PCAPKIT_GITHUB_JOB': 'skipped', 'PCAPKIT_TAG_JOB': 'skipped',
                'PCAPKIT_PYPI_JOB': 'skipped', 'PCAPKIT_CONDA_JOB': 'skipped',
                'PCAPKIT_TAG_EXISTS': 'true', 'PCAPKIT_CONDA_TAG_EXISTS': 'true',
                'PCAPKIT_PYPI_COMPLETE': 'true', 'PCAPKIT_CONDA_COMPLETE': 'true',
                'PCAPKIT_RELEASED_ELSEWHERE': 'true', 'PCAPKIT_RELEASED_AT': TAGGED_COMMIT,
            },
            f"::notice title=Nothing to release::v1.5.0 names {TAGGED_COMMIT}, not this run's commit "
            f'{RUN_COMMIT}, and that release is complete',
            0,
        ),
        (
            # A v* push of that version: conda ran into #1634's check and
            # failed, which stays a failure in this run's checks.
            'tag_on_another_commit_and_a_publisher_ran',
            {
                'PCAPKIT_GITHUB_JOB': 'skipped', 'PCAPKIT_TAG_JOB': 'skipped',
                'PCAPKIT_PYPI_JOB': 'skipped', 'PCAPKIT_CONDA_JOB': 'failure',
                'PCAPKIT_TAG_EXISTS': 'true', 'PCAPKIT_CONDA_TAG_EXISTS': 'true',
                'PCAPKIT_PYPI_COMPLETE': 'true',
                'PCAPKIT_RELEASED_ELSEWHERE': 'true', 'PCAPKIT_RELEASED_AT': TAGGED_COMMIT,
            },
            '::warning title=Release did not complete',
            0,
        ),
        (
            # The #888 shape where version_check left no owner behind: still loud.
            'stranded_partial_with_no_owner_output',
            {
                'PCAPKIT_GITHUB_JOB': 'skipped', 'PCAPKIT_TAG_JOB': 'skipped',
                'PCAPKIT_PYPI_JOB': 'skipped', 'PCAPKIT_CONDA_JOB': 'skipped',
                'PCAPKIT_TAG_EXISTS': 'true',
                'PCAPKIT_RELEASED_ELSEWHERE': '', 'PCAPKIT_RELEASED_AT': '',
            },
            '::error title=Stranded partial release (#888)',
            1,
        ),
        (
            # Owner ruling, 2026-10-30: the version is a dev version, so the
            # PCAPKIT_DEV_RELEASE gate skipped all four publishers on purpose.
            # Their evidence stays false -- nothing was ever tagged or
            # published -- which must not read as the #888 stranded shape.
            'dev_release_skips_every_publisher',
            {
                'PCAPKIT_DEV_RELEASE': 'true',
                'PCAPKIT_GITHUB_JOB': 'skipped', 'PCAPKIT_TAG_JOB': 'skipped',
                'PCAPKIT_PYPI_JOB': 'skipped', 'PCAPKIT_CONDA_JOB': 'skipped',
            },
            '::notice title=Nothing to release::this run\'s version',
            0,
        ),
        (
            # The critical regression check: the identical skip pattern with
            # PCAPKIT_DEV_RELEASE false must still be the loud #888 shape.
            'the_same_skip_pattern_with_dev_release_false_stays_888',
            {
                'PCAPKIT_DEV_RELEASE': 'false',
                'PCAPKIT_GITHUB_JOB': 'skipped', 'PCAPKIT_TAG_JOB': 'skipped',
                'PCAPKIT_PYPI_JOB': 'skipped', 'PCAPKIT_CONDA_JOB': 'skipped',
            },
            '::error title=Stranded partial release (#888)',
            1,
        ),
        (
            # A dev flag with a publisher that ran is not the deliberate
            # no-op: only every publisher skipping is.
            'dev_release_with_a_publisher_that_failed',
            {
                'PCAPKIT_DEV_RELEASE': 'true',
                'PCAPKIT_GITHUB_JOB': 'skipped', 'PCAPKIT_TAG_JOB': 'skipped',
                'PCAPKIT_PYPI_JOB': 'failure', 'PCAPKIT_CONDA_JOB': 'skipped',
            },
            '::warning title=Release did not complete',
            0,
        ),
        (
            # Run 41098750345, 1.5.1's partial publish, with the dev flag
            # empty: only 'true' opens the quiet branch.
            'the_1_5_1_shape_with_the_dev_flag_empty_stays_888',
            {
                'PCAPKIT_DEV_RELEASE': '', 'PCAPKIT_VERSION': '1.5.1', 'PCAPKIT_TAG_EXISTS': 'true',
                'PCAPKIT_GITHUB_JOB': 'skipped', 'PCAPKIT_TAG_JOB': 'skipped',
                'PCAPKIT_PYPI_JOB': 'skipped', 'PCAPKIT_CONDA_JOB': 'skipped',
            },
            '::error title=Stranded partial release (#888)',
            1,
        ),
        (
            # #1748's side finding: Vendor Update 38650191283 concluded
            # `success` with vendor-update skipped, so version_check skipped.
            'vendor_update_updated_nothing',
            {
                'PCAPKIT_VERSION_CHECK': 'skipped', 'PCAPKIT_UNIT_TESTS': 'skipped',
                'PCAPKIT_VENDOR_UPDATED': 'false',
                'PCAPKIT_GITHUB_JOB': 'skipped', 'PCAPKIT_TAG_JOB': 'skipped',
                'PCAPKIT_PYPI_JOB': 'skipped', 'PCAPKIT_CONDA_JOB': 'skipped',
            },
            '::notice title=Nothing to release::the triggering Vendor Update run skipped vendor-update',
            0,
        ),
        # #3689: conda-test is conda's supported install legs, read as anything
        # but success once the build succeeded. Run 49372964203's legs never got
        # a runner, leaving it neither failure nor cancelled, which read as #888.
        (
            'the_install_legs_never_started',
            {'PCAPKIT_CONDA_TEST_JOB': 'skipped', 'PCAPKIT_CONDA_KTLO_JOB': 'skipped',
             'PCAPKIT_CONDA_JOB': 'skipped'},
            '::warning title=Conda install legs did not pass',
            0,
        ),
        (
            'a_supported_install_leg_failed',
            {'PCAPKIT_CONDA_TEST_JOB': 'failure', 'PCAPKIT_CONDA_JOB': 'skipped'},
            '::warning title=Conda install legs did not pass',
            0,
        ),
        (
            'the_install_legs_were_cancelled',
            {'PCAPKIT_CONDA_TEST_JOB': 'cancelled', 'PCAPKIT_CONDA_JOB': 'skipped'},
            '::warning title=Conda install legs did not pass',
            0,
        ),
        (
            'the_conda_build_failed',
            {'PCAPKIT_CONDA_BUILD_JOB': 'failure', 'PCAPKIT_CONDA_TEST_JOB': 'skipped',
             'PCAPKIT_CONDA_KTLO_JOB': 'skipped', 'PCAPKIT_CONDA_JOB': 'skipped'},
            '::warning title=Release did not complete',
            0,
        ),
        (
            # Off a v* push the build can run, so its failure is not the quiet
            # every-publisher-skipped branch.
            'tag_on_another_commit_and_the_conda_build_failed',
            {
                'PCAPKIT_UNIT_TESTS': 'skipped',
                'PCAPKIT_GITHUB_JOB': 'skipped', 'PCAPKIT_TAG_JOB': 'skipped',
                'PCAPKIT_PYPI_JOB': 'skipped', 'PCAPKIT_CONDA_JOB': 'skipped',
                'PCAPKIT_CONDA_BUILD_JOB': 'failure', 'PCAPKIT_CONDA_TEST_JOB': 'skipped',
                'PCAPKIT_TAG_EXISTS': 'true', 'PCAPKIT_CONDA_TAG_EXISTS': 'true',
                'PCAPKIT_PYPI_COMPLETE': 'true', 'PCAPKIT_CONDA_COMPLETE': 'true',
                'PCAPKIT_RELEASED_ELSEWHERE': 'true', 'PCAPKIT_RELEASED_AT': TAGGED_COMMIT,
            },
            '::warning title=Release did not complete',
            0,
        ),
        (
            'a_dev_release_whose_conda_build_was_cancelled',
            {
                'PCAPKIT_DEV_RELEASE': 'true',
                'PCAPKIT_GITHUB_JOB': 'skipped', 'PCAPKIT_TAG_JOB': 'skipped',
                'PCAPKIT_PYPI_JOB': 'skipped', 'PCAPKIT_CONDA_JOB': 'skipped',
                'PCAPKIT_CONDA_BUILD_JOB': 'cancelled',
            },
            '::warning title=Release did not complete',
            0,
        ),
        (
            # conda does not need conda-test-ktlo, so its legs never decide the verdict.
            'a_ktlo_install_leg_never_started',
            {'PCAPKIT_CONDA_KTLO_JOB': 'skipped'},
            '::notice title=Release complete',
            0,
        ),
        # #3691: nothing gating needs pypi-ktlo, so its legs never decide the
        # verdict either; on main, one that never started cancelled pypi's.
        (
            'a_pypi_ktlo_leg_never_started',
            {'PCAPKIT_PYPI_KTLO_JOB': 'cancelled'},
            '::notice title=Release complete',
            0,
        ),
    ]

    def test_install_legs_that_never_started_are_not_888(self) -> None:
        """#3689: run 49372964203's shape, each line whole, both of ``conda``'s install jobs named."""
        overrides = dict(next(row[1] for row in self.VECTORS if row[0] == 'the_install_legs_never_started'))
        result = self._run(overrides)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            "::warning title=Conda KTLO install legs did not pass::conda-test-ktlo concluded 'skipped', so a leg "
            "failed outside its steps, was cancelled or never got a runner. End-of-life Python, which conda does "
            "not wait on (#1633, #3689); no result changes this run's verdict.",
            '::warning title=Conda install legs did not pass::github=success tag=success pypi=success '
            'conda-build=success conda-test=skipped conda=skipped for 1.5.0. conda uploads once every supported '
            "conda-test leg installed the package (#3133), so see conda-test's legs for one that failed, was "
            'cancelled or never got a runner (#3689).',
        ])

    def test_a_ktlo_install_job_that_did_not_pass_leaves_the_release_complete(self) -> None:
        """#3689: a warning for ``conda-test-ktlo``, and the verdict ``conda``'s own result gives."""
        for ktlo in ('failure', 'cancelled', 'skipped'):
            with self.subTest(ktlo=ktlo):
                result = self._run({'PCAPKIT_CONDA_KTLO_JOB': ktlo})
                self.assertEqual(result.returncode, 0, result.stderr)
                lines = result.stdout.splitlines()
                self.assertEqual(len(lines), 2, lines)
                self.assertTrue(lines[0].startswith(
                    f"::warning title=Conda KTLO install legs did not pass::conda-test-ktlo concluded '{ktlo}'"),
                    lines)
                self.assertTrue(lines[1].startswith('::notice title=Release complete::'), lines)

    def test_a_ktlo_install_job_skipped_for_an_empty_tier_is_not_warned_of(self) -> None:
        """#4492: ``conda-test-ktlo`` skips by its own ``if:`` while ``PCAPKIT_CONDA_KTLO`` is empty.

        That skip alone passes: skipped beside a tier holding a version, or with the
        list unset, is a leg that never got a runner (#3689), and an empty tier
        excuses no other result of it.

        """
        for ktlo, legs, warned in (('skipped', '[]', False), ('skipped', ' [ ] ', False),
                                   ('skipped', CONDA_KTLO, True), ('skipped', '', True), ('skipped', 'null', True),
                                   ('failure', '[]', True), ('cancelled', '[]', True), ('', '[]', True),
                                   ('success', '[]', False), ('success', CONDA_KTLO, False)):
            with self.subTest(ktlo=ktlo, legs=legs):
                result = self._run({'PCAPKIT_CONDA_KTLO_JOB': ktlo, 'PCAPKIT_CONDA_KTLO': legs})
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual('Conda KTLO install legs did not pass' in result.stdout, warned, result.stdout)
                self.assertTrue(result.stdout.splitlines()[-1].startswith('::notice title=Release complete::'),
                                result.stdout)

    def test_an_empty_ktlo_tier_excuses_no_other_job(self) -> None:
        """#4492: only ``conda-test-ktlo``'s skip is read against the tier; every other job's skip is as before."""
        for overrides, warning in (
                ({'PCAPKIT_CONDA_TEST_JOB': 'skipped', 'PCAPKIT_CONDA_JOB': 'skipped'},
                 'Conda install legs did not pass'),
                ({'PCAPKIT_PYPI_KTLO_JOB': 'skipped'}, 'PyPI KTLO legs did not pass'),
        ):
            with self.subTest(overrides=overrides):
                result = self._run(dict(overrides, PCAPKIT_CONDA_KTLO_JOB='skipped', PCAPKIT_CONDA_KTLO='[]'))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(warning, result.stdout)
                self.assertNotIn('Conda KTLO install legs did not pass', result.stdout)

    def test_no_ktlo_warning_without_a_conda_build(self) -> None:
        """#3689: ``conda-test-ktlo`` skips behind a build that did not succeed, which is not its own result."""
        for build in ('failure', 'cancelled', 'skipped'):
            with self.subTest(build=build):
                result = self._run({'PCAPKIT_CONDA_BUILD_JOB': build, 'PCAPKIT_CONDA_TEST_JOB': 'skipped',
                                    'PCAPKIT_CONDA_KTLO_JOB': 'skipped'})
                self.assertNotIn('Conda KTLO install legs', result.stdout)

    def test_a_pypi_ktlo_job_that_did_not_pass_leaves_the_release_complete(self) -> None:
        """#3691: a warning for ``pypi-ktlo``, whose ``if:`` is ``pypi``'s, and the verdict ``pypi``'s result gives."""
        for ktlo in ('failure', 'cancelled', 'skipped', ''):
            with self.subTest(ktlo=ktlo):
                result = self._run({'PCAPKIT_PYPI_KTLO_JOB': ktlo})
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.splitlines()[0], (
                    f"::warning title=PyPI KTLO legs did not pass::pypi-ktlo concluded '{ktlo}' with pypi 'success', "
                    'so a leg failed outside its steps, was cancelled or never got a runner. End-of-life Python, '
                    "which no upload waits on (#1633, #3691); no result changes this run's verdict."))
                self.assertEqual(len(result.stdout.splitlines()), 2, result.stdout)
                self.assertIn('::notice title=Release complete::', result.stdout.splitlines()[1])

    def test_no_pypi_ktlo_warning_where_it_skipped_with_pypi(self) -> None:
        """#3691: both skip behind the same gates; a ``pypi-ktlo`` that ran beside a skipped ``pypi`` is reported."""
        done = {'PCAPKIT_PYPI_JOB': 'skipped', 'PCAPKIT_PYPI_COMPLETE': 'true'}
        for ktlo, warned in (('skipped', False), ('success', False), ('failure', True), ('cancelled', True)):
            with self.subTest(ktlo=ktlo):
                result = self._run(dict(done, PCAPKIT_PYPI_KTLO_JOB=ktlo))
                self.assertEqual('PyPI KTLO legs did not pass' in result.stdout, warned, result.stdout)
                self.assertIn('::notice title=Release complete::', result.stdout)

    def test_a_version_tagged_elsewhere_names_both_commits_and_the_remedy(self) -> None:
        """#1748: the warning, whole -- the tagged commit, this one, what is missing, and what to do."""
        overrides = dict(next(row[1] for row in self.VECTORS
                              if row[0] == 'tag_on_another_commit_release_unfinished'))
        overrides.update({'PCAPKIT_VERSION': '1.5.0b12', 'PCAPKIT_PYPI_COMPLETE': 'false'})
        result = self._run(overrides)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            f'::warning title=v1.5.0b12 is unfinished (#1634)::v1.5.0b12 names {TAGGED_COMMIT}, not this '
            f"run's commit {RUN_COMMIT}, and still lacks some of its PyPI files, some of its Anaconda files. "
            f"Only that commit's run may finish it (#1634), so this run released nothing: re-run the Create "
            f'Release run created for {TAGGED_COMMIT}, or release the next version. Its Anaconda files are the '
            "exception: while main's version is still 1.5.0b12, dispatch Conda Update with publish on main, "
            "which uploads v1.5.0b12's tree as the noarch package under a bumped build (#2841, #3133). That "
            "completes a release made as noarch, not one made per platform before #3133; the re-run finishes "
            "them only if that run's own conda job can still succeed.",
        ])

    def test_missing_anaconda_files_name_the_conda_update_dispatch(self) -> None:
        """#2140: 1.5.0b14's shape -- only Anaconda files lacking, which the tag's own legs could not build."""
        overrides = dict(next(row[1] for row in self.VECTORS
                              if row[0] == 'tag_on_another_commit_release_unfinished'))
        overrides.update({'PCAPKIT_VERSION': '1.5.0b14'})
        result = self._run(overrides)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            f'::warning title=v1.5.0b14 is unfinished (#1634)::v1.5.0b14 names {TAGGED_COMMIT}, not this '
            f"run's commit {RUN_COMMIT}, and still lacks some of its Anaconda files. Only that commit's run may "
            f'finish it (#1634), so this run released nothing: re-run the Create Release run created for '
            f'{TAGGED_COMMIT}, or release the next version. Its Anaconda files are the exception: while '
            "main's version is still 1.5.0b14, dispatch Conda Update with publish on main, which uploads "
            "v1.5.0b14's tree as the noarch package under a bumped build (#2841, #3133). That completes a "
            "release made as noarch, not one made per platform before #3133; the re-run finishes them only if "
            "that run's own conda job can still succeed.",
        ])

    def test_complete_anaconda_files_keep_the_re_run_remedy_alone(self) -> None:
        """#2140: with Anaconda complete, the PyPI files' remedy is still only the re-run."""
        overrides = dict(next(row[1] for row in self.VECTORS
                              if row[0] == 'tag_on_another_commit_release_unfinished'))
        overrides.update({'PCAPKIT_PYPI_COMPLETE': 'false', 'PCAPKIT_CONDA_COMPLETE': 'true'})
        result = self._run(overrides)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            f'::warning title=v1.5.0 is unfinished (#1634)::v1.5.0 names {TAGGED_COMMIT}, not this '
            f"run's commit {RUN_COMMIT}, and still lacks some of its PyPI files. Only that commit's run may "
            f'finish it (#1634), so this run released nothing: re-run the Create Release run created for '
            f'{TAGGED_COMMIT}, or release the next version.',
        ])

    def test_the_release_apps_tag_push_is_quiet(self) -> None:
        """#1634: a notice naming the App, and no warning at all."""
        overrides = dict(next(row[1] for row in self.VECTORS if row[0] == 'release_app_pushed_the_tag'))
        result = self._run(overrides)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            "::notice title=Nothing to release::the release App's bot pushed this tag from the Create "
            "Release run that released its commit, so this run correctly released nothing (#1634).",
        ])

    def test_each_scenario_takes_the_right_branch(self) -> None:
        for name, overrides, expected_marker, expected_rc in self.VECTORS:
            with self.subTest(scenario=name):
                result = self._run(overrides)
                self.assertEqual(
                    result.returncode, expected_rc,
                    f'scenario {name!r} exited {result.returncode}, expected '
                    f'{expected_rc}. stdout={result.stdout!r} stderr={result.stderr!r}',
                )
                self.assertIn(
                    expected_marker, result.stdout,
                    f'scenario {name!r} did not print {expected_marker!r}. '
                    f'stdout={result.stdout!r}',
                )


class TestPythonSnippetsSurviveOlderInterpreters(WorkflowMixin, unittest.TestCase):
    """The ``python3 -`` source computing PyPI/Anaconda evidence carries no
    indentation Python did not itself put there (#905).

    Source indented by a surrounding YAML block scalar only ``compile()``s on
    Python 3.14 -- 3.9 through 3.13 all raise ``IndentationError: unexpected
    indent``, measured directly -- and ``conda``'s own check runs before
    ``actions/setup-python`` installs a chosen version, so ``python3`` there is
    the runner image's default (3.12 on ``ubuntu-latest`` when #905 measured
    it), never 3.14. This class runs each snippet under an older interpreter to
    check that claim, rather than trusting it.

    The PyPI and Anaconda evidence checks in ``version_check`` (#1967) feed
    ``python3 -`` from :file:`util/release_published.py`, and ``conda``'s
    own check from :file:`util/release_conda.py`, so this runs those
    snippets, as those scripts build them, and any ``printf``-fed one the
    workflow holds.

    """

    def snippets(self) -> 'list[str]':
        """The workflow's ``printf`` snippets, then the evidence scripts'."""
        from util import release_conda, release_published  # pylint: disable=import-outside-toplevel
        return printf_python_snippets(self.text) + [  # type: ignore[attr-defined]
            source('/tmp/release.json') for source in (release_published.pypi_source,
                                                      release_published.anaconda_source)] + [
            release_conda.leg_source('/tmp/release.json', 'linux-64', 'py310')]

    def test_the_scan_found_the_snippets(self) -> None:
        """A scan that finds nothing would pass every test below it."""
        snippets = printf_python_snippets(self.text)  # type: ignore[attr-defined]
        self.assertEqual(
            len(snippets), 0,
            'expected no printf-fed python3 snippet: since #1967 version_check\'s '
            'two run from util/release_published.py and conda\'s per-leg check '
            'from util/release_conda.py; found some -- if that is intended, this '
            'expectation needs revisiting alongside it',
        )
        self.assertEqual(len(self.snippets()), 3)

    def test_each_snippet_runs_without_an_indentation_error(self) -> None:
        interpreter = pre_314_interpreter()
        if interpreter is None:
            self.skipTest('no Python interpreter older than 3.14 found on PATH')

        version = subprocess.run(
            [interpreter, '--version'], capture_output=True, text=True,
        ).stdout.strip()

        for index, snippet in enumerate(self.snippets()):
            with self.subTest(snippet=index):
                result = subprocess.run(
                    [interpreter, '-'], input=snippet, capture_output=True,
                    text=True, timeout=scale_timeout(10),
                )
                self.assertNotIn(
                    'IndentationError', result.stderr,
                    f'snippet {index} raised IndentationError under '
                    f'{interpreter} ({version}):\n{result.stderr}',
                )


class TestScannerRecognisesTheDefect(unittest.TestCase):
    """The scanner, against the shape #641 actually had.

    Unlike everything above, these read a fixture rather than the repository, so
    they keep pinning the defect after the file has moved on.

    """

    #: The ``pypi`` job as #641 found it, trimmed to the keys that matter.
    COMMENTED_OUT = (
        'jobs:\n'
        '  pypi:\n'
        '    runs-on: ubuntu-latest\n'
        '    ## Specifying a GitHub environment is optional, but strongly encouraged\n'
        '    #environment: release\n'
        '    #permissions:\n'
        '    #  # IMPORTANT: this permission is mandatory for trusted publishing\n'
        '    #  id-token: write\n'
        '    permissions:\n'
        '      contents: write\n'
        '      id-token: write\n'
        '    steps:\n'
        '      - name: Publish to PyPI\n'
        '        uses: pypa/gh-action-pypi-publish@release/v1\n'
    )

    def test_a_commented_environment_is_not_a_gate(self) -> None:
        """``#environment: release`` is prose, and must read as ungated."""
        block = job_blocks(self.COMMENTED_OUT)['pypi']

        self.assertIsNone(declared_environment(block))
        self.assertEqual(publishing_reasons(block),
                         ['uploads a distribution to PyPI or TestPyPI'])

    def test_an_explaining_comment_is_not_evidence_of_publishing(self) -> None:
        """The converse: a comment naming an action does not make a job publish."""
        block = job_blocks(
            'jobs:\n'
            '  notes:\n'
            '    runs-on: ubuntu-latest\n'
            '    # Unlike softprops/action-gh-release, this uploads nothing.\n'
            '    steps:\n'
            '      - run: echo hello\n'
        )['notes']

        self.assertEqual(publishing_reasons(block), [])

    def test_the_mapping_form_of_environment_is_read(self) -> None:
        """``environment:`` with a nested ``name:`` and ``url:`` is still a gate."""
        block = job_blocks(
            'jobs:\n'
            '  pypi:\n'
            '    environment:\n'
            '      name: pypi\n'
            '      url: https://pypi.org/p/pypcapkit\n'
            '    steps:\n'
            '      - uses: pypa/gh-action-pypi-publish@release/v1\n'
        )['pypi']

        self.assertEqual(declared_environment(block), 'pypi')

    def test_a_quoted_inline_environment_is_read(self) -> None:
        block = job_blocks(
            'jobs:\n'
            '  pypi:\n'
            "    environment: 'pypi'  # quoted, and with a trailing comment\n"
        )['pypi']

        self.assertEqual(declared_environment(block), 'pypi')

    def test_jobs_end_at_the_next_top_level_key(self) -> None:
        """A key after ``jobs:`` is not a job, however tempting its name."""
        blocks = job_blocks(
            'jobs:\n'
            '  build:\n'
            '    runs-on: ubuntu-latest\n'
            'environment: not-a-job\n'
        )

        self.assertEqual(sorted(blocks), ['build'])


class TestYAMLAgreesWithTheScanner(WorkflowMixin, unittest.TestCase):
    """The hand-rolled scan has to say what a real YAML parse says."""

    def test_the_same_job_to_environment_mapping(self) -> None:
        try:
            import yaml
        except ImportError:  # pragma: no cover
            self.skipTest('PyYAML, from the test extra, is not installed; the textual scan is '
                          'asserted by TestPublishingJobsAreGated')

        parsed = yaml.safe_load(self.text)
        self.assertIsInstance(parsed, dict, 'the workflow is not a YAML mapping')

        expected = {name: job.get('environment')
                    for name, job in parsed['jobs'].items()}
        scanned = {name: declared_environment(block) for name, block in self.jobs.items()}

        self.assertEqual(scanned, expected,
                         'the indentation-based scanner and yaml.safe_load disagree '
                         'about which jobs are gated')

    def test_the_same_job_to_needs_mapping(self) -> None:
        """:func:`declared_needs` against the same real parse, for the same reason."""
        try:
            import yaml
        except ImportError:  # pragma: no cover
            self.skipTest('PyYAML, from the test extra, is not installed; the textual scan is '
                          'asserted by TestGatedJobsDependOnGithub')

        parsed = yaml.safe_load(self.text)
        self.assertIsInstance(parsed, dict, 'the workflow is not a YAML mapping')

        expected = {name: list(job.get('needs', []))
                    for name, job in parsed['jobs'].items()}
        scanned = {name: declared_needs(block) for name, block in self.jobs.items()}

        self.assertEqual(scanned, expected,
                         'the indentation-based `needs:` scanner and yaml.safe_load '
                         'disagree about the dependency graph')

    def test_the_same_job_to_if_mapping(self) -> None:
        """:func:`declared_if` against the same real parse, for the same reason.

        This is the one that actually exercises the folded block-scalar form
        #888 introduced -- ``test_the_same_job_to_environment_mapping`` and
        ``test_the_same_job_to_needs_mapping`` above only ever see single-line
        values, so neither would have caught a folding mistake the way this
        one does.

        """
        try:
            import yaml
        except ImportError:  # pragma: no cover
            self.skipTest('PyYAML, from the test extra, is not installed; the textual scan is '
                          'asserted by TestEvidenceBasedGating')

        parsed = yaml.safe_load(self.text)
        self.assertIsInstance(parsed, dict, 'the workflow is not a YAML mapping')

        expected = {name: (job.get('if') or '') for name, job in parsed['jobs'].items()}
        scanned = {name: declared_if(block) for name, block in self.jobs.items()}

        self.assertEqual(scanned, expected,
                         'the indentation-based `if:` scanner and yaml.safe_load '
                         'disagree about at least one job\'s condition')

    def test_the_same_job_to_step_names_mapping(self) -> None:
        """#3691: each job's named steps, a ``steps: *name`` alias's included, against the same real parse."""
        try:
            import yaml
        except ImportError:  # pragma: no cover
            self.skipTest('PyYAML, from the test extra, is not installed; the textual scan is '
                          'asserted by TestPublishingJobsAreGated')

        for path in (WORKFLOW, CONDA_WORKFLOW, WORKFLOW.parent / 'unit-tests.yml'):
            parsed = yaml.safe_load(path.read_text(encoding='utf-8'))
            expected = {name: [str(step['name']) for step in job.get('steps', []) if 'name' in step]
                        for name, job in parsed['jobs'].items()}
            scanned = {name: [match.group(2) for match in map(_STEP_NAME.match, block.splitlines())
                              if match is not None]
                       for name, block in job_blocks(path.read_text(encoding='utf-8'), path).items()}
            with self.subTest(workflow=path.name):
                self.assertEqual(scanned, expected)
                self.assertIn('Install the conda package',
                              scanned.get('conda-test-ktlo', ['Install the conda package']))


class CondaWorkflowMixin:
    """Reads and scans :file:`cron-conda.yml`, and the head it calls, once per test."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.text = CONDA_WORKFLOW.read_text(encoding='utf-8')  # type: ignore[attr-defined]
        cls.jobs = job_blocks(cls.text, CONDA_WORKFLOW)  # type: ignore[attr-defined]
        cls.head_jobs = job_blocks(HEAD_WORKFLOW.read_text(encoding='utf-8'),  # type: ignore[attr-defined]
                                   HEAD_WORKFLOW)

    def decides(self, job: 'str', context: 'dict[str, object]') -> 'bool':
        """:func:`job_runs` for ``job``, in :data:`HEAD_WORKFLOW` for :data:`HEAD_JOBS`,
        which see the caller's ``github`` and no ``needs`` of their own.

        """
        if job in HEAD_JOBS:
            return job_runs(self.head_jobs, job, {**context, 'needs': {}})  # type: ignore[attr-defined]
        return job_runs(self.jobs, job, context)  # type: ignore[attr-defined]


class TestCondaBumpIsTaggedAndUploaded(CondaWorkflowMixin, unittest.TestCase):
    """#1632: a committed build bump has to reach the tag and the upload.

    The chain is ``head`` (the gate, :file:`cron-head.yml`) -> ``conda-update`` (bumps
    ``conda/build`` and pushes the commit) -> ``conda-tag`` (pushes
    ``conda-<version>+<build>``) -> ``conda-build`` (builds that tag) -> ``conda-test``
    -> ``conda-dist`` (uploads it to anaconda.org, #3133). The gate skips on the
    ``workflow_run`` event (#731), and in #1632 the two publishing jobs called no
    status-check function, so Actions' implicit
    ``success()`` skipped them behind the skipped gate even though ``conda-update``
    had escaped it and succeeded -- see this module's docstring for the measured run.

    Every assertion here goes through :func:`job_runs` rather than
    :func:`evaluate_condition`, because the conditions were *true* on the run
    that lost five bumps.

    """

    #: Stripped from each publishing job's condition to recover the shape #1632
    #: found. A removal from the real text rather than a hand-written copy of
    #: that shape, so it cannot drift into testing something the file does not
    #: say.
    STATUS_CHECK_PREFIX = '!cancelled() && '

    def _jobs_without_the_status_check(self) -> 'dict[str, str]':
        """The scan with both publishing jobs' status-check function removed."""
        jobs = dict(self.jobs)  # type: ignore[arg-type]
        for name in ('conda-tag', 'conda-build', 'conda-test', 'conda-dist'):
            condition = declared_if(jobs[name])
            self.assertIn(self.STATUS_CHECK_PREFIX, condition)
            mutant = condition.replace(self.STATUS_CHECK_PREFIX, '', 1)
            self.assertFalse(
                calls_status_check(mutant),
                f'removing {self.STATUS_CHECK_PREFIX!r} from `{name}` left another '
                f'status-check call behind, so this mutation no longer reproduces '
                f'#1632: {mutant!r}',
            )
            jobs[name] = with_condition(jobs[name], mutant)
        return jobs

    def test_the_scan_found_the_jobs(self) -> None:
        """A scanner that finds nothing would pass every test below it."""
        self.assertEqual(
            sorted(self.jobs), sorted(CONDA_JOBS + (CONDA_REPORTER, CONDA_KTLO_JOB)),
            'the job list in cron-conda.yml moved; if that is intended, the '
            'expectations in this class need revisiting rather than this line '
            'being updated alone',
        )

    def test_the_table_covers_every_job_and_both_polarities(self) -> None:
        """An empty or one-sided table would pass the headline test for nothing.

        Every job needs a row that runs it *and* a row that skips it: a table
        of skips is satisfied by the very defect this class is about, and a
        table of runs by a job with no gate at all.

        """
        for job in CONDA_DECIDED:
            outcomes = {expectations[job] for _, _, expectations in CONDA_ROWS
                        if job in expectations}
            with self.subTest(job=job):
                self.assertEqual(
                    outcomes, {True, False},
                    f'the table does not pin `{job}` in both directions, so it '
                    f'is satisfied by a gate that always decides one way',
                )

    def test_each_row_is_internally_consistent(self) -> None:
        """A row's expectations and the results it hands downstream must agree.

        A row saying ``conda-update`` skips while handing its result to
        ``conda-tag`` as ``success`` describes a run that cannot happen, and
        then whatever it proves about ``conda-tag`` is an artefact of the
        contradiction rather than a fact about the gate.

        """
        for name, context, expectations in CONDA_ROWS:
            needs = context['needs']
            assert isinstance(needs, dict)
            for job, expected in expectations.items():
                entry = needs['head']['jobs'][job] if job in HEAD_JOBS else needs[job]
                assert isinstance(entry, dict)
                with self.subTest(row=name, job=job):
                    if expected:
                        self.assertEqual(
                            entry['result'], 'success',
                            f'row {name!r} expects `{job}` to run but hands its '
                            f'result downstream as {entry["result"]!r}',
                        )
                    else:
                        self.assertIn(
                            entry['result'], ('skipped', 'failure', 'cancelled'),
                            f'row {name!r} expects `{job}` to skip but hands its '
                            f'result downstream as {entry["result"]!r}',
                        )

    def test_every_job_decides_correctly_on_every_row(self) -> None:
        """The headline assertion: the whole chain, on every scenario."""
        violations = []  # type: list[str]
        for name, context, expectations in CONDA_ROWS:
            for job, expected in expectations.items():
                if self.decides(job, context) != expected:
                    violations.append(
                        f'{name}: `{job}` should '
                        f'{"run" if expected else "skip"}, it did not'
                    )
        self.assertEqual(
            violations, [],
            f'cron-conda.yml disagrees with the publishing chain on '
            f'{len(violations)} scenario(s): ' + '; '.join(violations),
        )

    def test_a_committed_bump_is_tagged_and_uploaded(self) -> None:
        """The one row #1632 is, stated on its own so a failure names the issue.

        The row is also the bare :func:`conda_context` default, i.e. run
        38325136710 exactly: ``workflow_run`` on a green push build of ``main``,
        the gate skipped on that event, ``conda-update`` succeeded and
        ``CONDA_CHANGED`` is ``'true'``.

        """
        context = conda_context()
        self.assertTrue(job_runs(self.jobs, 'conda-update', context))  # type: ignore[arg-type]
        for job in ('conda-tag', 'conda-dist'):
            with self.subTest(job=job):
                self.assertTrue(
                    job_runs(self.jobs, job, context),  # type: ignore[arg-type]
                    f'`{job}` does not run on the shape of run 38325136710, so a '
                    f'build bump is still committed and never published (#1632)',
                )

    def test_removing_the_status_check_reproduces_the_defect(self) -> None:
        """The headline test has to be able to fail, and this is how it fails.

        Both conditions evaluate **true** on that row with or without the
        mutation -- asserted here, because it is the whole reason the test goes
        through :func:`job_runs` -- and yet neither job runs once the
        status-check call is gone. That is #1632 reproduced from the file as it
        stands, rather than quoted from the issue.

        """
        pre_fix = self._jobs_without_the_status_check()
        # #1967: the gate is a job of `head`, and a row reports a call one
        # of whose jobs ran as `success` (see `head_result`). `skipped` is the
        # shape #1632 found, a skipped job ahead of the chain.
        context = conda_context(head='skipped')
        for job in ('conda-tag', 'conda-dist'):
            with self.subTest(job=job):
                self.assertTrue(
                    evaluate_condition(declared_if(pre_fix[job]),
                                       resolved_context(pre_fix, context)),
                    f'`{job}`\'s own condition is false on this row even before '
                    f'the cascade, so this row is not the #1632 shape',
                )
                self.assertFalse(
                    job_runs(pre_fix, job, context),
                    f'`{job}` still runs with no status-check function in its '
                    f'`if:`, so this test would not have caught #1632',
                )

    def test_a_failed_or_cancelled_predecessor_still_stops_the_chain(self) -> None:
        """The other half of the gating: escaping the cascade must not escape the
        verdict.

        ``!cancelled()`` on its own would publish a tag off a half-finished
        update, which is worse than the cascade's skip -- so each job
        checks its predecessors' results explicitly, and every non-``success``
        result has to stop it. ``skipped`` included: a skipped ``conda-tag``
        means no ``conda-<version>+<build>`` tag exists, and ``conda-build``
        checks that tag out by name.

        """
        for result in ('failure', 'cancelled', 'skipped'):
            with self.subTest(predecessor='conda-update', result=result):
                context = conda_context(conda_update=result, conda_tag='skipped',
                                        conda_dist='skipped')
                self.assertFalse(job_runs(self.jobs, 'conda-tag', context))  # type: ignore[arg-type]
                self.assertFalse(job_runs(self.jobs, 'conda-dist', context))  # type: ignore[arg-type]
            with self.subTest(predecessor='conda-tag', result=result):
                context = conda_context(conda_tag=result, conda_dist='skipped')
                self.assertFalse(job_runs(self.jobs, 'conda-dist', context))  # type: ignore[arg-type]

    def test_a_bump_another_run_already_pushed_is_not_tagged_again(self) -> None:
        """The second-run row, stated on its own, with the mutation it kills.

        Run 38325153882's ``files_changed`` was ``'true'`` and its push landed
        nothing, so the row is decided by which of the two ``CONDA_CHANGED`` is
        mapped to. Mapped to ``files_changed``, ``conda-tag`` runs and fails on
        a second ``git tag conda-1.5.0b9+3``.

        """
        context = conda_context(pushed='false', conda_tag='skipped', conda_dist='skipped')
        self.assertTrue(job_runs(self.jobs, 'conda-update', context))  # type: ignore[arg-type]
        for job in ('conda-tag', 'conda-dist'):
            with self.subTest(job=job):
                self.assertFalse(
                    job_runs(self.jobs, job, context),  # type: ignore[arg-type]
                    f'`{job}` runs for a bump this run did not push, so a second run '
                    f'from the same checkout re-creates an existing tag and fails',
                )

        update = self.jobs['conda-update']  # type: ignore[attr-defined]
        source = 'steps.push-changes.outputs.pushed'
        self.assertEqual(
            declared_outputs(update).get('CONDA_CHANGED'), f'${{{{ {source} }}}}',
            '`CONDA_CHANGED` is no longer what Push Changes decided landed',
        )
        self.assertEqual(update.count(source), 1)
        mutant = dict(self.jobs)  # type: ignore[arg-type]
        mutant['conda-update'] = update.replace(
            source, 'steps.verify-changed-files.outputs.files_changed')
        self.assertTrue(
            job_runs(mutant, 'conda-tag', context),
            'mapping `CONDA_CHANGED` back to `files_changed` does not change this '
            'row, so it cannot tell the fix from the defect',
        )

    def test_the_publishing_jobs_name_their_predecessors_strictly(self) -> None:
        """The text layer, for the reasons #962 settled: it fails with a message
        naming the clause rather than naming a scenario row, and it catches an
        edit that keeps the truth table -- reversed operands -- which the rows
        above cannot see.

        No ``|| 'skipped'`` escape hatch anywhere in this chain, unlike
        ``create-release.yml``'s ``tag``/``conda``: there, a predecessor skips
        because its own artefact already exists, which is a reason to carry on.
        Here ``conda-tag`` skips only when no bump was committed, in which case
        there is nothing for ``conda-dist`` to upload either.

        ``conda-build``'s tag and bump clauses sit behind the build-only run's
        escape, the last conjunct, which builds and uploads nothing (see
        :mod:`tests.project.test_build_only_dispatch`); they are checked as the
        conjuncts they are on every run that publishes. ``conda-dist`` runs on
        a publishing run alone, so it needs the build and every supported test
        leg too (#3133). Each also needs ``mode``, for its ``publishes`` output
        rather than its result (#2060).

        """
        predecessors = {'conda-tag': ('conda-update',),
                        'conda-build': ('conda-update', 'conda-tag'),
                        'conda-dist': ('conda-update', 'conda-tag', 'conda-build', 'conda-test')}
        escape = "&&(needs.mode.outputs.publishes!='true'||("
        for job, required in sorted(predecessors.items()):
            with self.subTest(job=job):
                condition = declared_if(self.jobs[job])
                compact = re.sub(r'\s+', '', condition)
                if job == 'conda-build':
                    self.assertEqual(compact.count(escape), 1, compact)
                    self.assertTrue(compact.endswith('))'), compact)
                    compact = compact.replace(escape, '&&')[:-2]
                self.assertTrue(
                    calls_status_check(condition),
                    f'`{job}`\'s `if:` ({condition!r}) calls no status-check '
                    f'function, so Actions conjoins the implicit `success()` and '
                    f'a skip in `head` cascade-skips it -- #1632',
                )
                self.assertIn(
                    '!cancelled()', condition,
                    f'`{job}` escapes the cascade with something other than '
                    f'`!cancelled()`; `always()` would also publish out of a '
                    f'cancelled run',
                )
                self.assertEqual(
                    set(declared_needs(self.jobs[job])), {*required, 'mode'},
                    f'`{job}`\'s `needs:` and the clauses asserted here disagree, '
                    f'so at least one predecessor is not being checked',
                )
                for predecessor in required:
                    self.assertIn(
                        f"&&needs.{predecessor}.result=='success'&&", compact,
                        f'`{job}` does not require `{predecessor}` to have '
                        f'succeeded as a top-level `&&` conjunct',
                    )
                    self.assertEqual(
                        compact.count(f'.{predecessor}.result'), 1,
                        f'`{job}` refers to `{predecessor}.result` more than once; '
                        f'a second reference can only weaken the check',
                    )
                self.assertIn(
                    "needs.conda-update.outputs.CONDA_CHANGED=='true'", compact,
                    f'`{job}` no longer reads the bump evidence, so it would run '
                    f'on a crawl that changed nothing',
                )

    def test_conda_test_runs_on_the_build_alone(self) -> None:
        """#3133: every leg installs the file ``conda-build`` built, so it needs that job and nothing else."""
        self.assertEqual(declared_if(self.jobs['conda-test']),
                         "${{ !cancelled() && needs.conda-build.result == 'success' }}")
        self.assertEqual(set(declared_needs(self.jobs['conda-test'])), {'conda-build', 'conda-update'})
        context = conda_context(event_name='workflow_dispatch', unit_tests='success', verdict='skipped',
                                verified=NULL, files_changed='false', pushed=NULL, conda_tag='skipped')
        self.assertTrue(job_runs(self.jobs, 'conda-test', context))  # type: ignore[arg-type]

    def test_conda_test_ktlo_holds_nothing_back(self) -> None:
        """#3691: gated as ``conda-test`` is, needed by nothing ``conda-dist`` needs, and read by the report.

        #4492: its ``if:`` adds only the skip while the KTLO tier is empty.

        """
        self.assertEqual(declared_needs(self.jobs[CONDA_KTLO_JOB]), declared_needs(self.jobs['conda-test']))
        self.assertEqual(declared_if(self.jobs[CONDA_KTLO_JOB]),
                         declared_if(self.jobs['conda-test'])[:-len(' }}')]
                         + f" && {CONDA_KTLO_SKIP.format(job='conda-update')} }}}}")
        for legs, runs in ((CONDA_KTLO, True), ('[]', False)):
            with self.subTest(legs=legs):
                context = conda_context(event_name='workflow_dispatch', unit_tests='success', verdict='skipped',
                                        verified=NULL, files_changed='false', pushed=NULL, conda_tag='skipped',
                                        conda_ktlo=legs)
                self.assertIs(job_runs(self.jobs, CONDA_KTLO_JOB, context), runs)  # type: ignore[arg-type]
                self.assertTrue(job_runs(self.jobs, 'conda-test', context))  # type: ignore[arg-type]
        self.assertIn('conda-test', needs_closure(self.jobs, 'conda-dist'))
        self.assertNotIn(CONDA_KTLO_JOB, needs_closure(self.jobs, 'conda-dist'))
        self.assertIn(CONDA_KTLO_JOB, declared_needs(self.jobs[CONDA_REPORTER]))

    def test_conda_build_checks_out_the_tag_conda_tag_pushes(self) -> None:
        """Why ``conda-tag`` is held to ``success`` with no ``|| 'skipped'``.

        The checkout pins ``ref: conda-<version>+<build>``, so a ``conda-build``
        admitted behind a skipped or cancelled ``conda-tag`` fails in
        ``actions/checkout`` instead of skipping cleanly -- the same defect a
        cross-review found in ``create-release.yml``'s ``conda`` job. #3133:
        ``conda-build`` builds what ``conda-dist`` publishes.

        """
        self.assertIn('ref: conda-${{ needs.conda-update.outputs.PCAPKIT_VERSION }}',
                      self.jobs['conda-build'])

    def test_conda_tag_checks_out_and_tags_the_commit_push_changes_pushed(self) -> None:
        """#1643's review: the tag goes on what Push Changes pushed, not on the tip.

        Read through the declared outputs, on the row where ``main`` moved on by
        bot commits and the rebased bump is a commit no other row carries: both
        the checkout's ``ref:`` and Create Tag's ``CONDA_COMMIT`` are that
        commit, and Create Tag neither pulls nor tags ``HEAD``.
        :class:`TestCondaTagTagsWhatWasPushed` runs those steps.

        """
        rebased = '0123456789abcdef0123456789abcdef01234567'
        context = conda_context(commit=rebased)
        jobs = self.jobs  # type: ignore[attr-defined]
        self.assertEqual(step_values(jobs, 'conda-tag', 'Checkout code', 'with', context,
                                     names=('ref',)).get('ref'),
                         rebased, '`conda-tag` checks out something other than the pushed commit')
        self.assertEqual(step_values(jobs, 'conda-tag', 'Create Tag', 'env', context).get('CONDA_COMMIT'),
                         rebased, 'Create Tag is not handed the pushed commit')
        script = block_scalar_after(step_block(jobs['conda-tag'], 'Create Tag'), _RUN_LITERAL)
        self.assertNotRegex(script, r'\bgit +(pull|fetch|merge|reset)\b',
                            'Create Tag moves the checkout off the pushed commit before tagging')
        self.assertRegex(script, r'(?m)^ *git tag "\$tag" "\$CONDA_COMMIT" ',
                         'Create Tag does not tag `$CONDA_COMMIT` by name')

    def test_cron_conda_really_does_publish(self) -> None:
        """Against the claim #1632 found in a comment of this module's.

        That ``cron-conda.yml`` "build[s] and commit[s] but upload[s] nothing"
        is the claim that left this chain with no test of any kind (#1632). It
        uploads to anaconda.org and attaches the same packages to a GitHub
        Release.

        """
        block = self.jobs['conda-dist']
        self.assertIn('anaconda/actions/upload-package', block)
        self.assertIn('ncipollo/release-action', block)
        self.assertEqual(
            sorted(publishing_reasons(block)),
            ['uploads a package to anaconda.org'],
            'the publishing markers no longer recognise what `conda-dist` does; '
            'see PUBLISHING_MARKERS, which is an allowlist and says nothing about '
            'a route it does not name',
        )

    def test_every_declared_if_is_evaluable(self) -> None:
        """Nothing in this file may leave the subset :func:`parse_condition`
        implements, for the reason the same test gives for ``create-release.yml``.

        """
        for name, block in sorted(self.jobs.items()):
            condition = declared_if(block)
            if not condition:
                continue
            with self.subTest(job=name):
                try:
                    evaluate_condition(condition, resolved_context(
                        self.jobs, conda_context()))  # type: ignore[arg-type]
                except UnsupportedExpression as error:
                    self.fail(f'`{name}`\'s `if:` is outside the evaluated subset: {error}')


class CondaStepHarness(CondaWorkflowMixin):
    """A throwaway origin to run :file:`cron-conda.yml`'s own step scripts in (#1632).

    Each test rebuilds a state a real run met and runs a step's ``run:`` text as
    the runner does -- ``bash -e`` on a script file -- with the GitHub remote
    rewritten to that origin by ``url.<path>.insteadOf``, so nothing touches the
    network. The base commit stands for the run's checkout, ``$GITHUB_SHA``, and
    carries the real :file:`util/verdict_covers_checkout.py`, which Push Changes
    runs from its checkout; ``python3`` is this interpreter. Commits are
    github-actions[bot]'s unless a test lands one as somebody else.

    """

    REMOTE = 'git@github.com:JarryShaw/PyPCAPKit.git'

    #: ``conda/requirements.txt`` at the base commit: ten lines, so an edit to
    #: the first and one to the last merge cleanly in a rebase.
    REQUIREMENTS = [f'package{index}==1.0' for index in range(10)]

    #: A squash merge's identities on ``main``: its author, committed by GitHub.
    HUMAN = ('Jarry Shaw', 'jarryshaw@icloud.com')
    GITHUB = ('GitHub', 'noreply@github.com')

    #: The tag ``conda_context``'s ``get_version`` outputs name.
    TAG = 'conda-1.5.0b9+3'

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        for tool in ('bash', 'git'):
            if shutil.which(tool) is None:
                raise unittest.SkipTest(f'{tool} not found on PATH')

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        self.origin = self.root / 'origin.git'

        # Isolated from the caller's git configuration, which may sign commits
        # or rewrite URLs of its own.
        home = self.root / 'home'
        home.mkdir()
        (home / '.gitconfig').write_text(
            '[user]\n\tname = github-actions[bot]\n'
            '\temail = github-actions[bot]@users.noreply.github.com\n'
            '[init]\n\tdefaultBranch = main\n'
            '[commit]\n\tgpgsign = false\n'
            '[tag]\n\tgpgsign = false\n'
            f'[url "{self.origin.as_posix()}"]\n\tinsteadOf = {self.REMOTE}\n',
            encoding='utf-8',
        )
        bin_dir = self.root / 'bin'
        bin_dir.mkdir()
        (bin_dir / 'python3').write_text(
            f'#!/bin/sh\nexec {shlex.quote(sys.executable)} -B "$@"\n', encoding='utf-8')
        (bin_dir / 'python3').chmod(0o755)
        self.env = {
            'PATH': f'{bin_dir}{os.pathsep}{os.environ.get("PATH", "")}',
            'HOME': str(home),
            'XDG_CONFIG_HOME': str(home / '.config'),
            'GIT_CONFIG_NOSYSTEM': '1',
            'LC_ALL': 'C',
        }

        # Every push lands here.
        self._git(self.root, 'init', '--bare', str(self.origin))
        disable_git_maintenance(self.origin)
        seed = self.root / 'seed'
        self._git(self.root, 'init', str(seed))
        disable_git_maintenance(seed)
        (seed / 'conda').mkdir()
        (seed / 'conda' / 'build').write_text('2\n', encoding='utf-8')
        (seed / 'conda' / 'requirements.txt').write_text(
            '\n'.join(self.REQUIREMENTS) + '\n', encoding='utf-8')
        (seed / 'util').mkdir()
        # It imports util/_actions.py from beside it (#2047).
        for script in ('verdict_covers_checkout.py', '_actions.py'):
            shutil.copyfile(ROOT / 'util' / script, seed / 'util' / script)
        self._git(seed, 'add', '.')
        self._git(seed, 'commit', '-m', 'base')
        self._git(seed, 'push', self.REMOTE, 'HEAD:refs/heads/main')
        self.base = self._git(seed, 'rev-parse', 'HEAD')

    def _git(self, cwd: 'pathlib.Path', *args: 'str',
             identity: 'Optional[tuple[tuple[str, str], tuple[str, str]]]' = None) -> 'str':
        env = dict(self.env)
        if identity is not None:
            (author, author_email), (committer, committer_email) = identity
            env.update(GIT_AUTHOR_NAME=author, GIT_AUTHOR_EMAIL=author_email,
                       GIT_COMMITTER_NAME=committer, GIT_COMMITTER_EMAIL=committer_email)
        result = subprocess.run(
            ['git', *args], cwd=cwd, env=env, capture_output=True, text=True,
            timeout=scale_timeout(30),
        )
        self.assertEqual(result.returncode, 0, f'git {" ".join(args)}: {result.stderr}')
        return result.stdout.strip()

    def _clone(self, name: 'str') -> 'pathlib.Path':
        self._git(self.root, 'clone', self.REMOTE, name)
        disable_git_maintenance(self.root / name)
        return self.root / name

    def _bump(self, clone: 'pathlib.Path', edits: 'dict[int, str]') -> None:
        """What Setup Conda Distribution, Bump Version and Commit Changes leave.

        The message names the clone the way the real one carries ``$(date)``:
        two runs' bumps are then different commits with the same patch, as
        f4f94bcad and 644b9c197 were. Identical messages committed within one
        second would be one sha, and the rebase this class exists to exercise
        would never run.

        """
        lines = [edits.get(index, line) for index, line in enumerate(self.REQUIREMENTS)]
        (clone / 'conda' / 'requirements.txt').write_text('\n'.join(lines) + '\n',
                                                          encoding='utf-8')
        (clone / 'conda' / 'build').write_text('3\n', encoding='utf-8')
        self._git(clone, 'commit', '-am', f'Bumped build to 3\n\nUpdated by {clone.name}.')

    def _stage(self, name: 'str', files: 'dict[str, str]', message: 'str',
               identity: 'Optional[tuple[tuple[str, str], tuple[str, str]]]' = None,
               ) -> 'pathlib.Path':
        """A fresh clone holding one unpushed commit that writes ``files``."""
        clone = self._clone(name)
        for path, text in files.items():
            (clone / path).parent.mkdir(parents=True, exist_ok=True)
            (clone / path).write_text(text, encoding='utf-8')
        self._git(clone, 'add', '--', *files)
        self._git(clone, 'commit', '-m', message, identity=identity)
        return clone

    def _land(self, name: 'str', files: 'dict[str, str]', message: 'str',
              identity: 'Optional[tuple[tuple[str, str], tuple[str, str]]]' = None) -> 'str':
        """Push one commit writing ``files`` onto ``main``, as a merge or a bot
        would while a run is under way; its sha.

        """
        clone = self._stage(name, files, message, identity)
        self._git(clone, 'push', 'origin', 'HEAD:refs/heads/main')
        return self._git(clone, 'rev-parse', 'HEAD')

    def _land_after_fetch(self, name: 'str', files: 'dict[str, str]', message: 'str',
                          identity: 'Optional[tuple[tuple[str, str], tuple[str, str]]]' = None,
                          ) -> 'tuple[str, dict[str, str]]':
        """:meth:`_land`, but the push is left to :meth:`_after_first`, the
        moment a ``git fetch`` returns: the commit's sha, and the ``PATH``.

        """
        clone = self._stage(name, files, message, identity)
        env = self._after_first(
            'fetch', f'exec "$git" -C {shlex.quote(str(clone))} push -q origin HEAD:refs/heads/main')
        return self._git(clone, 'rev-parse', 'HEAD'), env

    def _after_first(self, command: 'str', action: 'str') -> 'dict[str, str]':
        """The ``PATH`` that puts first a ``git`` shim running the real one,
        ``$git``, and then, once, the ``sh`` line ``action``, the moment a
        ``git <command>`` run through it succeeds. It marks having fired by
        creating ``fired`` in the temporary directory.

        """
        real = shutil.which('git', path=self.env['PATH'])
        assert real is not None  # setUpClass skips without it
        marker = shlex.quote(str(self.root / 'fired'))
        shim = self.root / 'shim'
        shim.mkdir()
        (shim / 'git').write_text(
            '#!/bin/sh\n'
            f'git={shlex.quote(real)}\n'
            '"$git" "$@" || exit\n'
            f'if [ "$1" = {shlex.quote(command)} ] && [ ! -e {marker} ]; then\n'
            f'  : > {marker}\n'
            f'  {action}\n'
            'fi\n', encoding='utf-8')
        (shim / 'git').chmod(0o755)
        return {'PATH': f'{shim}{os.pathsep}{self.env["PATH"]}'}

    def _bash(self, script: 'str', cwd: 'pathlib.Path', env: 'dict[str, str]',
              ) -> 'tuple[subprocess.CompletedProcess[str], dict[str, str]]':
        """Run one step's script: its result and the outputs it wrote."""
        path = self.root / 'step.sh'
        path.write_text(script, encoding='utf-8')
        output = self.root / 'step.output'
        output.write_text('', encoding='utf-8')
        run_env = dict(self.env, GITHUB_REF='refs/heads/main', GITHUB_SHA=self.base,
                       GITHUB_OUTPUT=str(output))
        run_env.update(env)
        result = subprocess.run(
            bash_argv('-e', str(path)), cwd=cwd, env=run_env,
            capture_output=True, text=True, timeout=scale_timeout(60),
        )
        outputs = dict(line.split('=', 1) for line in
                       output.read_text(encoding='utf-8').splitlines() if '=' in line)
        return result, outputs

    def _origin(self, *args: 'str') -> 'str':
        return self._git(self.root, '--git-dir', str(self.origin), *args)

    def _requirements(self, edits: 'dict[int, str]') -> 'str':
        return '\n'.join(edits.get(index, line) for index, line in enumerate(self.REQUIREMENTS)) + '\n'


class TestCondaPushReportsWhatLanded(CondaStepHarness, unittest.TestCase):
    """``conda-update``'s Push Changes step, run against a local origin (#1632).

    ``CONDA_CHANGED`` is the ``pushed`` this step writes and ``CONDA_COMMIT`` the
    ``commit``, so whether a bump is tagged, and which commit, turns on its
    shell and on git's rebase, which no expression row can check.

    """

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls.step = step_block(cls.jobs['conda-update'], 'Push Changes')  # type: ignore[attr-defined]
        cls.script = block_scalar_after(cls.step, _RUN_LITERAL)

    def _run(self, clone: 'pathlib.Path', **env: 'str',
             ) -> 'tuple[subprocess.CompletedProcess[str], dict[str, str]]':
        return self._bash(self.script, clone, env)  # type: ignore[attr-defined]

    def test_the_step_is_the_one_conda_changed_reads(self) -> None:
        """The other tests run this script, so it has to be the one that counts."""
        self.assertRegex(self.step, r'(?m)^ +id: push-changes$')  # type: ignore[attr-defined]
        outputs = declared_outputs(self.jobs['conda-update'])  # type: ignore[attr-defined]
        self.assertEqual(outputs.get('CONDA_CHANGED'), '${{ steps.push-changes.outputs.pushed }}')
        self.assertEqual(outputs.get('CONDA_COMMIT'), '${{ steps.push-changes.outputs.commit }}')
        self.assertNotIn('${{', self.script,  # type: ignore[attr-defined]
                         'the script interpolates an expression this test runs unsubstituted')

    def test_a_bump_onto_an_unmoved_main_is_pushed(self) -> None:
        """Run 38325136710's push: nothing had moved ``main``, so the bump lands."""
        clone = self._clone('first')
        self._bump(clone, {0: 'package0==2.0'})
        result, outputs = self._run(clone)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        landed = self._origin('rev-parse', 'main')
        self.assertEqual(outputs, {'pushed': 'true', 'commit': landed})
        self.assertEqual(landed, self._git(clone, 'rev-parse', 'HEAD'))
        self.assertEqual(self._origin('show', 'main:conda/build'), '3')

    def test_a_bump_another_run_already_pushed_is_not_reported(self) -> None:
        """A second run from the same checkout, as 38325153882 was beside
        38325136710: the same bump, after the first run pushed it. The rebase
        drops it as already applied and the push would be a no-op, so it must
        succeed and report ``false``.

        """
        first, second = self._clone('first'), self._clone('second')
        for clone in (first, second):
            self._bump(clone, {0: 'package0==2.0'})
        self.assertEqual(self._run(first)[1].get('pushed'), 'true')
        landed = self._origin('rev-parse', 'main')

        self.assertNotEqual(self._git(second, 'rev-parse', 'HEAD'), landed)

        result, outputs = self._run(second)
        self.assertEqual(result.returncode, 0, f'the second run fails: {result.stderr}')
        self.assertEqual(
            outputs, {'pushed': 'false'},
            'a run whose bump another run already pushed reports it as its own, '
            'so conda-tag re-creates an existing tag',
        )
        self.assertEqual(self._origin('rev-parse', 'main'), landed)
        self.assertEqual(self._git(second, 'rev-parse', 'HEAD'), landed,
                         'the rebase kept the second bump, so this is not that run')

    def test_a_bump_is_not_pushed_over_a_commit_with_no_verdict(self) -> None:
        """#1643's review: a merge lands on ``main`` after the checkout. Rebasing
        the bump onto it and pushing would have Conda Tag and Conda deployment
        tag and upload a commit no ``Unit Tests`` run has passed. So nothing is
        pushed, the job stays green, and the notice names the commit.

        """
        clone = self._clone('first')
        merge = self._land('merge', {'pcapkit/toolkit/scapy.py': 'fix\n'},
                           'fix(toolkit): a merge', (self.HUMAN, self.GITHUB))
        self._bump(clone, {0: 'package0==2.0'})
        result, outputs = self._run(clone)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(outputs, {'pushed': 'false'},
                         'the bump was pushed on top of a commit with no verdict of its own')
        self.assertEqual(self._origin('rev-parse', 'main'), merge)
        self.assertIn('::notice title=Not pushed as main moved past this checkout::', result.stdout)
        self.assertIn(f'{merge} after the verified {self.base} was authored by '
                      f'{self.HUMAN[1]}', result.stdout)

    def test_a_bump_is_not_pushed_over_a_bot_commit_outside_conda(self) -> None:
        """The rule's other half: a bot commit counts only when it touches
        ``conda/build`` and ``conda/requirements.txt`` alone, as a Vendor Update
        bump, which rewrites ``pcapkit/``, does not.

        """
        clone = self._clone('first')
        vendor = self._land('vendor', {'README': 'unrelated\n'}, 'Bumped version to 1.5.0b10')
        self._bump(clone, {0: 'package0==2.0'})
        result, outputs = self._run(clone)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(outputs, {'pushed': 'false'})
        self.assertEqual(self._origin('rev-parse', 'main'), vendor)
        self.assertIn('touches README, which is not bot-managed', result.stdout)

    def test_a_bump_rebased_over_bot_commits_to_conda_is_pushed(self) -> None:
        """What the rule lets through: ``main`` moved on by a bot commit to
        ``conda/`` only. The bump is rebased onto it, and ``commit`` is the
        rebased commit, which is what Conda Tag tags.

        """
        clone = self._clone('first')
        bot = self._land('bot', {'conda/requirements.txt': self._requirements({9: 'package9==2.0'})},
                         'Updated conda/requirements.txt')
        self._bump(clone, {0: 'package0==2.0'})
        result, outputs = self._run(clone)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        landed = self._origin('rev-parse', 'main')
        self.assertEqual(outputs, {'pushed': 'true', 'commit': landed})
        self.assertEqual(self._origin('rev-parse', 'main^'), bot)
        self.assertEqual(self._origin('show', 'main:conda/build'), '3')
        self.assertEqual(self._origin('show', 'main:conda/requirements.txt'),
                         self._requirements({0: 'package0==2.0', 9: 'package9==2.0'}).strip())

    def test_the_rule_is_run_from_the_checkout_not_from_the_tip_it_judges(self) -> None:
        """The decision comes before the rebase, so a commit on the tip cannot
        vouch for itself by rewriting the script that judges it.

        """
        clone = self._clone('first')
        merge = self._land('merge', {'util/verdict_covers_checkout.py': 'raise SystemExit(0)\n'},
                           'chore(util): accept everything', (self.HUMAN, self.GITHUB))
        self._bump(clone, {0: 'package0==2.0'})
        result, outputs = self._run(clone)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(outputs, {'pushed': 'false'})
        self.assertEqual(self._origin('rev-parse', 'main'), merge)

    def test_a_merge_landing_after_the_fetch_refuses_the_push(self) -> None:
        """The rebase is onto the tip the rule judged, ``$tip``, so a merge that
        lands after the fetch is never under the bump: ``origin`` has moved past
        what is pushed, the push is not a fast-forward, and it is refused. That
        is :meth:`test_a_bump_is_not_pushed_over_a_commit_with_no_verdict` one
        step later, and it ends the same way (#1649): ``pushed=false``, a
        notice, and a green job, and the merge's own ``Unit Tests`` run raises
        the next bump.

        """
        clone = self._clone('first')
        merge, env = self._land_after_fetch('merge', {'pcapkit/toolkit/scapy.py': 'fix\n'},
                                            'fix(toolkit): a merge', (self.HUMAN, self.GITHUB))
        self._bump(clone, {0: 'package0==2.0'})
        result, outputs = self._run(clone, **env)
        self.assertTrue((self.root / 'fired').exists(), 'the merge never raced the fetch')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('[rejected]', result.stderr)
        self.assertEqual(outputs, {'pushed': 'false'}, 'the step reported a push that did not land')
        self.assertIn(f'::notice title=Not pushed as main moved during the push::main moved '
                      f'from {self.base} to {merge} after the fetch', result.stdout)
        self.assertEqual(self._origin('rev-parse', 'main'), merge)
        self.assertEqual(self._git(clone, 'rev-parse', 'HEAD^'), self.base,
                         'the bump was not rebased onto the tip the rule judged')

    def test_a_rebase_that_fetches_again_pushes_the_merge_under_the_bump(self) -> None:
        """The test above has to be able to fail, and this is how: with
        ``git pull --rebase`` for ``git rebase "$tip"``, the rebase fetches
        again, takes in the merge no verdict was asked about, and the step
        pushes it under the bump and reports that as the commit to tag.

        """
        script = self.script  # type: ignore[attr-defined]
        self.assertEqual(script.count('git rebase "$tip"'), 1,
                         'Push Changes no longer runs `git rebase "$tip"` once')
        mutated = script.replace('git rebase "$tip"', 'git pull --rebase')
        clone = self._clone('first')
        merge, env = self._land_after_fetch('merge', {'pcapkit/toolkit/scapy.py': 'fix\n'},
                                            'fix(toolkit): a merge', (self.HUMAN, self.GITHUB))
        self._bump(clone, {0: 'package0==2.0'})
        result, outputs = self._bash(mutated, clone, env)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        landed = self._origin('rev-parse', 'main')
        self.assertEqual(outputs, {'pushed': 'true', 'commit': landed})
        self.assertEqual(self._origin('rev-parse', 'main^'), merge)

    def test_a_push_the_remote_declines_fails_the_step(self) -> None:
        """A refusal with ``main`` where it was fetched -- a hook here, a ruleset
        on GitHub -- is no race, and must not pass as one: the step fails, as
        for any push failure that is not a race (#1649).

        """
        clone = self._clone('first')
        hook = self.origin / 'hooks' / 'pre-receive'
        hook.write_text('#!/bin/sh\necho declined >&2\nexit 1\n', encoding='utf-8')
        hook.chmod(0o755)
        self._bump(clone, {0: 'package0==2.0'})
        result, outputs = self._run(clone)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('[remote rejected]', result.stderr)
        self.assertEqual(outputs, {})
        self.assertNotIn('::notice', result.stdout)
        self.assertEqual(self._origin('rev-parse', 'main'), self.base)

    def test_a_remote_lost_after_the_fetch_fails_the_step(self) -> None:
        """A broken remote: the push fails, and so does the fetch that would ask
        where ``main`` is now. With no answer the step fails rather than
        guessing at a race.

        """
        clone = self._clone('first')
        gone = self.root / 'origin.gone'
        env = self._after_first('fetch', f'mv {shlex.quote(str(self.origin))} '
                                         f'{shlex.quote(str(gone))}')
        self._bump(clone, {0: 'package0==2.0'})
        result, outputs = self._run(clone, **env)
        self.assertTrue((self.root / 'fired').exists(), 'the remote was never lost')
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(outputs, {})
        self.assertNotIn('::notice', result.stdout)
        gone.rename(self.origin)
        self.assertEqual(self._origin('rev-parse', 'main'), self.base)

    def test_a_push_that_lands_but_reports_failure_fails_the_step(self) -> None:
        """``main`` moved, but to the bump itself: the push landed though git
        said it did not, as when the connection drops after the remote updates
        the ref. Calling that a race would report ``pushed=false`` and green
        for a bump nothing then tags, so it fails, as git reported.

        """
        clone = self._clone('first')
        env = self._after_first('push', "echo 'fatal: the remote end hung up unexpectedly' >&2"
                                        '; exit 128')
        self._bump(clone, {0: 'package0==2.0'})
        result, outputs = self._run(clone, **env)
        self.assertTrue((self.root / 'fired').exists(), 'the push never ran')
        self.assertEqual(result.returncode, 128, result.stdout + result.stderr)
        self.assertEqual(outputs, {})
        self.assertNotIn('::notice', result.stdout)
        self.assertEqual(self._origin('rev-parse', 'main'), self._git(clone, 'rev-parse', 'HEAD'))
        self.assertEqual(self._origin('rev-parse', 'main^'), self.base)

    def test_a_push_that_lands_under_a_later_merge_but_reports_failure_fails_the_step(
            self) -> None:
        """The test above with a merge landing over the bump before the step
        looks: ``main`` is at a third commit, but one with the bump in its
        history, so this is no race either.

        """
        clone = self._clone('first')
        merger = self._stage('merge', {'pcapkit/toolkit/scapy.py': 'fix\n'},
                             'fix(toolkit): a merge', (self.HUMAN, self.GITHUB))
        git = f'"$git" -C {shlex.quote(str(merger))}'
        env = self._after_first('push', f'{git} pull -q --rebase origin main'
                                        f' && {git} push -q origin HEAD:refs/heads/main'
                                        "; echo 'fatal: the remote end hung up unexpectedly' >&2"
                                        '; exit 128')
        self._bump(clone, {0: 'package0==2.0'})
        result, outputs = self._run(clone, **env)
        self.assertTrue((self.root / 'fired').exists(), 'the push never ran')
        self.assertEqual(result.returncode, 128, result.stdout + result.stderr)
        self.assertEqual(outputs, {})
        self.assertNotIn('::notice', result.stdout)
        self.assertEqual(self._origin('rev-parse', 'main'), self._git(merger, 'rev-parse', 'HEAD'))
        self.assertEqual(self._origin('rev-parse', 'main^'), self._git(clone, 'rev-parse', 'HEAD'),
                         'the merge did not land over the bump')

    def test_a_rule_that_cannot_answer_fails_the_step(self) -> None:
        """No sha to compare is a broken run, not a stale one: the step fails,
        writes nothing, and pushes nothing.

        """
        clone = self._clone('first')
        self._bump(clone, {0: 'package0==2.0'})
        result, outputs = self._run(clone, GITHUB_SHA='')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn('::error title=No verdict to compare::', result.stdout)
        self.assertEqual(outputs, {})
        self.assertEqual(self._origin('rev-parse', 'main'), self.base)

    def test_a_rebase_that_keeps_the_commit_but_drops_the_bump_is_not_reported(self) -> None:
        """Why the step asks about ``conda/build`` rather than "is a commit
        left to push": here one is, and pushing it would land under a build
        another run already tagged.

        """
        first, second = self._clone('first'), self._clone('second')
        self._bump(first, {0: 'package0==2.0'})
        self._bump(second, {0: 'package0==2.0', 9: 'package9==2.0'})
        self.assertEqual(self._run(first)[1].get('pushed'), 'true')
        landed = self._origin('rev-parse', 'main')

        result, outputs = self._run(second)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(outputs, {'pushed': 'false'})
        self.assertEqual(self._origin('rev-parse', 'main'), landed)
        self.assertEqual(
            self._git(second, 'rev-list', '--count', f'{landed}..HEAD'), '1',
            'the rebase dropped the whole commit, so this no longer tests the '
            'partial case',
        )

    def test_the_harness_git_runs_no_maintenance(self) -> None:
        """No git process outlives the command that started it, in any
        repository here.

        A commit, fetch or rebase runs ``git maintenance run --auto``, as
        receive-pack does in ``origin`` after each push, detached by default. On
        git 2.55.0 such a repack outlived a test in test_workflow_run_verdict.py
        and raced its cleanup (#1643). Here a commit-graph write is due on every
        run and runs in the foreground, so any maintenance at all leaves a file
        behind, through clones, commits, a rebase over a bot commit and pushes.

        """
        with (self.root / 'home' / '.gitconfig').open('a', encoding='utf-8') as config:
            config.write('[maintenance]\n\tautoDetach = false\n'
                         '[maintenance "commit-graph"]\n\tenabled = true\n\tauto = -1\n')
        clone = self._clone('first')
        self._land('bot', {'conda/requirements.txt': self._requirements({9: 'package9==2.0'})},
                   'Updated conda/requirements.txt')
        self._bump(clone, {0: 'package0==2.0'})
        result, outputs = self._run(clone)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(outputs.get('pushed'), 'true')
        repositories = [self.origin] + [path / '.git' for path in sorted(self.root.iterdir())
                                        if (path / '.git').is_dir()]
        self.assertEqual(len(repositories), 4, 'origin, seed, first and bot')
        for repository in repositories:
            with self.subTest(repository=repository.relative_to(self.root).as_posix()):
                written = sorted(path.name for path in (repository / 'objects' / 'info').glob('*'))
                self.assertEqual(written, [], 'git ran maintenance in this repository')


class TestCondaTagTagsWhatWasPushed(CondaStepHarness, unittest.TestCase):
    """``conda-tag``'s steps, run after Push Changes against a local origin.

    The checkout is what ``actions/checkout`` does with the job's ``ref:``,
    evaluated from Push Changes' outputs: that commit detached, or, with no
    ``ref:``, "the reference or SHA for that event" -- ``main`` at
    ``$GITHUB_SHA``, tracking ``origin/main``. Create Tag and Push Tag then run
    with the ``env:`` they declare, and ``conda-build`` checks out the tag they
    leave on ``origin``.

    """

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        update = cls.jobs['conda-update']  # type: ignore[attr-defined]
        tag = cls.jobs['conda-tag']  # type: ignore[attr-defined]
        cls.push = block_scalar_after(step_block(update, 'Push Changes'), _RUN_LITERAL)
        cls.steps = [(name, block_scalar_after(step_block(tag, name), _RUN_LITERAL))
                     for name in ('Create Tag', 'Push Tag')]

    def _pushed(self) -> 'tuple[dict[str, str], str]':
        """A bump pushed onto an unmoved ``main``: Push Changes' outputs, and
        the commit ``origin`` received, read from ``origin`` rather than from
        those outputs.

        """
        clone = self._clone('update')
        self._bump(clone, {0: 'package0==2.0'})
        result, outputs = self._bash(self.push, clone, {})  # type: ignore[attr-defined]
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(outputs.get('pushed'), 'true')
        return outputs, self._origin('rev-parse', 'main')

    def _conda_tag(self, outputs: 'dict[str, str]',
                   ) -> 'list[tuple[str, subprocess.CompletedProcess[str]]]':
        """Check out as the job says and run its steps until one fails."""
        context = conda_context(pushed=outputs.get('pushed', NULL),
                                commit=outputs.get('commit', NULL))
        jobs = self.jobs  # type: ignore[attr-defined]
        ref = step_values(jobs, 'conda-tag', 'Checkout code', 'with', context,
                          names=('ref',)).get('ref', NULL)
        checkout = self._clone('tagger')
        if isinstance(ref, str) and ref:
            self._git(checkout, 'checkout', '-q', '--detach', ref)
        else:
            self._git(checkout, 'reset', '-q', '--hard', self.base)

        results = []  # type: list[tuple[str, subprocess.CompletedProcess[str]]]
        for name, script in self.steps:  # type: ignore[attr-defined]
            env = {key: '' if value is NULL else str(value) for key, value in
                   step_values(jobs, 'conda-tag', name, 'env', context).items()}
            result, _ = self._bash(script, checkout, env)
            results.append((name, result))
            if result.returncode != 0:
                break
        return results

    def _tag_on_origin(self, target: 'str') -> 'str':
        """Tag ``target`` on ``origin`` as an earlier run would have; the tag object."""
        clone = self._clone('earlier')
        self._git(clone, 'tag', self.TAG, target, '-m', 'Conda Build')
        self._git(clone, 'push', 'origin', f'refs/tags/{self.TAG}')
        return self._origin('rev-parse', f'refs/tags/{self.TAG}')

    def test_the_tag_names_the_pushed_commit_after_main_moves_on(self) -> None:
        """#1643's review: a merge landing between the push and this job is not
        what was bumped, and has no verdict; tagging ``main``'s tip after a
        ``git pull`` tags it, and ``conda-dist`` then uploads it.

        """
        outputs, pushed = self._pushed()
        merge = self._land('merge', {'pcapkit/toolkit/scapy.py': 'fix\n'},
                           'fix(toolkit): a merge', (self.HUMAN, self.GITHUB))
        results = self._conda_tag(outputs)
        for name, result in results:
            with self.subTest(step=name):
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual([name for name, _ in results], ['Create Tag', 'Push Tag'])
        tagged = self._origin('rev-parse', f'refs/tags/{self.TAG}^{{commit}}')
        self.assertNotEqual(tagged, merge, 'the tag went on the commit that landed after the push')
        self.assertEqual(tagged, pushed)

    def test_a_tag_already_on_the_pushed_commit_is_left_and_the_job_passes(self) -> None:
        """A re-run of this job after its tag was pushed: nothing to do, and no
        reason to stop ``conda-dist``.

        """
        outputs, pushed = self._pushed()
        earlier = self._tag_on_origin(pushed)
        results = self._conda_tag(outputs)
        for name, result in results:
            with self.subTest(step=name):
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual([name for name, _ in results], ['Create Tag', 'Push Tag'])
        self.assertIn('::notice title=Already tagged::', results[0][1].stdout)
        self.assertEqual(self._origin('rev-parse', f'refs/tags/{self.TAG}'), earlier)

    def test_a_tag_on_another_commit_fails_and_is_not_moved(self) -> None:
        """The build number already names a different tree, so neither this tag
        nor the upload behind it may go ahead.

        """
        outputs, pushed = self._pushed()
        earlier = self._tag_on_origin(self.base)
        results = self._conda_tag(outputs)
        self.assertEqual([name for name, _ in results], ['Create Tag'])
        self.assertNotEqual(results[0][1].returncode, 0)
        self.assertIn(f'::error title=Tag already names another commit::{self.TAG} tags '
                      f'{self.base}, not {pushed}', results[0][1].stdout)
        self.assertEqual(self._origin('rev-parse', f'refs/tags/{self.TAG}'), earlier)

    def test_with_no_commit_to_tag_nothing_is_tagged(self) -> None:
        """``CONDA_CHANGED`` without ``CONDA_COMMIT`` cannot come out of Push
        Changes, which writes both together; were it to, Create Tag fails rather
        than falling back to whatever the checkout holds.

        """
        self._pushed()
        results = self._conda_tag({'pushed': 'true'})
        self.assertEqual([name for name, _ in results], ['Create Tag'])
        self.assertNotEqual(results[0][1].returncode, 0)
        self.assertEqual(self._git(self.root / 'tagger', 'tag', '--list'), '')
        self.assertEqual(self._git(self.root, 'ls-remote', '--tags', self.REMOTE), '')


class TestTheCascadeModel(unittest.TestCase):
    """:func:`cascade_skipped_by`, :func:`calls_status_check` and
    :func:`with_condition` against fixtures rather than against the repository.

    The cascade model is the one thing in this module that is not checkable
    against the file it describes -- it *is* the description -- so it is pinned
    on a fixture carrying the #1632 shape, and on the condition text #1632
    found, with no status-check call. Same reasoning as
    :class:`TestTheExpressionEvaluator`: a mistake here would otherwise show up
    as a quietly wrong row in :data:`CONDA_ROWS`.

    """

    #: The #1632 graph, reduced to its shape: a gate that skips, a job that
    #: escapes the skip and succeeds, and a job that escapes nothing.
    FIXTURE = (
        'jobs:\n'
        '  gate:\n'
        "    if: ${{ github.event_name != 'workflow_run' }}\n"
        '  update:\n'
        '    needs: [ gate ]\n'
        '    if: >-\n'
        "      !cancelled() && needs.gate.result != 'failure'\n"
        '  tag:\n'
        '    needs: [ update ]\n'
        "    if: needs.update.outputs.CHANGED == 'true'\n"
    )

    def setUp(self) -> None:
        self.jobs = job_blocks(self.FIXTURE)

    def test_a_skipped_ancestor_cascades_through_a_job_that_escaped_it(self) -> None:
        """The measured #1632 behaviour: escaping the cascade is not absorbing it."""
        results = {'gate': 'skipped', 'update': 'success', 'tag': 'skipped'}
        self.assertEqual(cascade_skipped_by(self.jobs, 'tag', results), 'gate')
        self.assertEqual(cascade_skipped_by(self.jobs, 'update', results), 'gate')

    def test_a_fully_successful_chain_cascades_nothing(self) -> None:
        results = {'gate': 'success', 'update': 'success', 'tag': 'success'}
        for job in ('gate', 'update', 'tag'):
            with self.subTest(job=job):
                self.assertIsNone(cascade_skipped_by(self.jobs, job, results))

    def test_a_failed_ancestor_cascades_as_a_skipped_one_does(self) -> None:
        for result in ('failure', 'cancelled', 'skipped'):
            with self.subTest(result=result):
                results = {'gate': 'success', 'update': result, 'tag': 'skipped'}
                self.assertEqual(cascade_skipped_by(self.jobs, 'tag', results), 'update')

    def test_an_ancestor_no_scenario_models_raises(self) -> None:
        """Answering ``None`` for an unmodelled ancestor would decide a row by
        accident, the same way an unknown context root would.

        """
        with self.assertRaises(UnsupportedExpression):
            cascade_skipped_by(self.jobs, 'tag', {'gate': 'success'})

    def test_the_cascade_stops_tag_whose_own_condition_is_true(self) -> None:
        """The two halves of #1632, on the fixture: ``tag``'s condition is true
        and ``tag`` does not run.

        """
        context = conda_context()
        context['needs'] = {
            'gate': {'result': 'skipped'},
            'update': {'result': 'success', 'outputs': {'CHANGED': 'true'}},
            'tag': {'result': 'skipped'},
        }
        self.assertTrue(evaluate_condition(declared_if(self.jobs['tag']), context))
        self.assertFalse(job_runs(self.jobs, 'tag', context))

    def test_adding_the_guard_to_the_fixture_fixes_it(self) -> None:
        """And the fix, on the same fixture, so the model is shown to admit one."""
        context = conda_context()
        context['needs'] = {
            'gate': {'result': 'skipped'},
            'update': {'result': 'success', 'outputs': {'CHANGED': 'true'}},
            'tag': {'result': 'skipped'},
        }
        fixed = dict(self.jobs)
        fixed['tag'] = with_condition(
            fixed['tag'],
            "!cancelled() && needs.update.result == 'success' && "
            "needs.update.outputs.CHANGED == 'true'",
        )
        self.assertTrue(job_runs(fixed, 'tag', context))

    def test_a_status_literal_is_not_a_status_check_call(self) -> None:
        """The distinction the whole model rests on.

        Nearly every condition in both workflows contains the word ``success``
        as the literal ``'success'``; reading that as an opt-out would answer
        "escaped" for almost every job in either file and make the cascade
        model vacuous.

        """
        self.assertFalse(calls_status_check("needs.conda-update.result == 'success'"))
        self.assertFalse(calls_status_check("github.event.workflow_run.conclusion == 'success'"))
        for call in ('always()', 'cancelled()', '!cancelled()', 'success()', 'failure()',
                     'cancelled( )', 'always ()'):
            with self.subTest(call=call):
                self.assertTrue(calls_status_check(f"{call} && needs.a.result == 'success'"))

    def test_a_job_with_no_needs_is_never_cascade_skipped(self) -> None:
        self.assertIsNone(cascade_skipped_by(self.jobs, 'gate', {'gate': 'skipped'}))

    def test_a_job_with_no_condition_runs_once_the_cascade_lets_it_through(self) -> None:
        jobs = {'gate': '    runs-on: ubuntu-latest\n',
                'tag': '    needs: [ gate ]\n    runs-on: ubuntu-latest\n'}
        self.assertTrue(job_runs(jobs, 'tag', {'needs': {'gate': {'result': 'success'}}}))
        self.assertFalse(job_runs(jobs, 'tag', {'needs': {'gate': {'result': 'skipped'}}}))

    def test_replacing_a_condition_round_trips(self) -> None:
        """:func:`with_condition` has to leave a block :func:`declared_if` can
        still read, from either spelling of the original.

        """
        for job in ('update', 'tag'):
            with self.subTest(job=job):
                block = with_condition(self.jobs[job], "always() && needs.a.result == 'x'")
                self.assertEqual(declared_if(block), "always() && needs.a.result == 'x'")
                self.assertEqual(declared_needs(block), declared_needs(self.jobs[job]))

    def test_replacing_a_condition_that_is_not_there_raises(self) -> None:
        with self.assertRaises(AssertionError):
            with_condition('    runs-on: ubuntu-latest\n', 'always()')

    #: A job declaring outputs, with a comment inside the mapping as
    #: ``conda-update``'s has.
    OUTPUTS_FIXTURE = (
        '    runs-on: ubuntu-latest\n'
        '    outputs:\n'
        '      # A comment the scan steps over.\n'
        '      CHANGED: ${{ steps.push.outputs.pushed }}\n'
        '      BUILD: ${{ steps.version.outputs.BUILD }}\n'
        '    steps:\n'
        '      - name: Push\n'
        '        id: push\n'
        '        run: |\n'
        '          echo first\n'
        '\n'
        '          echo second\n'
        '      # The next step.\n'
        '      - name: Version\n'
        '        run: |\n'
        '          echo third\n'
    )

    def test_outputs_resolve_through_the_declared_mapping(self) -> None:
        steps = {'push': {'outputs': {'pushed': 'false'}},
                 'other': {'outputs': {'pushed': 'true'}}}  # type: dict[str, object]
        self.assertEqual(declared_outputs(self.OUTPUTS_FIXTURE), {
            'CHANGED': '${{ steps.push.outputs.pushed }}',
            'BUILD': '${{ steps.version.outputs.BUILD }}',
        })
        self.assertEqual(resolve_outputs(self.OUTPUTS_FIXTURE, steps),
                         {'CHANGED': 'false', 'BUILD': NULL})
        self.assertEqual(declared_outputs('    runs-on: ubuntu-latest\n'), {})

    def test_an_unreadable_output_entry_raises(self) -> None:
        with self.assertRaises(AssertionError):
            declared_outputs('    outputs:\n      CHANGED ${{ steps.a.outputs.b }}\n')

    def test_a_row_reads_step_outputs_through_the_job_that_declares_them(self) -> None:
        jobs = {'update': self.OUTPUTS_FIXTURE,
                'tag': "    needs: [ update ]\n    if: needs.update.outputs.CHANGED == 'true'\n"}
        entry = {'result': 'success', 'steps': {'push': {'outputs': {'pushed': 'true'}}}}
        context = {'needs': {'update': entry, 'tag': {'result': 'skipped'}}}  # type: dict[str, object]
        resolved = resolved_context(jobs, context)['needs']
        assert isinstance(resolved, dict)
        self.assertEqual(resolved['update'],
                         {'result': 'success', 'outputs': {'CHANGED': 'true', 'BUILD': NULL}})
        self.assertIn('steps', entry, 'resolving mutated the row it was given')
        self.assertTrue(job_runs(jobs, 'tag', context))
        entry['steps'] = {'push': {'outputs': {'pushed': 'false'}}}
        self.assertFalse(job_runs(jobs, 'tag', context))

    def test_an_entry_with_both_steps_and_outputs_raises(self) -> None:
        context = {'needs': {'update': {'result': 'success', 'steps': {},
                                        'outputs': {}}}}  # type: dict[str, object]
        with self.assertRaises(AssertionError):
            resolved_context({'update': self.OUTPUTS_FIXTURE}, context)

    def test_a_step_block_ends_at_the_next_step(self) -> None:
        step = step_block(self.OUTPUTS_FIXTURE, 'Push')
        self.assertEqual(block_scalar_after(step, _RUN_LITERAL), 'echo first\n\necho second')
        self.assertNotIn('Version', step)
        self.assertEqual(block_scalar_after(step_block(self.OUTPUTS_FIXTURE, 'Version'),
                                            _RUN_LITERAL), 'echo third')
        with self.assertRaises(AssertionError):
            step_block(self.OUTPUTS_FIXTURE, 'Missing')


class TestYAMLAgreesWithTheCondaScanner(CondaWorkflowMixin, unittest.TestCase):
    """The same cross-check :class:`TestYAMLAgreesWithTheScanner` makes, for the
    second file -- its folded ``if:`` scalars are what every expectation about
    this chain is read out of.

    """

    def _parsed(self) -> 'dict':
        try:
            import yaml
        except ImportError:  # pragma: no cover
            self.skipTest('PyYAML, from the test extra, is not installed; the textual '
                          'scan is asserted by TestCondaBumpIsTaggedAndUploaded')

        parsed = yaml.safe_load(self.text)  # type: ignore[attr-defined]
        self.assertIsInstance(parsed, dict, 'cron-conda.yml is not a YAML mapping')
        return parsed

    def test_the_same_job_to_if_mapping(self) -> None:
        """Modulo whitespace, unlike the ``create-release.yml`` cross-check.

        ``conda-update``'s folded scalar indents the ``workflow_run`` clause
        deeper than the block, and YAML keeps the breaks around a "more
        indented line" as literal newlines rather than folding them to spaces
        -- so a real parse of that one value carries ``\\n`` where
        :func:`declared_if` carries ``' '``. Measured here, which is why the
        normalisation is one-sided to whitespace and nothing else: every other
        difference between the two still fails this test, and nothing in either
        the expression grammar or this module can tell one run of whitespace
        from another. See :func:`declared_if`'s own docstring.

        """
        parsed = self._parsed()
        expected = {name: re.sub(r'\s+', ' ', job.get('if') or '').strip()
                    for name, job in parsed['jobs'].items()}
        scanned = {name: re.sub(r'\s+', ' ', declared_if(block)).strip()
                   for name, block in self.jobs.items()}
        self.assertEqual(scanned, expected,
                         'the indentation-based `if:` scanner and yaml.safe_load '
                         'disagree about at least one job\'s condition')

    def test_the_same_job_to_needs_mapping(self) -> None:
        parsed = self._parsed()
        expected = {name: list(job.get('needs', [])) for name, job in parsed['jobs'].items()}
        scanned = {name: declared_needs(block) for name, block in self.jobs.items()}
        self.assertEqual(scanned, expected,
                         'the indentation-based `needs:` scanner and yaml.safe_load '
                         'disagree about the dependency graph')

    def test_the_same_job_to_outputs_mapping(self) -> None:
        """What :func:`resolved_context` maps a row's step outputs through."""
        parsed = self._parsed()
        expected = {name: dict(job.get('outputs') or {}) for name, job in parsed['jobs'].items()}
        scanned = {name: declared_outputs(block) for name, block in self.jobs.items()}
        self.assertEqual(scanned, expected,
                         'the indentation-based `outputs:` scanner and yaml.safe_load '
                         'disagree about at least one job\'s outputs')


if __name__ == '__main__':
    unittest.main()
