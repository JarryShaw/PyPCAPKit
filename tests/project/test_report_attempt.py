# -*- coding: utf-8 -*-
"""#3985, #3987: each ``discussion`` job posts the report of the attempt whose job wrote it.

A re-run that skips a job keeps that job's outputs from the previous attempt, and a
re-run job sets its own. So the job writing the report, as :data:`WORKFLOWS` names it,
names in its ``report-attempt`` output the attempt it uploaded the report from, empty where
it uploaded none, and ``discussion`` posts that attempt's report, or none, so
:file:`util/discussion_report.py` warns. The highest attempt's report would post an
earlier attempt's under the result of a re-run that wrote none
(JarryShaw/DictDumper#451).

* :class:`TestTheOutput` evaluates ``report-attempt``: the attempt where the upload
  set an ``artifact-id``, which upload-artifact leaves empty unless it uploaded.
* :class:`TestThePick` runs ``Pick the latest attempt's report`` under ``bash`` over
  the layout download-artifact writes, through each history of re-runs, with
  ``needs`` as the producing job's last run left it.

The source distribution does not ship :file:`.github/`, so each skips there.

"""

from __future__ import annotations

import os
import pathlib
import re
import subprocess  # nosec: B404
import tempfile
import unittest
from typing import TYPE_CHECKING

from tests import _workflows
from tests._steps import BASH
from tests._support import bash_argv

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): reads the workflow files and runs their scripts, a question about the tree.
__tier__ = 'LATEST'

#: Each workflow posting a report: the job writing it, the artifact's name before its
#: attempt, the file it holds, which the post step reads from ``report/``, and the step
#: uploading it.
WORKFLOWS = {
    'benchmark.yml': ('benchmark', 'benchmark-out', 'report.md', 'Upload the results'),
    'ci-timing.yml': ('report', 'ci-timing-report', 'report.md', 'Upload the report'),
    'cron-conda.yml': ('conda-update', 'conda-report', 'conda-report.md', 'Upload the run report'),
    'cron-python-versions.yml': ('detect', 'python-versions-report', 'python-versions-report.md',
                                 'Upload the run report'),
    'cron-vendor.yml': ('vendor-update', 'vendor-report', 'vendor-report.md', 'Upload the run report'),
    'lint.yml': ('lint', 'lint-report', 'lint-report.md', 'Upload the run report'),
}
PICK = "Pick the latest attempt's report"
#: A token of an expression: a quoted literal, a name or property path, an operator, a
#: bracket or a comma.
TOKEN = re.compile(r"\s*('(?:[^']|'')*'|[A-Za-z_][\w.-]*|!=|==|[(),])")
#: What the producing job did in an attempt.
UPLOADED = 'uploaded its report'
FAILED = 'wrote its report, but the upload failed'
CUT = 'stopped before its report steps'
SKIPPED = 'was not re-run'
#: Histories of a run, by attempt, and the attempt whose report it posts: the one whose
#: producing job ran last, or none where that run uploaded none.
HISTORIES = (
    ((UPLOADED,), 1),
    ((FAILED,), None),
    ((CUT,), None),
    # The producing job re-ran and wrote none: none, not attempt 1's.
    ((UPLOADED, FAILED), None),
    ((UPLOADED, CUT), None),
    # Only `discussion` re-ran: attempt 1's, which the run still holds.
    ((UPLOADED, SKIPPED), 1),
    # Both wrote one: the latest.
    ((UPLOADED, UPLOADED), 2),
    ((CUT, UPLOADED), 2),
    ((CUT, SKIPPED), None),
    ((UPLOADED, UPLOADED, FAILED), None),
    ((UPLOADED, UPLOADED, SKIPPED), 2),
    ((UPLOADED, CUT, SKIPPED), None),
    ((UPLOADED, CUT, UPLOADED), 3),
)


def evaluate(expression: 'str', context: 'dict[str, Any]') -> 'str | bool':
    """``${{ ... }}``, as the runner evaluates it, for the forms the steps here use.

    Literals, property paths, ``==`` and ``!=`` between two, and ``case()``. A path
    naming nothing is the empty string, as GitHub documents, which is also how an
    output left unset reads. Strings compare ignoring case, as GitHub's do.

    """
    found = re.fullmatch(r'\$\{\{(.*)\}\}', expression.strip(), re.S)
    if found is None:
        raise ValueError(f'{expression!r} is not one expression')
    text, tokens, index = found[1].rstrip(), [], 0
    while index < len(text):
        match = TOKEN.match(text, index)
        if match is None:
            raise ValueError(f'{expression!r} has a form this evaluator does not read')
        tokens.append(match[1])
        index = match.end()

    def operand(at: 'int') -> 'tuple[str | bool, int]':
        token = tokens[at]
        if token == 'case' and tokens[at + 1:at + 2] == ['(']:
            args, at = [], at + 2
            while True:
                arg, at = comparison(at)
                args.append(arg)
                at += 1
                if tokens[at - 1] == ')':
                    break
            if len(args) % 2 == 0 or any(not isinstance(pred, bool) for pred in args[:-1:2]):
                raise ValueError(f'{expression!r} calls case() with no default or a predicate not a comparison')
            return next((value for pred, value in zip(args[:-1:2], args[1::2]) if pred), args[-1]), at
        if token.startswith("'"):
            return token[1:-1].replace("''", "'"), at + 1
        value = context  # type: Any
        for key in token.split('.'):
            value = value.get(key, '') if isinstance(value, dict) else ''
        return value, at + 1

    def comparison(at: 'int') -> 'tuple[str | bool, int]':
        left, at = operand(at)
        if tokens[at:at + 1] in (['=='], ['!=']):
            right, after = operand(at + 1)
            equal = str(left).casefold() == str(right).casefold()
            return equal if tokens[at] == '==' else not equal, after
        return left, at

    result, end = comparison(0)
    if end != len(tokens):
        raise ValueError(f'{expression!r} has a form this evaluator does not read')
    return result


def documents() -> 'dict[str, Any]':
    """Each posting workflow, parsed, or the caller skipped where :file:`.github/` is not shipped."""
    if not _workflows.WORKFLOWS.is_dir():
        raise unittest.SkipTest('.github/ is not shipped in the source distribution')
    return {name: _workflows.load(name) for name in WORKFLOWS}


def named(document: 'dict[str, Any]', job_id: 'str', name: 'str') -> 'dict[str, Any]':
    """The one step of ``job_id`` named ``name``."""
    [step] = [entry for entry in document['jobs'][job_id]['steps'] if entry.get('name') == name]
    return step


class TestEvaluate(unittest.TestCase):
    """The evaluator reads what the steps here use, and refuses the rest."""

    def test_the_forms_it_reads(self) -> None:
        context = {'a': {'b-c': 'X'}}
        self.assertEqual(evaluate("${{ case(a.b-c != '', 'yes', 'no') }}", context), 'yes')
        self.assertEqual(evaluate("${{ case(a.d == 'x', 'yes', a.b-c == 'x', 'it''s', 'no') }}", context), "it's")
        self.assertEqual(evaluate("${{ case(a.d != '', a.b-c, '') }}", context), '')
        self.assertEqual(evaluate('${{ a.b-c }}', context), 'X')
        self.assertEqual(evaluate('${{ a.b-c.d }}', context), '')

    def test_any_other_form_is_refused(self) -> None:
        for expression in ("a.b != ''", "${{ a.b && 'x' }}", "${{ case(a.b, 'x', '') }}",
                           "${{ case(a.b == 'x', 'y') }}", "${{ a.b 'x' }}"):
            with self.subTest(expression=expression), self.assertRaises(ValueError):
                evaluate(expression, {})


@unittest.skipUnless(_workflows.HAS_YAML, _workflows.NO_YAML)
class TestTheOutput(unittest.TestCase):
    """The producing job's ``report-attempt``: the attempt it uploaded its report from, or empty."""

    def setUp(self) -> None:
        self.documents = documents()

    def test_it_is_the_attempt_the_upload_ran_in_and_empty_without_an_artifact(self) -> None:
        for name, (producer, stem, _, uploader) in sorted(WORKFLOWS.items()):
            job = self.documents[name]['jobs'][producer]
            [upload] = [step for step in job['steps'] if step.get('id') == 'upload-report']
            with self.subTest(workflow=name):
                self.assertEqual(upload['name'], uploader)
                self.assertTrue(_workflows.pinned(upload['uses'], 'actions/upload-artifact'), upload['uses'])
                self.assertEqual(upload['with']['name'], f'{stem}-${{{{ github.run_attempt }}}}')
                for steps, expected in (({'run-report': {'outputs': {'status': 'success'}},
                                          'upload-report': {'outputs': {'artifact-id': '4815'}}}, '3'),
                                        ({'run-report': {'outputs': {'status': 'success'}},
                                          'upload-report': {'outputs': {}}}, ''),
                                        ({}, '')):
                    with self.subTest(steps=steps):
                        context = {'steps': steps, 'github': {'run_attempt': '3'}}
                        self.assertEqual(evaluate(job['outputs']['report-attempt'], context), expected)


@unittest.skipUnless(_workflows.HAS_YAML, _workflows.NO_YAML)
@unittest.skipIf(not BASH or os.name == 'nt', 'needs bash and a POSIX shell')
class TestThePick(unittest.TestCase):
    """``Pick the latest attempt's report`` posts the report of the attempt its producing job names."""

    def setUp(self) -> None:
        self.documents = documents()
        tmp = tempfile.TemporaryDirectory(prefix='pcapkit-3985-')  # pylint: disable=consider-using-with
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name)

    def needs(self, name: 'str', history: 'tuple[str, ...]') -> 'tuple[dict[str, Any], tuple[int, ...]]':
        """The ``needs`` context the producing job's last run leaves, and the attempts whose report the run holds."""
        producer, *_ = WORKFLOWS[name]
        last = max(attempt for attempt, event in enumerate(history, 1) if event != SKIPPED)
        steps = {}  # type: dict[str, Any]
        if history[last - 1] in (UPLOADED, FAILED):
            steps['run-report'] = {'outputs': {'status': 'success'}}
            steps['upload-report'] = {'outputs': {'artifact-id': '4815'} if history[last - 1] == UPLOADED else {}}
        output = evaluate(self.documents[name]['jobs'][producer]['outputs']['report-attempt'],
                          {'steps': steps, 'github': {'run_attempt': str(last)}})
        # An empty output is not set.
        outputs = {'report-attempt': output} if output else {}
        held = tuple(attempt for attempt, event in enumerate(history, 1) if event == UPLOADED)
        return {producer: {'result': 'success', 'outputs': outputs}}, held

    def post(self, name: 'str', needs: 'dict[str, Any]', held: 'tuple[int, ...]', run_attempt: 'int',
             work: 'pathlib.Path') -> 'int | None':
        """The attempt whose report the pick leaves where the post reads it, or ``None``."""
        _, stem, file, _ = WORKFLOWS[name]
        steps = self.documents[name]['jobs']['discussion']['steps']
        pick = named(self.documents[name], 'discussion', PICK)
        download = steps[steps.index(pick) - 1]
        self.assertTrue(_workflows.pinned(download['uses'], 'actions/download-artifact'), download['uses'])
        self.assertEqual(download['with'], {'pattern': f'{stem}-*', 'path': 'report'})
        workspace = work / 'workspace'
        workspace.mkdir(parents=True)
        # download-artifact writes a lone match into `path` itself and each of
        # several into `path/<name>`; with none, it fails and writes nothing.
        root = workspace / 'report'
        for attempt in held:
            part = root / f'{stem}-{attempt}' if len(held) > 1 else root
            part.mkdir(parents=True, exist_ok=True)
            (part / file).write_text(f'{attempt}\n', encoding='utf-8')
        context = {'needs': needs, 'github': {'run_attempt': str(run_attempt)}}
        env = {'PATH': os.environ.get('PATH', ''), 'LC_ALL': 'C', 'GITHUB_RUN_ATTEMPT': str(run_attempt),
               **{key: str(evaluate(value, context)) for key, value in pick['env'].items()}}
        script = work / 'step.sh'
        script.write_text(pick['run'], encoding='utf-8')
        result = subprocess.run(bash_argv('-e', str(script), executable=str(BASH)),  # nosec: B603
                                cwd=workspace, env=env, capture_output=True, text=True, check=False, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = workspace / 'report' / file
        return int(report.read_text(encoding='utf-8')) if report.exists() else None

    def test_the_pick_reads_the_producing_jobs_output(self) -> None:
        for name, (producer, *_) in sorted(WORKFLOWS.items()):
            with self.subTest(workflow=name):
                pick = named(self.documents[name], 'discussion', PICK)
                self.assertEqual(pick['env'], {'ATTEMPT': f'${{{{ needs.{producer}.outputs.report-attempt }}}}'})
                self.assertIs(pick['continue-on-error'], True)

    def test_each_history_posts_the_report_of_the_attempt_whose_job_wrote_it(self) -> None:
        for name in sorted(WORKFLOWS):
            for index, (history, expected) in enumerate(HISTORIES):
                with self.subTest(workflow=name, history=history):
                    needs, held = self.needs(name, history)
                    work = self.tmp / f'{name}-{index}'
                    self.assertEqual(self.post(name, needs, held, len(history), work), expected)

    def test_a_named_report_among_several_the_run_lacks_posts_none(self) -> None:
        """Not the highest attempt's: a report deleted by hand after its upload."""
        for name, (producer, *_) in sorted(WORKFLOWS.items()):
            with self.subTest(workflow=name):
                needs = {producer: {'result': 'success', 'outputs': {'report-attempt': '3'}}}
                self.assertIsNone(self.post(name, needs, (1, 2), 4, self.tmp / f'{name}-gone'))


if __name__ == '__main__':
    unittest.main()
