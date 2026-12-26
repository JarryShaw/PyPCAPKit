# -*- coding: utf-8 -*-
"""#1672: a failed KTLO leg concludes ``success`` and reports a warning.

The owner ruled that a KTLO failure must not turn ``main`` or a pull request red.
Job-level ``continue-on-error`` is not enough: it keeps the *run* from failing but
still concludes the job's own check run ``failure`` (check run 115490362417,
``Compat Python 3.7 (KTLO)``, on 4673cffa9), and a KTLO step's ``::error``
annotations are errors all the same.

So every job holding a KTLO leg works one way: each step that can fail on the leg
carries ``continue-on-error: ${{ matrix.ktlo == true }}`` and an ``id``; a step
needing an earlier one waits on that step's ``outcome``; the last step,
``KTLO summary``, reports each failed ``outcome`` as a warning and a job-summary
line; and a step's own annotations take the job's ``ANNOTATION_LEVEL``. Only the
steps that name and upload the job's copy of its summary, :data:`JOB_SUMMARY_STEPS`,
follow a summary, masked on every leg (#2030).

:func:`run_leg` steps through a job as the runner does -- the implicit
``success()`` GitHub prepends to an ``if:`` without a status function, and a
``continue-on-error`` step's failed ``outcome`` concluding ``success`` -- so each
step's failure is tried on every leg instead of read off the text. Expressions go
through :mod:`tests.project.test_release_gates`'s evaluator, and the scripts that
write annotations are executed. Both summaries, :file:`create-release.yml`'s
``pypi``'s included, run :file:`util/leg_summary.py` (#1967), which is run against
:data:`REFERENCE_RELEASE_SUMMARY`, the step's inline shell form it must match.

The experimental tier, free-threaded CPython and GraalPy (#1660), is a job of its
own, ``experimental``, which nothing gating needs (#1732). It is non-blocking by the
same mechanics and reports through ``Experimental summary``, its last step
(:class:`TestAnExperimentalLegIsNonBlockingTheSameWay`). Its setup-python, install,
watcher setup and test steps have caps of their own, so a slow or hung leg fails a
step rather than being cancelled with its job
(:class:`TestASlowExperimentalLegTimesOutAStepNotTheJob`).

"""

from __future__ import annotations

import ast
import functools
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from typing import TYPE_CHECKING, NamedTuple

from tests._support import bash_argv, scale_timeout
from tests.project.test_python_matrix_tiers_1633 import (EXPERIMENTAL_GUARD, EXPERIMENTAL_JOB, KTLO_GUARD,
                                                         KTLO_LEGS, LEG_KTLO, TITLE_KTLO, annotation_level,
                                                         is_experimental, is_ktlo, is_nonblocking, job,
                                                         leg_label, legs, titles, workflow,
                                                         workflow_commands)
from tests.project.test_python_versions_1660 import ROOT, live_outputs, prose, resolve
from tests.project.test_release_gates import NULL, STATUS, evaluate_condition, evaluate_expression
from util.leg_summary import REASONS

if TYPE_CHECKING:
    from typing import Any, Optional

#: Every job holding a KTLO matrix leg, as (workflow, job).
KTLO_JOBS = tuple((name, job_id) for name, job_id, _ in KTLO_LEGS)
#: The jobs whose steps write annotations of their own on a KTLO leg, so set the level.
LEVELLED = (('unit-tests.yml', 'test'), ('unit-tests.yml', 'integration'),
            ('unit-tests.yml', 'pypcap-parity'), ('unit-tests.yml', 'test-ktlo'),
            ('unit-tests.yml', 'integration-ktlo'), ('unit-tests.yml', 'pypcap-parity-ktlo'),
            ('python-compatibility.yml', 'compatibility'), ('create-release.yml', 'pypi'),
            ('create-release.yml', 'pypi-ktlo'), EXPERIMENTAL_JOB)
#: unit-tests.yml's KTLO-only jobs (#1738), which nothing gating needs. Their job-level
#: ``continue-on-error: true`` is a backstop for the failures no step contains, on top
#: of the step-level guards, which are what keep a leg's check run green.
BACKSTOPPED = (('unit-tests.yml', 'test-ktlo'), ('unit-tests.yml', 'integration-ktlo'),
               ('unit-tests.yml', 'pypcap-parity-ktlo'))
#: Steps that stop every leg alike, KTLO or not, by job. #1634's: a leg that cannot
#: show its tree is the tag's must not go on to publish, as
#: ``test_release_tags_the_run_sha_1634.TestPublishersCheckTheirTags`` pins.
BLOCKS_EVERY_LEG = {
    ('create-release.yml', 'pypi-ktlo'): ('Checkout code', "Check the release tags name this run's commit"),
}
#: Steps whose own ``::error`` a KTLO leg cannot reach, with the ``if:`` that makes it
#: so. ``pypi-ktlo``'s upload is one script with ``conda``'s (#1634), and runs only once PyPI
#: took this ``dist/``, so its "Nothing to upload" needs a supported leg's failure.
UNREACHABLE_ERRORS = {
    ('create-release.yml', 'pypi-ktlo', 'Upload package to GitHub Release'):
        "${{ steps.publish.outcome == 'success' }}",
}
#: Steps masked on every leg by their own design, ``continue-on-error: true``: a
#: diagnostic upload (#1538), and TestPyPI, which must not gate the real release.
MASKED_ON_EVERY_LEG = {
    ('unit-tests.yml', 'test'): ('Upload test timings',),
    ('unit-tests.yml', 'integration'): ('Upload test timings',),
    ('unit-tests.yml', 'test-ktlo'): ('Upload test timings',),
    ('unit-tests.yml', 'integration-ktlo'): ('Upload test timings',),
    ('create-release.yml', 'pypi-ktlo'): ('Publish package to TestPyPI',),
    # #3977: a sparse checkout's first attempt, which ``Retry the checkout`` backs.
    ('create-release.yml', 'conda-test-ktlo'): ('Checkout code',),
    ('cron-conda.yml', 'conda-test-ktlo'): ('Checkout code',),
}
#: ``engine-tests``'s KTLO steps: the KTLO cells, and the setup step of their
#: interpreters, which reads :data:`ENGINE_KTLO_OUTPUT` (#1660).
ENGINE_KTLO = ('Run the KTLO cells (non-blocking)',)
ENGINE_KTLO_OUTPUT = '${{ needs.python-versions.outputs.engine-ktlo }}'
#: The job's level, as a step's shell writes it.
LEVEL = '${ANNOTATION_LEVEL}'
#: The workflow commands a step a KTLO leg runs may write.
KTLO_COMMANDS = frozenset({LEVEL, 'warning', 'notice', 'group', 'endgroup'})
#: A workflow command a script writes, by its name: ``say`` is the printer of
#: util/apt_packages.py and util/regenerate_samples.py (#1967).
COMMAND = re.compile(r'''(?:echo|printf|(?:print|say)\(f?)\s*["']::([^\s:"']+)''')
#: An annotation written through util/_actions.py (#2047), by its level: the
#: first argument of ``annotate()`` or ``annotation()``, or their ``level=``.
HELPERS = frozenset({'annotate', 'annotation'})
#: The same call in a step's shell, where the level is a literal.
HELPER_CALL = re.compile(r'''\bannotat(?:e|ion)\(\s*(?:level\s*=\s*)?["'](\w+)["']''')
#: The level of a helper call the scan cannot read, which no step a KTLO leg runs may write.
UNREAD = '{?}'
#: A status-check function: an ``if:`` holding none gets ``success() &&`` prepended.
STATUS_FUNCTION = re.compile(r'\b(?:success|failure|cancelled|always)\(\)')
#: A ``needs`` output a step's ``if:`` reads, such as the tier file's (#1660).
NEEDS = re.compile(r'needs\.([\w-]+)\.outputs\.([\w-]+)')
#: The outputs a step with an ``id`` is taken to set: ones that let every later step run.
OUTPUTS = {
    'apt-plan': {'key': 'apt-debs-ImageOS-X64-set-0123456789abcdef', 'restore-prefix': 'apt-debs-ImageOS-X64-set-'},
    'apt-cache': {'cache-matched-key': 'apt-debs-ImageOS-X64-set-0123456789abcdef', 'cache-hit': 'false'},
}
#: #2030: the steps after a summary, on ``always()`` and masked on every leg, that
#: name and upload the job's copy of its summary for util/check_suite_report.py.
#: They end every job with a KTLO or experimental leg but :data:`UNCOPIED_SUMMARIES`'.
JOB_SUMMARY_STEPS = ('Name the job summary', 'Upload the job summary')
#: The ``env:`` entry by which a summary step copies its lines there too (#2030).
SUMMARY_COPY = {'JOB_SUMMARY_COPY': '${{ runner.temp }}/job-summary.md'}
SUMMARY = 'KTLO summary'
SUMMARY_IF = '${{ !cancelled() && matrix.ktlo == true }}'
SUMMARY_ENV = {'LEG': "Python ${{ matrix.python-version }}${{ matrix.ktlo && ' (KTLO, non-blocking)' || '' }}",
               'STEPS': '${{ toJSON(steps) }}'}
#: ``experimental``'s report of a leg (#1660), its last step; every leg is one, so it
#: tests no ``matrix`` flag (#1732).
EXPERIMENTAL_SUMMARY = 'Experimental summary'
EXPERIMENTAL_SUMMARY_IF = '${{ !cancelled() }}'
EXPERIMENTAL_SUMMARY_ENV = {'LEG': 'Python ${{ matrix.python-version }} (experimental, non-blocking)',
                            'STEPS': '${{ toJSON(steps) }}'}
#: Why each summary's warning says the job still succeeds; the scripts differ in nothing else.
KTLO_REASON = 'KTLO legs never block (#1633), so this job still succeeds (#1672)'
EXPERIMENTAL_REASON = 'Experimental legs never block (#1660), so this job still succeeds'
#: Each summary's command (#1967): the image's interpreter, not the leg's, which may
#: have failed to set up.
IMAGE_PYTHON = '/usr/bin/python3'
SUMMARY_RUN = f'{IMAGE_PYTHON} util/leg_summary.py ktlo'
EXPERIMENTAL_SUMMARY_RUN = f'{IMAGE_PYTHON} util/leg_summary.py experimental'
#: The ``KTLO summary`` whose job keeps no copy of its summary: no CI report reads
#: Create Release's runs (#2030), nor, for #3133's ``conda-test``, Conda Update's.
#: #3689, #3691: each workflow's KTLO legs are a ``*-ktlo`` job's.
UNCOPIED_SUMMARY = ('create-release.yml', 'pypi-ktlo')
UNCOPIED_SUMMARIES = (UNCOPIED_SUMMARY, ('create-release.yml', 'conda-test-ktlo'), ('cron-conda.yml', 'conda-test-ktlo'))
#: #3133: ``conda-test``'s summary, on each runner's own interpreter: Windows has
#: ``python`` and no ``/usr/bin/python3``, the others ``python3``.
CONDA_SUMMARY_RUN = '"$(command -v python || command -v python3)" util/leg_summary.py ktlo'
SUMMARY_RUNS = {('create-release.yml', 'conda-test-ktlo'): CONDA_SUMMARY_RUN,
                ('cron-conda.yml', 'conda-test-ktlo'): CONDA_SUMMARY_RUN}
#: ``pypi-ktlo``'s ``KTLO summary`` in its inline shell form, the reference
#: :data:`SUMMARY_RUN`'s script must match (#1967).
REFERENCE_RELEASE_SUMMARY = '''\
failed=$(jq -r 'to_entries[] | select(.value.outcome == "failure") | .key' <<< "$STEPS")
if [ -z "$failed" ]; then
  echo "$LEG: no step failed."
  exit 0
fi
while IFS= read -r id; do
  echo "::warning title=${id} failed on ${LEG//,/%2C}::KTLO legs never block (#1633), so this job still succeeds (#1672); see the ${id} step's log."
  echo "- ${LEG}: step \\`${id}\\` failed; non-blocking, so this job still succeeds." >> "$GITHUB_STEP_SUMMARY"
done <<< "$failed"
'''
#: A ``util/`` script a ``run:`` invokes, whose own annotations are the step's.
UTIL_SCRIPT = re.compile(r'\butil/[\w-]+\.py\b')
#: A ``compileall`` command line, continuation lines included: the scripts it names
#: are compiled, not run, so their annotations are not the step's (#2206).
COMPILEALL = re.compile(r'-m compileall\b(?:[^\n]*\\\n)*[^\n]*')
#: ``experimental``'s steps with a ``timeout-minutes`` of their own (#1660), by ``id``:
#: setup-python, the install, the watcher's setup-python and requests (#1938) and the
#: tests. #1732: the tests' is GraalPy's unit tier less the round-trip sweeps, 88-113
#: minutes (estimate) from the 26% its leg reached in 25 (job 115915976024). #3320: its
#: 140-minute timeout is about 1.5 times the slowest part of jobs 140618765905-142489341260,
#: 5335 s in job 141973529065, with #3297's extra runs estimated.
EXPERIMENTAL_CAPS = {'python': 5, 'install': 10, 'watcher-python': 1, 'watcher': 1, 'tests': 150}
#: ``experimental``'s own ``timeout-minutes`` (#1732), and ``test``'s.
EXPERIMENTAL_JOB_CAP = 170
JOB_CAP = 45
#: The job's minutes those caps leave for the rest of an experimental leg: the steps
#: without a cap of their own -- checkout, the parallelism report, the resource
#: monitor, the uploads and the summaries. Everything but the install and the tests
#: took at most 0.32 minutes, setup-python included, on every uncovered leg of runs
#: 38569321543, 38569429406 and 38569522442. #1958's ``List the LATEST tier`` runs
#: on the runner's CPython, which lists them in seconds (measured locally on 3.14).
UNCAPPED_MINUTES = 3
#: Those steps' cap on every other leg: the largest a step's ``timeout-minutes`` may be
#: (docs.github.com, workflow-syntax, ``jobs.<job_id>.steps[*].timeout-minutes``).
DOCUMENTED_MAXIMUM = 360


class Step(NamedTuple):
    """One step of a :func:`run_leg` run."""

    label: str
    outcome: str
    conclusion: str


def label(step: 'dict[str, Any]') -> 'str':
    return step.get('name') or step.get('uses')


def summary_tail(where: 'tuple[str, str]') -> 'tuple[str, ...]':
    """The steps that follow the summary of the job ``where``, ``(workflow, job)`` (#2030)."""
    return () if where in UNCOPIED_SUMMARIES else JOB_SUMMARY_STEPS


def summary_env(where: 'tuple[str, str]', env: 'dict[str, str]') -> 'dict[str, str]':
    """The summary step's ``env:`` for the job ``where``, which copies its lines unless uncopied (#2030)."""
    return dict(env) if where in UNCOPIED_SUMMARIES else dict(env, **SUMMARY_COPY)


def summary_step(spec: 'dict[str, Any]') -> 'dict[str, Any]':
    """The job's ``KTLO summary`` step."""
    found = [step for step in spec['steps'] if step.get('name') == SUMMARY]
    if len(found) != 1:
        raise AssertionError(f'expected one {SUMMARY!r} step, found {len(found)}')
    return found[0]


def experimental_summary_step(spec: 'dict[str, Any]') -> 'dict[str, Any]':
    """``experimental``'s ``Experimental summary`` step (#1660)."""
    found = [step for step in spec['steps'] if step.get('name') == EXPERIMENTAL_SUMMARY]
    if len(found) != 1:
        raise AssertionError(f'expected one {EXPERIMENTAL_SUMMARY!r} step, found {len(found)}')
    return found[0]


def experimental_legs() -> 'list[dict[str, Any]]':
    """``experimental``'s legs, from the tier file (#1732)."""
    return [leg for leg in legs(*EXPERIMENTAL_JOB) if is_experimental(leg)]


def is_engine_ktlo(step: 'dict[str, Any]') -> 'bool':
    """Whether ``step`` is one of ``engine-tests``'s, which run only the KTLO interpreters."""
    return label(step) in ENGINE_KTLO or step.get('with', {}).get('python-version') == ENGINE_KTLO_OUTPUT


def stringify(value: 'object') -> 'str':
    """``value`` as an ``env:`` entry holds it."""
    if value is NULL or value is None:
        return ''
    if isinstance(value, bool):
        return 'true' if value else 'false'
    return str(value)


def interpolate(template: 'str', context: 'dict[str, Any]') -> 'str':
    """``template`` with each ``${{ ... }}`` in it evaluated, as a step's ``env:`` value."""
    return re.sub(r'\$\{\{.*?\}\}', lambda match: stringify(evaluate_expression(match.group(0), context)), template)


@functools.lru_cache(maxsize=None)
def workflow_env(name: 'str') -> 'tuple[tuple[str, Any], ...]':
    """``name``'s workflow-level ``env:``, parsed once."""
    return tuple((workflow(name).get('env') or {}).items())


def leg_env(name: 'str', spec: 'dict[str, Any]', leg: 'dict[str, Any]') -> 'dict[str, str]':
    """The workflow's and the job's ``env:``, each expression evaluated on ``leg``."""
    merged = dict(workflow_env(name), **(spec.get('env') or {}))
    return {key: stringify(evaluate_expression(value, {'matrix': leg})
                           if isinstance(value, str) and '${{' in value else value)
            for key, value in merged.items()}


def needs_context(name: 'str', job_id: 'str', spec: 'dict[str, Any]') -> 'dict[str, Any]':
    """The ``needs`` outputs the job's steps test, each as the tier file sets it (#1660).

    An output that does not come from :file:`util/python_versions.py` is unset.

    """
    found = {}  # type: dict[str, Any]
    for step in spec['steps']:
        for target, output in NEEDS.findall(str(step.get('if', ''))):
            try:
                value = resolve(name, job_id, f'${{{{ needs.{target}.outputs.{output} }}}}')
            except AssertionError:
                value = None
            found.setdefault(target, {'outputs': {}})['outputs'][output] = NULL if value is None else value
    return found


def continue_on_error(step: 'dict[str, Any]', context: 'dict[str, Any]') -> 'bool':
    value = step.get('continue-on-error', False)
    return value if isinstance(value, bool) else evaluate_condition(str(value), context)


def run_leg(name: 'str', job_id: 'str', spec: 'dict[str, Any]', leg: 'dict[str, Any]',
            failing: 'int' = -1) -> 'tuple[str, list[Step]]':
    """The job's conclusion on ``leg``, and each step's, with step ``failing`` failing.

    A step runs when its ``if:`` holds -- with ``success()`` prepended when it calls
    no status function, which GitHub documents as the default -- and a failure is
    the job's unless the step's ``continue-on-error`` holds on this leg.

    """
    env = leg_env(name, spec, leg)
    needs = needs_context(name, job_id, spec)
    steps = {}  # type: dict[str, dict[str, Any]]
    failed = False
    record = []  # type: list[Step]
    for index, step in enumerate(spec['steps']):
        context = {'matrix': leg, 'env': env, 'steps': steps, 'inputs': {}, 'needs': needs,
                   STATUS: {'success': not failed, 'failure': failed, 'cancelled': False}}
        condition = '' if step.get('if') is None else str(step['if'])
        runs = STATUS_FUNCTION.search(condition) is not None or not failed
        if runs and condition:
            runs = evaluate_condition(condition, context)
        if runs:
            outcome = 'failure' if index == failing else 'success'
            conclusion = 'success' if outcome == 'failure' and continue_on_error(step, context) else outcome
            failed = failed or conclusion == 'failure'
        else:
            outcome = conclusion = 'skipped'
        if 'id' in step:
            outputs = OUTPUTS.get(step['id'], {}) if outcome == 'success' else {}
            steps[step['id']] = {'outcome': outcome, 'conclusion': conclusion, 'outputs': dict(outputs)}
        record.append(Step(label(step), outcome, conclusion))
    return ('failure' if failed else 'success'), record


def scenarios(name: 'str', job_id: 'str', spec: 'dict[str, Any]',
              leg: 'dict[str, Any]') -> 'list[tuple[int, str, list[Step]]]':
    """``(failing step, job conclusion, steps)`` for each step that runs on ``leg``."""
    found = []
    for index in range(len(spec['steps'])):
        conclusion, record = run_leg(name, job_id, spec, leg, failing=index)
        if record[index].outcome != 'skipped':
            found.append((index, conclusion, record))
    return found


def helper_levels(text: 'str') -> 'set[str]':
    """The level of each annotation the Python source ``text`` writes through util/_actions.py (#2047).

    A call of ``annotate`` or ``annotation`` as any module's attribute, or as a name
    imported from ``_actions``, counts. Its level is the first argument, or else
    ``level=``: a string literal as itself, a name ``n`` as ``{n}``, as an f-string's
    ``::{n}`` reads, and anything else as :data:`UNREAD`.

    """
    tree = ast.parse(text)
    names = {}  # type: dict[str, str]
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and (node.module or '').rpartition('.')[2] == '_actions':
            names.update((alias.asname or alias.name, alias.name) for alias in node.names if alias.name in HELPERS)
    found = set()  # type: set[str]
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if not (isinstance(func, ast.Attribute) and func.attr in HELPERS
                or isinstance(func, ast.Name) and func.id in names):
            continue
        if node.args and not isinstance(node.args[0], ast.Starred):
            level = node.args[0]  # type: Optional[ast.expr]
        else:
            level = next((keyword.value for keyword in node.keywords if keyword.arg == 'level'), None)
        if isinstance(level, ast.Constant) and isinstance(level.value, str):
            found.add(level.value)
        elif isinstance(level, ast.Name):
            found.add('{' + level.id + '}')
        else:
            found.add(UNREAD)
    return found


def commands(script: 'str') -> 'set[str]':
    """The workflow commands ``script`` writes, and each ``util/`` script it runs (#1967).

    A script's ``::{level}``, where it reads ``ANNOTATION_LEVEL`` into ``level`` as
    :file:`util/regenerate_samples.py` does, is the shell's ``${ANNOTATION_LEVEL}``;
    so is a ``level`` it passes to util/_actions.py's annotations (#2047). A script
    a :data:`COMPILEALL` command line names is compiled, not run (#2206).

    """
    found = set(COMMAND.findall(script)) | set(HELPER_CALL.findall(script))
    for path in set(UTIL_SCRIPT.findall(COMPILEALL.sub('', script))):
        text = (ROOT / path).read_text(encoding='utf-8')
        levelled = "level = os.environ['ANNOTATION_LEVEL']" in text
        written = set(COMMAND.findall(text)) | helper_levels(text)
        found |= {LEVEL if name == '{level}' and levelled else name for name in written}
    return found


def run_summary(script: 'str', env: 'dict[str, str]') -> 'subprocess.CompletedProcess[str]':
    """A summary step's ``run:`` in the checkout, on this interpreter in place of the image's."""
    return bash(script.replace(IMAGE_PYTHON, sys.executable), env, ROOT)


def bash(script: 'str', env: 'dict[str, str]', cwd: 'pathlib.Path') -> 'subprocess.CompletedProcess[str]':
    """``script`` as ``shell: bash`` runs it."""
    return subprocess.run(bash_argv('-eo', 'pipefail', '-c', script),
                          env=dict(os.environ, **env), cwd=cwd, capture_output=True, text=True,
                          check=False, timeout=scale_timeout(60))


class TestNoKTLOFailureTurnsAJobRed(unittest.TestCase):
    """(a) Whatever step fails on a KTLO leg, the job concludes ``success``."""

    def test_no_job_with_a_ktlo_leg_masks_it_at_job_level(self) -> None:
        """Job-level, the run passes but the leg's check run concludes ``failure``.

        So it is never the mechanism: only :data:`BACKSTOPPED` carries it, as a
        backstop on top of the step-level guards the tests below pin (#1738).

        """
        for name, job_id in KTLO_JOBS + (('unit-tests.yml', 'engine-tests'),):
            with self.subTest(workflow=name, job=job_id):
                if (name, job_id) in BACKSTOPPED:
                    self.assertIs(job(name, job_id).get('continue-on-error'), True)
                else:
                    self.assertNotIn('continue-on-error', job(name, job_id))

    def test_no_step_can_fail_a_ktlo_leg(self) -> None:
        for name, job_id in KTLO_JOBS:
            spec = job(name, job_id)
            blocking = BLOCKS_EVERY_LEG.get((name, job_id), ())
            for leg in filter(is_ktlo, legs(name, job_id)):
                runs = scenarios(name, job_id, spec, leg)
                self.assertGreater(len(runs), 3, f'{job_id} on {leg} runs almost nothing')
                for index, conclusion, _ in runs:
                    step = label(spec['steps'][index])
                    with self.subTest(workflow=name, job=job_id, python=leg['python-version'], step=step):
                        self.assertEqual(conclusion, 'failure' if step in blocking else 'success')
        spec = job('unit-tests.yml', 'engine-tests')
        for leg in legs('unit-tests.yml', 'engine-tests'):
            ktlo = [(index, conclusion)
                    for index, conclusion, _ in scenarios('unit-tests.yml', 'engine-tests', spec, leg)
                    if is_engine_ktlo(spec['steps'][index])]
            self.assertEqual(len(ktlo), 2, leg)
            for index, conclusion in ktlo:
                with self.subTest(engine=leg['engine'], step=label(spec['steps'][index])):
                    self.assertEqual(conclusion, 'success')

    def test_every_failure_it_masks_reaches_the_summary(self) -> None:
        """``KTLO summary`` ends each job, runs after any failure, and can see each one.

        It reads ``toJSON(steps)``, and the ``steps`` context holds only steps with
        an ``id``. A step masked on every leg, ``continue-on-error: true``, is not
        KTLO's to report.

        """
        for name, job_id in KTLO_JOBS:
            spec = job(name, job_id)
            summary = summary_step(spec)
            position = spec['steps'].index(summary)
            tail = summary_tail((name, job_id))
            with self.subTest(workflow=name, job=job_id):
                self.assertEqual(position, len(spec['steps']) - 1 - len(tail))
                self.assertEqual(summary.get('if'), SUMMARY_IF)
                self.assertEqual(summary.get('continue-on-error'), KTLO_GUARD)
                self.assertEqual(summary.get('shell'), 'bash')
                self.assertEqual(summary.get('env'), summary_env((name, job_id), SUMMARY_ENV))
                self.assertEqual(summary['run'], SUMMARY_RUNS.get((name, job_id), SUMMARY_RUN))
            blocking = BLOCKS_EVERY_LEG.get((name, job_id), ())
            for leg in filter(is_ktlo, legs(name, job_id)):
                for index, _, record in scenarios(name, job_id, spec, leg):
                    step = spec['steps'][index]
                    if step is summary or label(step) in blocking or label(step) in tail:
                        continue
                    with self.subTest(workflow=name, job=job_id, python=leg['python-version'], step=label(step)):
                        self.assertNotEqual(record[position].outcome, 'skipped')
                        if step.get('continue-on-error') is not True:
                            self.assertIn('id', step)

    def test_only_the_job_summary_steps_follow_the_summary(self) -> None:
        """#2030: they run whatever came before, ``always()``, and nothing they do fails a leg."""
        for where in KTLO_JOBS + (EXPERIMENTAL_JOB,):
            spec = job(*where)
            tail = summary_tail(where)
            steps = spec['steps'][len(spec['steps']) - len(tail):]
            with self.subTest(workflow=where[0], job=where[1]):
                self.assertEqual([label(step) for step in steps], list(tail))
                for step in steps:
                    self.assertEqual(step.get('if'), '${{ always() }}')
                    self.assertIs(step.get('continue-on-error'), True)


class TestAKTLOFailureIsAWarning(unittest.TestCase):
    """(b) Nothing a KTLO leg runs writes an error, and the summary writes warnings."""

    def setUp(self) -> None:
        if shutil.which('bash') is None:  # pragma: no cover
            self.skipTest('bash is needed to run the workflow shell')
        tmp = tempfile.TemporaryDirectory(prefix='pcapkit-1672-')  # pylint: disable=consider-using-with
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name)

    def test_annotation_level_is_a_warning_on_a_ktlo_leg_only(self) -> None:
        """And on an experimental one (#1660), which is non-blocking the same way."""
        for name, job_id in LEVELLED:
            spec = job(name, job_id)
            with self.subTest(workflow=name, job=job_id):
                self.assertEqual((spec.get('env') or {}).get('ANNOTATION_LEVEL'), annotation_level(name, job_id))
            for leg in legs(name, job_id):
                with self.subTest(workflow=name, job=job_id, python=leg['python-version']):
                    self.assertEqual(leg_env(name, spec, leg)['ANNOTATION_LEVEL'],
                                     'warning' if is_nonblocking(leg) else 'error')

    def test_no_step_a_ktlo_leg_runs_writes_an_error(self) -> None:
        for name, job_id in KTLO_JOBS:
            spec = job(name, job_id)
            blocking = BLOCKS_EVERY_LEG.get((name, job_id), ())
            reached = set()  # type: set[int]
            for leg in filter(is_ktlo, legs(name, job_id)):
                for _, _, record in scenarios(name, job_id, spec, leg):
                    reached.update(index for index, step in enumerate(record) if step.outcome != 'skipped')
            for index in sorted(reached):
                step = spec['steps'][index]
                if label(step) in blocking:
                    continue
                unreachable = UNREACHABLE_ERRORS.get((name, job_id, label(step)))
                with self.subTest(workflow=name, job=job_id, step=label(step)):
                    if unreachable is not None:
                        self.assertEqual(step.get('if'), unreachable)
                        continue
                    self.assertLessEqual(commands(step.get('run', '')), KTLO_COMMANDS)
                    if LEVEL in commands(step.get('run', '')):
                        self.assertIn((name, job_id), LEVELLED)

    def summary(self, steps: 'dict[str, str]') -> 'tuple[subprocess.CompletedProcess[str], str]':
        """``KTLO summary`` on a KTLO leg, given each step's ``outcome``; its result and job summary."""
        return self.run_summary(summary_step(job('unit-tests.yml', 'test'))['run'], steps)

    def run_summary(self, script: 'str', steps: 'dict[str, str]',
                    inline: 'bool' = False) -> 'tuple[subprocess.CompletedProcess[str], str]':
        """``script``, a ``KTLO summary``'s ``run:``, given each step's ``outcome``."""
        context = {key: {'outputs': {}, 'outcome': outcome,
                         'conclusion': 'success' if outcome == 'failure' else outcome}
                   for key, outcome in steps.items()}
        page = self.tmp / 'summary.md'
        page.write_text('', encoding='utf-8')
        env = {'LEG': LEG_KTLO, 'STEPS': json.dumps(context, indent=2), 'GITHUB_STEP_SUMMARY': str(page)}
        result = bash(script, env, self.tmp) if inline else run_summary(script, env)
        return result, page.read_text(encoding='utf-8')

    def test_the_summary_warns_once_per_failed_step(self) -> None:
        def warning(step: 'str') -> 'str':
            return (f'::warning title={step} failed on {TITLE_KTLO}::KTLO legs never block (#1633), so this job '
                    f"still succeeds (#1672); see the {step} step's log.")

        def line(step: 'str') -> 'str':
            return f'- {LEG_KTLO}: step `{step}` failed; non-blocking, so this job still succeeds.\n'

        result, page = self.summary({'checkout': 'success', 'python': 'success', 'install': 'failure',
                                     'parallelism': 'skipped', 'tests': 'skipped'})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(workflow_commands(result.stdout), [warning('install')])
        self.assertEqual(titles(result.stdout), [f'install failed on {LEG_KTLO}'])
        self.assertEqual(page, line('install'))

        result, page = self.summary({'checkout': 'failure', 'python': 'failure', 'install': 'skipped'})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(workflow_commands(result.stdout), [warning('checkout'), warning('python')])
        self.assertEqual(page, line('checkout') + line('python'))

    def test_the_summary_is_quiet_when_nothing_failed(self) -> None:
        result, page = self.summary({'checkout': 'success', 'python': 'success', 'tests': 'success'})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(workflow_commands(result.stdout), [])
        self.assertEqual(page, '')
        self.assertIn(f'{LEG_KTLO}: no step failed.', result.stdout)

    def test_the_reference_release_copy_reports_as_the_script_does(self) -> None:
        """``pypi``'s ``KTLO summary`` in its inline shell form and the script report alike (#1967)."""
        if shutil.which('jq') is None:  # pragma: no cover
            self.skipTest('jq, on every Ubuntu runner image, is needed to run the reference KTLO summary')
        self.assertEqual(summary_step(job(*UNCOPIED_SUMMARY))['run'], SUMMARY_RUN)
        inline = REFERENCE_RELEASE_SUMMARY
        for steps in ({'checkout': 'success', 'python': 'success', 'tests': 'success'},
                      {'checkout': 'success', 'python': 'success', 'install': 'failure', 'tests': 'skipped'},
                      {'checkout': 'failure', 'python': 'failure', 'install': 'skipped'}):
            with self.subTest(steps=steps):
                script, script_page = self.run_summary(SUMMARY_RUN, steps)
                shell, shell_page = self.run_summary(inline, steps, inline=True)
                self.assertEqual((script.returncode, script.stdout, script_page),
                                 (shell.returncode, shell.stdout, shell_page))

    def engine_cell(self, py: 'str', level: 'Optional[str]') -> 'subprocess.CompletedProcess[str]':
        """``engine-tests``'s cell script for Scapy on ``py``, whose extra fails to install.

        The step that writes the script is run, then the script, with ``python<py>``
        stubbed to make a venv whose ``python`` fails ``pip install -e .[Scapy]``.

        """
        writer = next(step for step in job('unit-tests.yml', 'engine-tests')['steps']
                      if step.get('name') == 'Write the per-cell script')
        bin_dir = self.tmp / 'bin'
        bin_dir.mkdir(exist_ok=True)
        venv_python = self.tmp / 'venv-python'
        venv_python.write_text('#!/bin/bash\ncase "$*" in\n'
                               '  --version) echo "Python $PY" ;;\n'
                               '  "-m pip install -e .[Scapy]") echo "ERROR: no Scapy"; exit 1 ;;\n'
                               'esac\n', encoding='utf-8')
        venv_python.chmod(0o755)
        interpreter = bin_dir / f'python{py}'
        interpreter.write_text('#!/bin/bash\n[ "$1 $2" = "-m venv" ]\nmkdir -p "$3/bin"\n'
                               f'cp "{venv_python}" "$3/bin/python"\n'
                               'printf \'PATH="%s/bin:$PATH"\\n\' "$3" > "$3/bin/activate"\n', encoding='utf-8')
        interpreter.chmod(0o755)
        env = {'RUNNER_TEMP': str(self.tmp), 'ENGINE': 'Scapy', 'PY': py,
               'GITHUB_STEP_SUMMARY': str(self.tmp / 'summary.md'),
               'PATH': f'{bin_dir}{os.pathsep}{os.environ["PATH"]}'}
        written = bash(writer['run'], env, self.tmp)
        self.assertEqual(written.returncode, 0, written.stderr)
        if level is not None:
            env['ANNOTATION_LEVEL'] = level
        return subprocess.run(bash_argv(str(self.tmp / 'engine-cell.sh'), py),
                              env=dict({k: v for k, v in os.environ.items() if k != 'ANNOTATION_LEVEL'}, **env),
                              cwd=self.tmp, capture_output=True, text=True, check=False, timeout=scale_timeout(60))

    def test_the_engine_ktlo_cell_warns(self) -> None:
        """A KTLO cell's step, and the cell script it runs, write no error; a supported cell's does."""
        steps = {label(step): step for step in job('unit-tests.yml', 'engine-tests')['steps']}
        ktlo = steps['Run the KTLO cells (non-blocking)']
        self.assertEqual(ktlo.get('env'), {'PYTHONS': ENGINE_KTLO_OUTPUT, 'ANNOTATION_LEVEL': 'warning'})
        ktlo_py = live_outputs()['engine-ktlo'].split()[0]
        supported_py = live_outputs()['engine-supported'].split()[0]
        self.assertLessEqual(commands(ktlo['run']), {'group', 'endgroup', 'warning'})
        cell = steps['Write the per-cell script']['run'].split("<<'CELL'\n", 1)[1].split('\nCELL\n', 1)[0]
        # #3699: util/python_floor.py, which each cell runs, warns where it cannot read the floor and
        # fails open, so a supported cell is not failed by it.
        self.assertLessEqual(commands(cell), {'${ANNOTATION_LEVEL}', 'notice', 'warning'})
        expected = ("::{} title=Scapy failed to install on Python {}::This cell expects 'supported', "
                    'which requires a successful install. pip exited 1.')
        for py, level in ((ktlo_py, 'warning'), (supported_py, 'error')):
            with self.subTest(python=py):
                result = self.engine_cell(py, level)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(workflow_commands(result.stdout), [expected.format(level, py)])
        unset = self.engine_cell(ktlo_py, None)
        self.assertNotEqual(unset.returncode, 0)
        self.assertIn('ANNOTATION_LEVEL: unbound variable', unset.stderr)

        (self.tmp / 'engine-cell.sh').write_text('exit 1\n', encoding='utf-8')
        page = self.tmp / 'cells.md'
        result = bash(ktlo['run'], {'RUNNER_TEMP': str(self.tmp), 'ENGINE': 'Scapy', 'PYTHONS': ktlo_py,
                                    'GITHUB_STEP_SUMMARY': str(page)}, self.tmp)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(workflow_commands(result.stdout)[-1],
                         f'::warning title=Scapy failed on Python {ktlo_py} (KTLO%2C non-blocking)::{ktlo_py} is '
                         'end-of-life and KTLO per #1633; this does not fail the job.')
        # #3054: the step writes its table's header, as GitHub renders its page alone.
        self.assertEqual(page.read_text(encoding='utf-8'),
                         '\n### Engine cells: Scapy (KTLO, non-blocking)\n\n| Python | Engine | Expect | Result |\n'
                         f'| --- | --- | --- | --- |\n| {ktlo_py} | Scapy | | FAILED (KTLO, non-blocking) |\n')


class TestASupportedLegStillFails(unittest.TestCase):
    """(c) On a supported leg every step fails the job, and no summary runs."""

    def test_every_failure_still_fails_a_supported_leg(self) -> None:
        """A step's failure is the job's, unless it is masked on every leg by its own design.

        An ``outcome`` gate only ever names a step whose failure already fails a
        supported leg, so there it adds nothing to the default ``success()``.

        """
        for name, job_id in KTLO_JOBS:
            spec = job(name, job_id)
            summary = spec['steps'].index(summary_step(spec))
            by_id = {step['id']: step for step in spec['steps'] if 'id' in step}
            masked = [label(step) for step in spec['steps'] if step.get('continue-on-error') is True]
            with self.subTest(workflow=name, job=job_id):
                self.assertEqual(masked, [*MASKED_ON_EVERY_LEG.get((name, job_id), ()), *summary_tail((name, job_id))])
            for leg in (leg for leg in legs(name, job_id) if not is_nonblocking(leg)):
                clean, record = run_leg(name, job_id, spec, leg)
                with self.subTest(workflow=name, job=job_id, python=leg['python-version']):
                    self.assertEqual(clean, 'success')
                    self.assertEqual(record[summary].outcome, 'skipped')
                context = {'matrix': leg, 'env': leg_env(name, spec, leg)}
                for index, conclusion, record in scenarios(name, job_id, spec, leg):
                    step = spec['steps'][index]
                    with self.subTest(workflow=name, job=job_id, python=leg['python-version'], step=label(step)):
                        self.assertEqual(conclusion, 'success' if step.get('continue-on-error') is True else 'failure')
                        self.assertEqual(record[summary].outcome, 'skipped')
                        for gated in re.findall(r'steps\.([\w-]+)\.outcome', str(step.get('if', ''))):
                            self.assertFalse(continue_on_error(by_id[gated], context), gated)

    def test_no_summary_runs_on_a_supported_leg(self) -> None:
        """``test`` has one, ``KTLO summary``; ``Experimental summary`` is the ``experimental`` job's (#1732)."""
        spec = job('unit-tests.yml', 'test')
        self.assertNotIn(EXPERIMENTAL_SUMMARY, [label(step) for step in spec['steps']])
        position = len(spec['steps']) - 1 - len(JOB_SUMMARY_STEPS)
        self.assertIs(spec['steps'][position], summary_step(spec))
        for leg in (leg for leg in legs('unit-tests.yml', 'test') if not is_nonblocking(leg)):
            for _, _, record in scenarios('unit-tests.yml', 'test', spec, leg):
                with self.subTest(python=leg['python-version']):
                    self.assertEqual(record[position].outcome, 'skipped')

    def test_a_supported_engine_cell_still_fails_its_job_as_an_error(self) -> None:
        spec = job('unit-tests.yml', 'engine-tests')
        loop = next(step for step in spec['steps'] if step.get('name') == 'Run the supported cells')
        self.assertEqual(loop.get('env'), {'PYTHONS': '${{ needs.python-versions.outputs.engine-supported }}',
                                           'ANNOTATION_LEVEL': 'error'})
        for leg in legs('unit-tests.yml', 'engine-tests'):
            for index, conclusion, _ in scenarios('unit-tests.yml', 'engine-tests', spec, leg):
                step = spec['steps'][index]
                if is_engine_ktlo(step):
                    continue
                with self.subTest(engine=leg['engine'], step=label(step)):
                    self.assertEqual(conclusion, 'success' if step.get('continue-on-error') is True else 'failure')


class TestAnExperimentalLegIsNonBlockingTheSameWay(unittest.TestCase):
    """#1660: the experimental legs conclude ``success`` and warn, as (a) and (b) pin for KTLO."""

    def setUp(self) -> None:
        self.spec = job(*EXPERIMENTAL_JOB)
        self.summary = experimental_summary_step(self.spec)
        self.position = self.spec['steps'].index(self.summary)
        self.legs = experimental_legs()
        self.assertTrue(self.legs, 'the tier file gives `experimental` no leg')
        self.assertTrue(all(map(is_experimental, legs(*EXPERIMENTAL_JOB))))

    def test_no_step_can_fail_an_experimental_leg(self) -> None:
        for leg in self.legs:
            runs = scenarios(*EXPERIMENTAL_JOB, self.spec, leg)
            self.assertGreater(len(runs), 3, f'test on {leg} runs almost nothing')
            for index, conclusion, _ in runs:
                with self.subTest(python=leg['python-version'], step=label(self.spec['steps'][index])):
                    self.assertEqual(conclusion, 'success')

    def test_every_failure_it_masks_reaches_the_experimental_summary(self) -> None:
        """It runs after any failure on an experimental leg, as the job's last step but the job summary's."""
        self.assertEqual(self.position, len(self.spec['steps']) - 1 - len(JOB_SUMMARY_STEPS))
        self.assertNotIn(SUMMARY, [label(step) for step in self.spec['steps']])
        self.assertEqual(self.summary.get('if'), EXPERIMENTAL_SUMMARY_IF)
        self.assertEqual(self.summary.get('continue-on-error'), EXPERIMENTAL_GUARD)
        self.assertEqual(self.summary.get('shell'), 'bash')
        self.assertEqual(self.summary.get('env'), summary_env(EXPERIMENTAL_JOB, EXPERIMENTAL_SUMMARY_ENV))
        for leg in self.legs:
            for index, _, record in scenarios(*EXPERIMENTAL_JOB, self.spec, leg):
                step = self.spec['steps'][index]
                if step is self.summary or label(step) in JOB_SUMMARY_STEPS:
                    continue
                with self.subTest(python=leg['python-version'], step=label(step)):
                    self.assertNotEqual(record[self.position].outcome, 'skipped')
                    if step.get('continue-on-error') is not True:
                        self.assertIn('id', step)
        # One script with the KTLO summary's, so a fix to either reaches both (#1967).
        self.assertEqual(self.summary['run'], EXPERIMENTAL_SUMMARY_RUN)
        self.assertEqual(summary_step(job('unit-tests.yml', 'test'))['run'], SUMMARY_RUN)
        # Only the non-blocking tiers, KTLO and experimental, have a reason the job still succeeds.
        self.assertEqual(REASONS, {'ktlo': KTLO_REASON, 'experimental': EXPERIMENTAL_REASON})

    def test_each_step_names_the_leg_by_its_tier(self) -> None:
        """``LEG`` in an annotation's title: ``(experimental, non-blocking)``."""
        named = [step for step in self.spec['steps'] if 'LEG' in (step.get('env') or {})]
        # #1740's `Containment summary` titles the tests' causes by the leg, as the others do;
        # #3699's floor check titles its notice so.
        self.assertEqual([label(step) for step in named],
                         ["Check the tree's Python floor", 'Install package and test dependencies',
                          'Containment summary', EXPERIMENTAL_SUMMARY])
        for leg in legs(*EXPERIMENTAL_JOB):
            for step in named:
                with self.subTest(python=leg['python-version'], step=label(step)):
                    self.assertEqual(interpolate(step['env']['LEG'], {'matrix': leg}), leg_label(leg))

    def test_no_step_an_experimental_leg_runs_writes_an_error(self) -> None:
        reached = set()  # type: set[int]
        for leg in self.legs:
            for _, _, record in scenarios(*EXPERIMENTAL_JOB, self.spec, leg):
                reached.update(index for index, step in enumerate(record) if step.outcome != 'skipped')
        self.assertIn(self.position, reached)
        for index in sorted(reached):
            step = self.spec['steps'][index]
            with self.subTest(step=label(step)):
                self.assertLessEqual(commands(step.get('run', '')), KTLO_COMMANDS)

    def test_the_summary_warns_once_per_failed_step(self) -> None:
        if shutil.which('bash') is None:  # pragma: no cover
            self.skipTest('bash is needed to run the summary step')
        with tempfile.TemporaryDirectory(prefix='pcapkit-1660-') as tmp:
            for leg in self.legs:
                name = leg_label(leg)
                title = name.replace(',', '%2C')
                page = pathlib.Path(tmp) / 'summary.md'
                page.write_text('', encoding='utf-8')
                steps = {'checkout': 'success', 'python': 'success', 'install': 'failure', 'tests': 'skipped'}
                context = {key: {'outputs': {}, 'outcome': outcome,
                                 'conclusion': 'success' if outcome == 'failure' else outcome}
                           for key, outcome in steps.items()}
                with self.subTest(python=leg['python-version']):
                    self.assertEqual(interpolate(self.summary['env']['LEG'], {'matrix': leg}), name)
                    result = run_summary(self.summary['run'], {'LEG': name, 'STEPS': json.dumps(context),
                                                               'GITHUB_STEP_SUMMARY': str(page)})
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(workflow_commands(result.stdout), [
                        f'::warning title=install failed on {title}::{EXPERIMENTAL_REASON}; '
                        "see the install step's log."])
                    self.assertEqual(titles(result.stdout), [f'install failed on {name}'])
                    self.assertEqual(page.read_text(encoding='utf-8'),
                                     f'- {name}: step `install` failed; non-blocking, so this job still succeeds.\n')


class TestASlowExperimentalLegTimesOutAStepNotTheJob(unittest.TestCase):
    """#1660: an experimental leg's slow or hung step fails, which its guard contains.

    A job past its ``timeout-minutes`` is cancelled, which no step-level
    ``continue-on-error`` contains, and docs.github.com does not say whether the
    job-level one does. A step past its own is failed instead, and ``continue-on-error`` then applies to it as to any failure
    (``StepsRunner.RunStepAsync`` in actions/runner src/Runner.Worker/StepsRunner.cs,
    at 5f0b3ddcc) --
    the path :class:`TestAnExperimentalLegIsNonBlockingTheSameWay` runs.

    """

    def setUp(self) -> None:
        self.spec = job(*EXPERIMENTAL_JOB)
        self.capped = [step for step in self.spec['steps'] if 'timeout-minutes' in step]

    def caps(self, leg: 'dict[str, Any]') -> 'dict[str, Any]':
        """Each capped step's ``timeout-minutes`` on ``leg``, by ``id``."""
        return {step.get('id', label(step)): evaluate_expression(str(step['timeout-minutes']), {'matrix': leg})
                if isinstance(step['timeout-minutes'], str) else step['timeout-minutes'] for step in self.capped}

    def test_an_experimental_legs_steps_end_inside_its_job(self) -> None:
        """Each cap a whole number under the job's, the install's under the tests', all of them with room left."""
        self.assertTrue(experimental_legs())
        for leg in experimental_legs():
            caps, job_cap = self.caps(leg), self.spec['timeout-minutes']
            with self.subTest(python=leg['python-version']):
                self.assertEqual(caps, EXPERIMENTAL_CAPS)
                self.assertEqual(job_cap, EXPERIMENTAL_JOB_CAP)
                for cap in caps.values():
                    self.assertIsInstance(cap, int)
                    self.assertTrue(0 < cap < job_cap, cap)
                self.assertLess(caps['install'], caps['tests'])
                self.assertLessEqual(sum(caps.values()) + UNCAPPED_MINUTES, job_cap)
                for step in self.capped:
                    self.assertTrue(continue_on_error(step, {'matrix': leg}), label(step))

    def test_test_keeps_mains_caps(self) -> None:
        """#1732: ``test``'s job cap is 45; its step caps, the tests' (#3479) and setup and install's (#3480), are less on a KTLO leg alone.

        :mod:`tests.project.test_ktlo_test_steps_end_first_3479` and
        :mod:`tests.project.test_hangs_end_before_their_caps_3480` pin those caps.

        """
        spec = job('unit-tests.yml', 'test')
        self.assertEqual(spec['timeout-minutes'], JOB_CAP)
        self.assertEqual([step.get('id') for step in spec['steps'] if 'timeout-minutes' in step],
                         ['python', 'install', 'tests'])
        self.assertGreaterEqual(DOCUMENTED_MAXIMUM, JOB_CAP)

    def test_the_workflows_page_states_the_caps(self) -> None:
        page = prose(ROOT / 'docs' / 'source' / 'contributing' / 'workflows.rst')
        stated = re.findall(r'caps of their own, of ((?:\d+, )+\d+) and (\d+) minutes', page)
        self.assertEqual([tuple(head.split(', ')) + (last,) for head, last in stated],
                         [tuple(str(cap) for cap in EXPERIMENTAL_CAPS.values())])
        self.assertEqual(re.findall(r"minutes, under the job's (\d+)", page), [str(EXPERIMENTAL_JOB_CAP)])


class TestTheScanReadsTheHelpersAnnotations(unittest.TestCase):
    """#2047: an annotation a ``util/`` script writes through util/_actions.py is read at its level.

    :func:`commands` is what keeps an ``::error`` out of every step a KTLO leg
    runs, so a script moving its annotations onto the helper must not move them out
    of its sight. A seeded check appends its call to a copy of ``KTLO summary``'s
    script, :file:`util/leg_summary.py`, and scans the step as it runs it.

    """

    def scan(self, seed: 'str', script: 'str' = SUMMARY_RUN) -> 'set[str]':
        """:func:`commands` of ``script``, with ``seed`` appended to the scripts it runs."""
        with tempfile.TemporaryDirectory() as tmp:
            for path in set(UTIL_SCRIPT.findall(script)):
                target = pathlib.Path(tmp) / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text((ROOT / path).read_text(encoding='utf-8') + '\n' + seed + '\n', encoding='utf-8')
            with unittest.mock.patch(f'{__name__}.ROOT', pathlib.Path(tmp)):
                return commands(script)

    def test_each_scripts_annotations_are_read(self) -> None:
        """The scripts on the helper are read as writing the levels they do, not as writing none."""
        for script, found in ((SUMMARY_RUN, {'warning'}), (EXPERIMENTAL_SUMMARY_RUN, {'warning'}),
                              ('/usr/bin/python3 util/apt_packages.py install --name "$ENGINE"', {'warning'}),
                              ("python util/pip_install.py -e '.[test]'", {LEVEL}),
                              ('python util/coverage_report.py', {'error'})):
            with self.subTest(script=script):
                self.assertEqual(commands(script), found)

    def test_a_helper_error_is_caught(self) -> None:
        for seed in ("_actions.annotate('error', 'seeded')",
                     "_actions.annotate(level='error', message='seeded')",
                     "_actions.annotate(message='seeded', level='error')",
                     "print(_actions.annotation('error', 'seeded', title='t'))",
                     "util._actions.annotate('error', 'seeded')",
                     "from _actions import annotate as report\nreport('error', 'seeded')",
                     "from util._actions import annotation\nprint(annotation('error', 'seeded'))"):
            with self.subTest(seed=seed):
                found = self.scan(seed)
                self.assertIn('error', found)
                self.assertFalse(found <= KTLO_COMMANDS)

    def test_a_level_it_cannot_read_is_caught(self) -> None:
        """A level the scan cannot tell is a warning counts as one no KTLO step may write."""
        for seed, unread in (("_actions.annotate(LEVEL, 'seeded')", '{LEVEL}'),
                             ("_actions.annotate(*('error', 'seeded'))", UNREAD),
                             ("_actions.annotate(**{'level': 'error', 'message': 'seeded'})", UNREAD),
                             ("_actions.annotate(LEVELS[0], 'seeded')", UNREAD)):
            with self.subTest(seed=seed):
                found = self.scan(seed)
                self.assertIn(unread, found)
                self.assertFalse(found <= KTLO_COMMANDS)

    def test_a_helper_warning_is_accepted(self) -> None:
        for seed in ("_actions.annotate('warning', 'seeded')", "_actions.annotation(level='notice', message='m')"):
            with self.subTest(seed=seed):
                self.assertLessEqual(self.scan(seed), KTLO_COMMANDS)

    def test_the_jobs_level_is_the_shells(self) -> None:
        """A ``level`` read from ``ANNOTATION_LEVEL`` is ``${ANNOTATION_LEVEL}``, as an f-string's is."""
        seed = "level = os.environ['ANNOTATION_LEVEL']\n_actions.annotate(level, 'seeded')"
        self.assertEqual(self.scan(seed), {'warning', LEVEL})

    def test_a_helper_call_in_the_shell_is_read(self) -> None:
        for script, found in (("python -c \"import _actions; _actions.annotate('error', 'm')\"", {'error'}),
                              ("python -c \"import _actions; _actions.annotation(level='notice', message='m')\"",
                               {'notice'})):
            with self.subTest(script=script):
                self.assertEqual(commands(script), found)

    def test_a_script_compileall_names_is_not_read_as_run(self) -> None:
        """#2206: compiling a script that writes ``::error`` writes nothing; running it still does."""
        self.assertIn('error', commands('python3 util/release_tags.py'))
        for script in ('python -m compileall -q util/release_tags.py',
                       'if ! python -m compileall -q \\\n'
                       '    util/release_tags.py \\\n'
                       '    util/release_upload.py; then'):
            with self.subTest(script=script):
                self.assertEqual(commands(script), set())
        self.assertIn('error', commands('python -m compileall -q util\npython3 util/release_tags.py'))

    def test_a_literal_command_is_still_read(self) -> None:
        for script in ('echo "::error::m"', "printf '::error::%s\\n' m"):
            with self.subTest(script=script):
                self.assertEqual(commands(script), {'error'})
        for seed in ('print(f"::error title={x}::m")', "_actions.say('::error::m')"):
            with self.subTest(seed=seed):
                self.assertIn('error', self.scan(seed))


if __name__ == '__main__':
    unittest.main()
