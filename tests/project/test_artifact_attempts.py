# -*- coding: utf-8 -*-
"""#3970: a job reads the artifact the latest attempt of its run uploaded.

A re-run's upload lands beside the earlier attempt's under the same name, and
neither download picks by attempt: ``actions/download-artifact`` takes the highest
artifact id, ``gh run download --name`` the first listed, and ids do not follow
upload time (JarryShaw/DictDumper#443). So each artifact a job reads from its own
run, or from the run a ``workflow_run`` reports, is uploaded as
``<name>-${{ github.run_attempt }}`` and read by pattern, and the reader takes the
highest attempt up to that run's own. The ``discussion`` jobs posting a report take
the attempt their producing job names instead (#3985, #3987).

* :class:`TestNoBareName`: no ``actions/download-artifact`` step and no ``gh run
  download`` in :file:`.github/workflows/` reads by name, or by a pattern matching
  an upload not named by attempt, and every upload is named by attempt but those
  :data:`UNREAD` names, which no job reads.
* :class:`TestTheLatestAttempt`: each reader, run under ``bash`` over the layout its
  download writes, takes the highest attempt up to the run's own, past a later
  attempt and a name that is no attempt; so do Coverage Comment's, CI Timing's
  baseline, and the two scripts that read a part per job, ``latest`` in
  :mod:`util.coverage_report` and :mod:`util.check_suite_report`.
  :mod:`tests.project.test_report_attempt` runs the ``discussion`` jobs'.

"""

from __future__ import annotations

import copy
import fnmatch
import os
import pathlib
import re
import shlex
import subprocess  # nosec: B404
import sys
import tempfile
import unittest
import unittest.mock
from typing import TYPE_CHECKING

from tests import _workflows
from tests._steps import BASH
from tests._support import bash_argv
from util import check_suite_report, coverage_report

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): reads the workflow files and runs their scripts, a question about the tree.
__tier__ = 'LATEST'

#: The suffix naming an upload by attempt.
SUFFIX = '-${{ github.run_attempt }}'
#: A ``gh run download`` and the rest of its command, its continued lines included.
GH = re.compile(r'\bgh run download\b(?P<args>(?:\\\n|[^\n])*)')
#: How a step names its own run's id.
OWN_RUN = ('$GITHUB_RUN_ID', '${GITHUB_RUN_ID}', '${{ github.run_id }}')
#: The ``gh run download`` options taking a value, and the kind of read each names.
GH_OPTIONS = {'--name': 'name', '-n': 'name', '--pattern': 'pattern', '-p': 'pattern',
              '--dir': None, '-D': None, '--repo': None, '-R': None}
#: The step after a ``download-artifact`` read by pattern, which takes the attempt.
PICK = "Pick the latest attempt's "
#: The package the conda readers take, and where ``conda-test`` installs it from.
CONDA, CHANNEL = 'pypcapkit-1.0.0-py_0.conda', '$RUNNER_TEMP/conda-channel/noarch'
#: Each reader of one artifact of its own run, by workflow and job: the file it holds,
#: and where the latest attempt's lands, in the workspace or ``$RUNNER_TEMP``, or
#: ``None`` for the directory the step outputs as ``dir``.
READERS = {
    ('benchmark.yml', 'pr'): ('table.rst', '$RUNNER_TEMP/benchmark-out'),
    ('conda-dry-run.yml', 'conda-test'): (CONDA, CHANNEL),
    ('conda-dry-run.yml', 'conda-test-ktlo'): (CONDA, CHANNEL),
    ('create-release.yml', 'conda'): (CONDA, None),
    ('create-release.yml', 'conda-test'): (CONDA, CHANNEL),
    ('create-release.yml', 'conda-test-ktlo'): (CONDA, CHANNEL),
    # #4517: the one wheel ``pypi`` built, which each KTLO leg installs.
    ('create-release.yml', 'pypi-ktlo'): ('pypcapkit-1.0.0-py3-none-any.whl', '$RUNNER_TEMP/wheel'),
    ('cron-conda.yml', 'conda-build'): ('conda-changes.patch', '$RUNNER_TEMP/conda-changes'),
    ('cron-conda.yml', 'conda-dist'): (CONDA, None),
    ('cron-conda.yml', 'conda-test'): (CONDA, CHANNEL),
    ('cron-conda.yml', 'conda-test-ktlo'): (CONDA, CHANNEL),
    ('cron-issue-pr-kinds.yml', 'pr'): ('kinds.json', '$RUNNER_TEMP/kinds'),
    ('cron-python-versions.yml', 'pr'): ('plan.json', '$RUNNER_TEMP/proposal'),
    ('deploy-pages.yml', 'publish-pages'): ('index.html', 'docs/build/html'),
}
#: The reader of a part per leg, each its own latest attempt, which :func:`coverage_report.latest` takes.
COVERAGE = ('unit-tests.yml', 'coverage')
#: The readers taking the attempt their producing job names, which
#: :mod:`tests.project.test_report_attempt` runs (#3985, #3987).
NAMED = {(name, 'discussion') for name in ('benchmark.yml', 'ci-timing.yml', 'cron-conda.yml',
                                           'cron-python-versions.yml', 'cron-vendor.yml', 'lint.yml')}
#: The readers of another run's artifact: Coverage Comment's of the Unit Tests run it
#: reports, and CI Timing's of its previous run's report.
OTHER_RUN = {('coverage-comment.yml', 'comment'), ('ci-timing.yml', 'report')}
#: The uploads not named by attempt, by their name up to its first expression: no job
#: or run reads them by attempt. A person reads the first three; util/ci_timing.py
#: reads ``junit-unit-*`` from other runs, where any attempt's file times its tests.
UNREAD = ('coverage-html', 'coverage-processes-log-', 'resource-monitor-',
          'junit-experimental-', 'junit-integration-', 'junit-unit-')
#: A ``gh`` answering ``run list`` with ``$FAKE_RUNS``, and ``run download ID ... -p P -D D``
#: with an artifact per attempt in ``$FAKE_ATTEMPTS``, and one named ``latest``, but
#: none for a run in ``$FAKE_EMPTY``.
FAKE_GH = '''\
import os, pathlib, sys
args = sys.argv[1:]
if args[:2] == ['run', 'list']:
    print('\\n'.join(os.environ['FAKE_RUNS'].split()))
    sys.exit(0)
assert args[:2] == ['run', 'download'], args
given = dict(zip(args[3::2], args[4::2]))
pattern = given.get('--pattern', given.get('-p'))
target = pathlib.Path(given.get('--dir', given.get('-D')))
assert pattern and pattern.endswith('-*'), args
if args[2] in os.environ.get('FAKE_EMPTY', '').split():
    sys.exit('no artifact matches any of the names or patterns provided')
for attempt in [*os.environ['FAKE_ATTEMPTS'].split(), 'latest']:
    part = target / (pattern[:-1] + attempt)
    part.mkdir(parents=True)
    (part / os.environ['FAKE_FILE']).write_text(f'{args[2]}:{attempt}\\n', encoding='utf-8')
'''
#: Each layout a reader is run over: the attempts uploaded, the run's attempt, and the one read.
CASES = (((1,), 1, 1), ((1, 2), 2, 2), ((2,), 2, 2), ((1,), 2, 1), ((1, 2, 3), 2, 2), ((9, 10), 10, 10))


def documents() -> 'dict[str, Any]':
    """Every workflow, parsed."""
    return {path.name: _workflows.load(path.name) for path in sorted(_workflows.WORKFLOWS.glob('*.y*ml'))}


def gh_reads(script: 'str') -> 'list[tuple[str, str, str]]':
    """Each ``gh run download`` in ``script``: the run it reads, what it reads by, and the value."""
    found = []
    for match in GH.finditer(script):
        run_id, kind, value = None, 'every artifact', ''
        args = iter(shlex.split(match['args'].replace('\\\n', ' '), comments=True))
        for arg in args:
            option, equals, given = arg.partition('=')
            if option in GH_OPTIONS:
                given = given if equals else next(args, '')
                kind, value = (GH_OPTIONS[option], given) if GH_OPTIONS[option] else (kind, value)
            elif not arg.startswith('-') and run_id is None:
                run_id = arg
        found.append(('own' if run_id in OWN_RUN else str(run_id), kind, value))
    return found


def reads(document: 'dict[str, Any]') -> 'list[tuple[str, int, str, str, str]]':
    """Each artifact read in ``document``: its job, step index, the run it reads, what it reads by, and the value."""
    found = []
    for job_id, job in (document.get('jobs') or {}).items():
        for index, step in enumerate(job.get('steps') or []):
            if str(step.get('uses', '')).startswith('actions/download-artifact@'):
                given = step.get('with') or {}
                kind = next((key for key in ('name', 'pattern', 'artifact-ids') if key in given), 'every artifact')
                found.append((job_id, index, str(given.get('run-id', 'own')), kind, str(given.get(kind, ''))))
            found.extend((job_id, index, *read) for read in gh_reads(str(step.get('run', ''))))
    return found


def uploads(document: 'dict[str, Any]') -> 'list[str]':
    """The name of each artifact ``document`` uploads, as written."""
    return [str((step.get('with') or {}).get('name', 'artifact')) for job in (document.get('jobs') or {}).values()
            for step in job.get('steps') or [] if str(step.get('uses', '')).startswith('actions/upload-artifact@')]


def problems(found: 'dict[str, Any]') -> 'list[str]':
    """Every upload in the workflows ``found`` not named by attempt, and every read by a name attempts share."""
    wrong = []
    every = [upload for document in found.values() for upload in uploads(document)]
    for name, document in sorted(found.items()):
        jobs = document.get('jobs') or {}
        mine = uploads(document)
        for upload in mine:
            if not upload.endswith(SUFFIX) and not upload.startswith(UNREAD):
                wrong.append(f'{name} uploads {upload}, not named by attempt')
        for job_id, index, run, kind, value in reads(document):
            step = jobs[job_id]['steps'][index]
            where = f"{name} {job_id}: {step.get('name') or step.get('uses')}"
            stems = {upload[:-len(SUFFIX)] + '-*' for upload in (mine if run == 'own' else every)
                     if upload.endswith(SUFFIX)}
            matched = [upload for upload in (mine if run == 'own' else every) if fnmatch.fnmatchcase(upload, value)]
            if kind in ('name', 'every artifact'):
                wrong.append(f'{where} reads {value or "every artifact"} by name')
            elif kind != 'pattern' or not matched or not all(upload.endswith(SUFFIX) for upload in matched):
                wrong.append(f"{where} reads {value}, matching {', '.join(matched) or 'no upload'}, not an upload "
                             'named by attempt')
            elif value not in stems and (name, job_id) != COVERAGE:
                wrong.append(f'{where} reads {value}, which takes more than one upload')
    return wrong


@unittest.skipUnless(_workflows.HAS_YAML, _workflows.NO_YAML)
class TestNoBareName(unittest.TestCase):
    """Every upload a job reads is named by attempt, and every download reads by attempt."""

    def setUp(self) -> None:
        self.documents = documents()

    def test_no_upload_or_download_shares_a_name_across_attempts(self) -> None:
        self.assertEqual(problems(self.documents), [])

    def test_the_scan_finds_each_reader(self) -> None:
        found = {(name, job_id, run == 'own', kind) for name, document in self.documents.items()
                 for job_id, _, run, kind, _ in reads(document)}
        self.assertEqual(found, {(name, job_id, (name, job_id) not in OTHER_RUN, 'pattern')
                                 for name, job_id in [*READERS, *NAMED, COVERAGE, *OTHER_RUN]})

    def test_each_upload_by_attempt_is_read(self) -> None:
        """An upload by attempt that nothing reads is a stale rename; ``job-summary-*`` is the report's."""
        patterns = [value for document in self.documents.values() for *_, value in reads(document)]
        patterns.append(check_suite_report.ARTIFACT)
        for name, document in sorted(self.documents.items()):
            for upload in uploads(document):
                with self.subTest(workflow=name, upload=upload):
                    read = any(fnmatch.fnmatchcase(upload, pattern) for pattern in patterns)
                    self.assertEqual(read, upload.endswith(SUFFIX))

    def test_each_unread_name_is_uploaded(self) -> None:
        every = [upload for document in self.documents.values() for upload in uploads(document)]
        for prefix in UNREAD:
            with self.subTest(prefix=prefix):
                self.assertTrue(any(upload.startswith(prefix) for upload in every), prefix)

    def test_a_read_by_name_is_caught(self) -> None:
        for name, job_id in sorted([*READERS, *NAMED, *OTHER_RUN]):
            with self.subTest(workflow=name, job=job_id):
                found = _workflows.load(name)
                [(_, index, _, _, value)] = [read for read in reads(found) if read[0] == job_id]
                # Its own copy: `conda-test-ktlo` runs `conda-test`'s steps by YAML alias.
                found['jobs'][job_id]['steps'] = copy.deepcopy(found['jobs'][job_id]['steps'])
                step = found['jobs'][job_id]['steps'][index]
                bare = value[:-len('-*')]
                if 'run' in step:
                    step['run'] = re.sub(rf"(--pattern|-p) '{re.escape(value)}'", rf'\1 {bare}', step['run'])
                    step['run'] = step['run'].replace(f'--pattern {bare}', f'--name {bare}').replace(
                        f'-p {bare}', f'-n {bare}')
                else:
                    step['with'] = {'name': bare, 'path': step['with']['path']}
                self.assertEqual(problems({name: found}), [f"{name} {job_id}: {step['name']} reads {bare} by name"])
        found = _workflows.load('lint.yml')
        index = reads(found)[0][1]
        del found['jobs']['discussion']['steps'][index]['with']['pattern']
        self.assertEqual(problems({'lint.yml': found}),
                         ['lint.yml discussion: Download the report reads every artifact by name'])

    def test_an_upload_or_pattern_an_earlier_attempt_shares_is_caught(self) -> None:
        found = _workflows.load('create-release.yml')
        [upload] = [step for step in found['jobs']['conda-build']['steps']
                    if step.get('name') == 'Upload the conda package']
        upload['with']['name'] = 'conda-package'
        self.assertEqual(problems({'create-release.yml': found}), [
            'create-release.yml uploads conda-package, not named by attempt',
            *(f'create-release.yml {job_id}: Download the conda package reads conda-package-*, matching no upload, '
              'not an upload named by attempt' for job_id in ('conda-test', 'conda-test-ktlo', 'conda'))])
        found = _workflows.load('lint.yml')
        index = reads(found)[0][1]
        found['jobs']['discussion']['steps'][index]['with']['pattern'] = 'lint-*'
        self.assertEqual(problems({'lint.yml': found}), [
            'lint.yml discussion: Download the report reads lint-*, which takes more than one upload'])
        found = _workflows.load('unit-tests.yml')
        found['jobs']['coverage']['steps'][-1]['with']['name'] = 'coverage-data-stray'
        self.assertEqual(problems({'unit-tests.yml': found}), [
            'unit-tests.yml uploads coverage-data-stray, not named by attempt',
            'unit-tests.yml coverage: Download coverage data reads coverage-data-*, matching '
            + ', '.join(upload for upload in uploads(found) if upload.startswith('coverage-data-'))
            + ', not an upload named by attempt'])

    def test_another_runs_read_is_judged_too(self) -> None:
        self.assertEqual(gh_reads('gh run download "$RUN_ID" --name coverage-summary --dir "$dir"'),
                         [('$RUN_ID', 'name', 'coverage-summary')])
        self.assertEqual(gh_reads('gh run download "$GITHUB_RUN_ID" -n x \\\n  -D y\ngh run download 1 -p z-*'),
                         [('own', 'name', 'x'), ('1', 'pattern', 'z-*')])
        self.assertEqual(gh_reads('gh run download "$GITHUB_RUN_ID" --pattern=x-* --dir=y'),
                         [('own', 'pattern', 'x-*')])
        found = _workflows.load('coverage-comment.yml')
        step = found['jobs']['comment']['steps'][0]
        step['run'] = step['run'].replace("--pattern 'coverage-summary-*'", '--name coverage-summary')
        self.assertEqual(problems({**self.documents, 'coverage-comment.yml': found}), [
            'coverage-comment.yml comment: Post or update the coverage comment reads coverage-summary by name'])


@unittest.skipUnless(_workflows.HAS_YAML, _workflows.NO_YAML)
@unittest.skipIf(not BASH or os.name == 'nt', 'needs bash and a POSIX shell')
class TestTheLatestAttempt(unittest.TestCase):
    """Each reader of a run's artifact takes the highest attempt up to that run's own.

    download-artifact writes a lone match into ``path`` itself and each of several
    into ``path/<name>``; ``gh run download --pattern`` always the latter.

    """

    def setUp(self) -> None:
        self.documents = documents()
        tmp = tempfile.TemporaryDirectory(prefix='pcapkit-3970-')  # pylint: disable=consider-using-with
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name)
        self.bin = self.tmp / 'bin'
        self.bin.mkdir()
        gh = self.bin / 'gh'
        gh.write_text(f'#!{sys.executable}\n{FAKE_GH}', encoding='utf-8')
        gh.chmod(0o755)

    def bash(self, script: 'str', work: 'pathlib.Path', **env: 'str') -> 'subprocess.CompletedProcess[str]':
        """``script``, run under ``bash -eo pipefail`` in ``work``, with the fake ``gh`` first on ``PATH``."""
        path = work.parent / f'{work.name}.sh'
        path.write_text(script, encoding='utf-8')
        given = {'PATH': f"{self.bin}{os.pathsep}{os.environ.get('PATH', '')}", 'LC_ALL': 'C',
                 'GITHUB_REPOSITORY': 'owner/repository', 'GITHUB_RUN_ID': '1', **env}
        return subprocess.run(bash_argv('-eo', 'pipefail', str(path), executable=str(BASH)),  # nosec: B603
                              cwd=work, env=given, capture_output=True, text=True, check=False, timeout=30)

    def reader(self, name: 'str', job_id: 'str') -> 'tuple[dict[str, Any], dict[str, Any]]':
        """Job ``job_id``'s read of its run's artifact, and the step taking the attempt."""
        steps = self.documents[name]['jobs'][job_id]['steps']
        [(_, index, *_)] = [read for read in reads(self.documents[name]) if read[0] == job_id]
        if 'run' in steps[index]:
            return steps[index], steps[index]
        self.assertTrue(steps[index + 1]['name'].startswith(PICK), steps[index + 1]['name'])
        return steps[index], steps[index + 1]

    def run_reader(self, name: 'str', job_id: 'str', attempts: 'tuple[int, ...]', run_attempt: 'int',
                   work: 'pathlib.Path') -> 'subprocess.CompletedProcess[str]':
        """The reader's script, run in ``work`` over ``attempts``' artifacts, with the run at ``run_attempt``."""
        read, pick = self.reader(name, job_id)
        file, _ = READERS[(name, job_id)]
        workspace, temp = work / 'workspace', work / 'temp'
        workspace.mkdir(parents=True)
        temp.mkdir()
        if 'with' in read:
            root = workspace / read['with']['path'].replace('${{ runner.temp }}', str(temp))
            prefix = read['with']['pattern'][:-1]
            for attempt in [*map(str, attempts), *(['latest'] if len(attempts) > 1 else [])]:
                part = root / f'{prefix}{attempt}' if len(attempts) > 1 else root
                part.mkdir(parents=True, exist_ok=True)
                (part / file).write_text(f'1:{attempt}\n', encoding='utf-8')
        return self.bash(pick['run'], workspace, RUNNER_TEMP=str(temp), GITHUB_RUN_ATTEMPT=str(run_attempt),
                         GITHUB_OUTPUT=str(work / 'output'), FAKE_ATTEMPTS=' '.join(map(str, attempts)),
                         FAKE_FILE=file)

    def test_each_reader_is_tested(self) -> None:
        found = {(name, job_id) for name, document in self.documents.items() for job_id, *_ in reads(document)}
        self.assertEqual(found - {COVERAGE, *OTHER_RUN} - NAMED, set(READERS))

    def test_each_reader_takes_the_latest_attempt_up_to_its_runs(self) -> None:
        for (name, job_id), (file, landing) in sorted(READERS.items()):
            for attempts, run_attempt, latest in CASES:
                with self.subTest(workflow=name, job=job_id, attempts=attempts, run_attempt=run_attempt):
                    work = self.tmp / f"{name}-{job_id}-{'-'.join(map(str, attempts))}-{run_attempt}"
                    result = self.run_reader(name, job_id, attempts, run_attempt, work)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    if landing is None:
                        (line,) = (work / 'output').read_text(encoding='utf-8').splitlines()
                        self.assertTrue(line.startswith('dir='), line)
                        landed = pathlib.Path(line[len('dir='):])
                    else:
                        landed = work / 'workspace' / landing.replace('$RUNNER_TEMP', str(work / 'temp'))
                    self.assertEqual((landed / file).read_text(encoding='utf-8'), f'1:{latest}\n')

    def test_a_gh_reader_with_no_attempt_up_to_its_runs_fails(self) -> None:
        for name, job_id in sorted(key for key in READERS if 'run' in self.reader(*key)[0]):
            with self.subTest(workflow=name, job=job_id):
                result = self.run_reader(name, job_id, (3,), 2, self.tmp / f'{name}-{job_id}-none')
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn('artifact from attempt 2 or earlier.', result.stdout)

    def test_each_publisher_finds_the_package_in_the_directory_picked(self) -> None:
        for name, job_id in sorted(key for key, (_, landing) in READERS.items() if landing is None):
            with self.subTest(workflow=name, job=job_id):
                steps = self.documents[name]['jobs'][job_id]['steps']
                _, pick = self.reader(name, job_id)
                after = steps[steps.index(pick) + 1]
                self.assertEqual(after['env'], {'PACKAGE_DIR': f"${{{{ steps.{pick['id']}.outputs.dir }}}}"})
                self.assertEqual(after['run'], 'python3 util/release_conda.py downloaded "$PACKAGE_DIR"')

    def test_coverage_comment_reads_the_latest_summary_up_to_its_attempt(self) -> None:
        """Through the guard after the loop, which posts nothing when every summary is from a later attempt."""
        (step,) = _workflows.steps('coverage-comment.yml', 'comment')
        self.assertEqual(step['env']['RUN_ATTEMPT'], '${{ github.event.workflow_run.run_attempt }}')
        self.assertIn('*[!0-9]*|\'\') echo "::error::unexpected run attempt"; exit 1 ;;', step['run'])
        self.assertIn('python3 - "$summary" > "$RUNNER_TEMP/body.md"', step['run'])
        found = re.search(r'\n(\s*summary=\n.*?\n\s*done\nif \[ -z "\$summary" \]; then\n.*?\nfi\n)', step['run'],
                          re.S)
        assert found is not None, 'the comment step picks no summary, or goes on without one'
        # The trap prints `summary` at the guard's `exit 0` as at the end.
        script = 'trap \'printf "summary=%s\\n" "$summary"\' EXIT\n' + found.group(1)
        for attempts, run_attempt, latest in (*CASES, ((3,), 2, None)):
            with self.subTest(attempts=attempts, run_attempt=run_attempt):
                work = self.tmp / f"comment-{'-'.join(map(str, attempts))}-{run_attempt}"
                for attempt in (*attempts, 'latest'):
                    (work / f'coverage-summary-{attempt}').mkdir(parents=True)
                result = self.bash(script, self.tmp, dir=str(work), RUN_ID='7', RUN_ATTEMPT=str(run_attempt))
                if latest is None:
                    expected = [f'::notice::Run 7 has no coverage-summary from attempt {run_attempt} or earlier.',
                                'summary=']
                else:
                    expected = [f'summary={work}/coverage-summary-{latest}/coverage-summary.json']
                self.assertEqual((result.returncode, result.stdout.splitlines()), (0, expected), result.stderr)

    def test_ci_timing_takes_the_previous_runs_last_report(self) -> None:
        steps = _workflows.steps('ci-timing.yml', 'report')
        (step,) = [step for step in steps if step.get('name') == 'Fetch the previous report as the baseline']
        for runs, empty, attempts, baseline in (('9 8', '', '1', '8:1'), ('9 8 7', '8', '1 3 2', '7:3'),
                                                ('9', '', '2', None), ('9 8', '8', '1', None)):
            with self.subTest(runs=runs, empty=empty, attempts=attempts):
                work = self.tmp / f"timing-{runs.replace(' ', '-')}-{empty}-{attempts.replace(' ', '-')}"
                work.mkdir()
                result = self.bash(step['run'], work, REPO='owner/repository', RUN_ID='9', RUNNER_TEMP=str(work),
                                   FAKE_RUNS=runs, FAKE_EMPTY=empty, FAKE_ATTEMPTS=attempts,
                                   FAKE_FILE='report.json')
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                report = work / 'prev' / 'report.json'
                if baseline is None:
                    self.assertFalse(report.exists())
                    self.assertIn('::notice title=No baseline::', result.stdout)
                else:
                    self.assertEqual(report.read_text(encoding='utf-8'), f'{baseline}\n')
                    self.assertIn(f'Baseline: run {baseline.replace(":", ", attempt ")}', result.stdout)


class TestTheScripts(unittest.TestCase):
    """The scripts reading a part per job each take that part's latest attempt."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix='pcapkit-3970-')  # pylint: disable=consider-using-with
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name)

    def test_coverage_report_reads_each_part_from_its_latest_attempt(self) -> None:
        part = str(self.tmp / 'coverage-data-all')
        for suffix in ('1', '2', '3', 'latest', '10x'):
            os.mkdir(f'{part}-{suffix}')
        (self.tmp / 'coverage-data-all-9').write_text('a file, not a part', encoding='utf-8')
        os.mkdir(self.tmp / 'coverage-data-all-1-4')
        self.assertEqual(coverage_report.latest(part, 2), f'{part}-2')
        self.assertEqual(coverage_report.latest(part, 5), f'{part}-3')
        for given, found in (('1', f'{part}-1'), ('', f'{part}-3'), ('x', f'{part}-3')):
            with self.subTest(GITHUB_RUN_ATTEMPT=given), \
                    unittest.mock.patch.dict(os.environ, {'GITHUB_RUN_ATTEMPT': given}):
                self.assertEqual(coverage_report.latest(part), found)
        # A part named as its own directory, or one with no attempt up to the run's, is passed on as it is.
        self.assertEqual(coverage_report.latest(str(self.tmp / 'coverage-data-latest-half-1'), 1),
                         str(self.tmp / 'coverage-data-latest-half-1'))

    def test_the_coverage_job_names_each_part_by_the_name_its_attempts_share(self) -> None:
        if not _workflows.HAS_YAML:
            self.skipTest(_workflows.NO_YAML)
        steps = _workflows.steps('unit-tests.yml', 'coverage')
        (report,) = [step for step in steps if step.get('name') == 'Report coverage']
        parts = report['run'].split()[3:]
        self.assertEqual(parts, ['coverage-data/coverage-data-all', 'coverage-data/coverage-data-latest-half-1',
                                 'coverage-data/coverage-data-latest-half-2'])
        self.assertNotIn('GITHUB_RUN_ATTEMPT', report.get('env') or {})

    def test_the_report_reads_each_jobs_latest_summary(self) -> None:
        names = ('job-summary-test-0-1', 'job-summary-test-0-2', 'job-summary-test-0-3', 'job-summary-test-1-1',
                 'job-summary-test-ktlo-2-1', 'job-summary-coverage-0-2', 'job-summary-x-1')
        folders = [self.tmp, *(self.tmp / name for name in names)]
        for attempt, kept in ((1, ('test-0-1', 'test-1-1', 'test-ktlo-2-1', 'x-1')),
                              (2, ('test-0-2', 'test-1-1', 'test-ktlo-2-1', 'coverage-0-2', 'x-1')),
                              (None, ('test-0-3', 'test-1-1', 'test-ktlo-2-1', 'coverage-0-2', 'x-1'))):
            with self.subTest(attempt=attempt):
                self.assertEqual(check_suite_report.latest(folders, attempt),
                                 [self.tmp, *(folder for folder in folders[1:]
                                              if folder.name[len('job-summary-'):] in kept)])

    def test_the_download_passes_the_runs_attempt(self) -> None:
        for name, text in (('job-summary-a-0-1', 'first\n'), ('job-summary-a-0-2', 'second\n'),
                           ('job-summary-a-0-3', 'third\n')):
            (self.tmp / name).mkdir()
            (self.tmp / name / 'job-summary.md').write_text(text, encoding='utf-8')
        done = subprocess.CompletedProcess([], 0, '', '')
        with unittest.mock.patch.object(check_suite_report.subprocess, 'run', return_value=done):
            self.assertEqual(check_suite_report.download('o/r', '1', self.tmp, '2'),
                             ([('job-summary-a-0-2', 'second\n')], ''))
            self.assertEqual(check_suite_report.download('o/r', '1', self.tmp),
                             ([('job-summary-a-0-3', 'third\n')], ''))
            self.assertEqual(check_suite_report.download('o/r', '1', self.tmp, '2; rm'),
                             ([], "the run attempt '2; rm' is not a number"))

    def test_each_report_step_passes_the_runs_attempt(self) -> None:
        if not _workflows.HAS_YAML:
            self.skipTest(_workflows.NO_YAML)
        for name in ('ci-reports.yml', 'coverage-comment.yml'):
            (step,) = [step for step in _workflows.steps(name, 'discussion')
                       if step.get('name') == 'Write the run report']
            with self.subTest(workflow=name):
                self.assertEqual(step['env']['RUN_ATTEMPT'], '${{ github.event.workflow_run.run_attempt }}')


if __name__ == '__main__':
    unittest.main()
