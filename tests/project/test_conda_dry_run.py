# -*- coding: utf-8 -*-
"""Conda Dry Run runs Create Release's conda build and install test before the release, and publishes nothing.

Create Release builds and install-tests the conda package only once ``github-release``
is approved, so :file:`.github/workflows/conda-dry-run.yml` runs those jobs before:
on a dispatch, and on a pull request changing what they read
(JarryShaw/DictDumper@be00795).

* :class:`TestTheJobsAreCreateReleases`: each job is Create Release's job of the
  same id, compared whole, less what reads the release: its ``needs:`` on the jobs no
  dry run has, an ``if:`` reading one of those, an output it leaves out or the event
  that started the release, and each step reading the release tags or the indexes,
  with the outputs of those. A change to either copy fails here until the other
  follows. An ``if:`` both copies carry passes that comparison and could skip a
  job and each job needing it, or a step the release runs, so no job or step has
  one but the ``conda-test`` jobs' own.
* :class:`TestItPublishesNothing`: nothing tags, pushes, uploads to an index or a
  release, posts, or refers to a secret or the job's token (by name, by index or
  whole) in a step, a job's other keys or the workflow's own, as its ``env:``; no
  job names an environment or passes on secrets, and each holds
  ``contents: read`` alone; its one upload is the artifact the ``conda-test`` jobs
  install. The checkouts and setup-python read the token through their default
  inputs, under ``contents: read``. The same scan finds each of Create Release's
  publishers, so it reads what it passes.
* :class:`TestWhenItRuns`: a dispatch, and a pull request into Unit Tests' branches
  changing a file the jobs read: the recipe and the license file it names,
  :file:`pyproject.toml`, which the recipe's ``pip install .`` builds, the module it
  takes ``__version__`` from, both workflows, and each script the jobs run with the
  modules it imports and the files it names. The filter passes over the rest of the
  package, which Unit Tests builds and imports on the same pull requests,
  :file:`README.md`, which the build reads but builds without, the docs and tests,
  and the scripts only the left-out steps run. A pull request's runs supersede each
  other, and a dispatch's never.

"""

from __future__ import annotations

import ast
import copy
import re
import unittest
from typing import TYPE_CHECKING

try:
    import tomllib
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

from tests import _workflows
from tests._tiers import ROOT

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): reads the workflows and the files their jobs read, a question about the tree.
__tier__ = 'LATEST'

NAME = 'conda-dry-run.yml'
RELEASE = 'create-release.yml'
#: Its jobs, in order, each Create Release's job of the same id.
SHARED = ('version_check', 'conda-build', 'conda-test', 'conda-test-ktlo')
#: The jobs of Create Release those need that no dry run has: the Vendor Update
#: reader, the release test gate, the approval and the tag.
RELEASE_ONLY = frozenset({'vendor_update', 'unit-tests', 'github', 'tag'})
#: What a step reading the release tags or the indexes uses or runs: no tag names a
#: commit before the release.
EVIDENCE = re.compile(r'mukunku/tag-exists-action@|\butil/release_(?:tags|tiers|published)\.py\b')
#: Each shared job's steps :data:`EVIDENCE` leaves out, by name, or by id where unnamed.
LEFT_OUT = {
    'version_check': ['check_tag', 'check_conda_tag', 'Read the released Python versions',
                      'Check PyPI publish completeness', 'Check Anaconda publish completeness',
                      "Check which commit the version's tag names"],
    'conda-build': ["Check the release tags name this run's commit"],
    'conda-test': [],
    'conda-test-ktlo': [],
}
#: The one ``if:`` a dry-run job may carry, on the ``conda-test`` jobs, as Create Release has it.
KEPT_IF = "${{ !cancelled() && needs.conda-build.result == 'success' }}"
#: ``conda-test-ktlo``'s, which also skips while the KTLO tier holds no CPython,
#: so while its matrix would have no leg to skip (#4492).
KTLO_IF = "${{ !cancelled() && needs.conda-build.result == 'success' && " \
          "join(fromJSON(needs.version_check.outputs.PYTHON_CONDA_KTLO)) != '' }}"
#: The ``if:``\ s the ``conda-test`` jobs' steps carry, by step and in order, as Create
#: Release has them: each runs once an earlier step succeeded, the install also waits
#: for a leg at or above the tree's Python floor (#3699), and the summary on a KTLO leg.
KEPT_STEP_IFS = [
    ("Pick the latest attempt's package", "${{ steps.download.outcome == 'success' }}"),
    ('Conda environment creation and activation', "${{ steps.pick.outcome == 'success' }}"),
    ('Index the local channel', "${{ steps.miniconda.outcome == 'success' }}"),
    ("Check the tree's Python floor", "${{ steps.miniconda.outcome == 'success' }}"),
    ('Install the conda package', "${{ steps.index.outcome == 'success' && steps.floor.outputs.below != 'true' }}"),
    ('Test the conda package', "${{ steps.install.outcome == 'success' }}"),
    ('KTLO summary', '${{ !cancelled() && matrix.ktlo == true }}'),
]
#: The ``if:`` of a sparse checkout's second attempt, which runs only when the
#: first failed (#3977), and the step it is allowed on.
RETRY_IF = ('Retry the checkout', "${{ steps.checkout.outcome == 'failure' }}")
#: What an ``if:`` reads of the event that started the release.
EVENT = re.compile(r'\bgithub\.(?:event|event_name|ref_name|actor_id)\b|\bvars\.')
#: What a step that tags, pushes, uploads to an index or a release, posts, or refers
#: to a secret or the job's token (by name, by index or whole) uses or runs, a
#: reference as :data:`tests._workflows.READ` finds it.
#: ``actions/upload-artifact`` is not one: its artifact stays in the run.
#: ``mukunku/tag-exists-action`` reads the token by default.
PUBLISHING = re.compile(r'softprops/action-gh-release@|pypa/gh-action-pypi-publish@|anaconda/actions/upload-package@|'
                        r'webfactory/ssh-agent@|actions/create-github-app-token@|mukunku/tag-exists-action@|'
                        r'util/release_(?:upload|reset_build)\.py|\bgit\s+(?:push|tag)\b|\bgh\s|'
                        + _workflows.READ.pattern)
#: Create Release's jobs and steps the scan must find, as ``job`` or ``job: step``.
PUBLISHERS = ('vendor_update', 'github', 'tag', 'pypi', 'pypi-ktlo', 'conda', "github: Mint the release App's token",
              'github: Create Release', 'tag: Load maintenance deploy key', 'tag: Create Tag',
              'tag: Reset Build Number', 'pypi: Publish to PyPI', 'pypi: Publish package to TestPyPI',
              'pypi: Upload package to GitHub Release', 'conda: Upload conda packages to Anaconda',
              'conda: Upload package to GitHub Release')
#: A script under :file:`util/`, as a ``run:`` names it.
SCRIPT = re.compile(r'\butil/(\w+)\.py\b')
RECIPE = 'conda/pypcapkit/meta.yaml'
#: The recipe's ``license_file`` list.
LICENSE_FILES = re.compile(r'(?m)^  license_file:\n((?:    - .+\n)+)')
#: What the recipe's ``pip install .`` builds from: its dependencies, its Python
#: floor and its build backend.
BUILT_FROM = ('pyproject.toml',)
#: Files the filter passes over, one of each kind: the package other than
#: :func:`versioned`'s module, which Unit Tests builds and imports on every pull
#: request the dry run runs on; :file:`README.md`, which the build reads but builds
#: without, and which Unit Tests' installs read on each of those, docs-only ones
#: included; the docs; the tests; and the scripts only the left-out steps run.
PASSED_OVER = ('README.md', 'pcapkit/protocols/protocol.py', 'docs/source/index.rst', 'tests/__init__.py',
               'util/release_tags.py', 'util/release_tiers.py')
#: A filter entry :func:`matched` reads: a path, or a directory with ``/**``.
ENTRY = re.compile(r'[\w.-]+(?:/[\w.-]+)*(?:/\*\*)?')


def needs(job: 'dict[str, Any]') -> 'list[str]':
    value = job.get('needs', [])
    return [value] if isinstance(value, str) else list(value)


def matches(pattern: 're.Pattern[str]', value: 'object') -> 'bool':
    """Whether ``pattern`` matches a string of ``value``, a part of a parsed workflow, each searched as it stands.

    In its :func:`repr`, a line break is ``\\n``, which leaves no word boundary before a command or a read opening the
    next line.
    """
    return any(pattern.search(text) for text in _workflows.strings(value))


def shared(release: 'dict[str, Any]') -> 'dict[str, dict[str, Any]]':
    """Create Release's jobs ``release`` as the dry run runs them: :data:`SHARED`, each less what reads the release."""
    jobs = {job_id: copy.deepcopy(release[job_id]) for job_id in SHARED}
    dropped = {}  # type: dict[str, set[str]]
    for job_id, job in jobs.items():
        ids = {str(step.get('id')) for step in job['steps'] if matches(EVIDENCE, step)}
        job['steps'] = [step for step in job['steps'] if not matches(EVIDENCE, step)]
        outputs = job.get('outputs') or {}
        dropped[job_id] = {key for key, value in outputs.items()
                           if any(f'steps.{step_id}.' in str(value) for step_id in ids)}
        for key in dropped[job_id]:
            del outputs[key]
    for job in jobs.values():
        condition = str(job.get('if', ''))
        read = {(job_id, key) for job_id, key in re.findall(r'\bneeds\.([\w-]+)\.outputs\.(\w+)', condition)}
        if (set(re.findall(r'\bneeds\.([\w-]+)', condition)) & RELEASE_ONLY or EVENT.search(condition)
                or any(key in dropped.get(job_id, ()) for job_id, key in read)):
            del job['if']
        if 'needs' in job:
            job['needs'] = [name for name in needs(job) if name not in RELEASE_ONLY]
            if not job['needs']:
                del job['needs']
    return jobs


def exposed(spec: 'dict[str, Any]') -> 'list[str]':
    """Each job of ``spec`` naming an environment, passing on secrets or holding more than ``contents: read``, and
    each publishing step.

    What publishes outside the steps counts too: ``workflow`` for the workflow's own
    keys, as an ``env:`` reading a secret, and the job for its other keys.
    """
    found = ['workflow'] if matches(PUBLISHING, {k: v for k, v in spec.items() if k != 'jobs'}) else []
    for job_id, job in spec['jobs'].items():
        if ('environment' in job or 'secrets' in job or job.get('permissions') != {'contents': 'read'}
                or matches(PUBLISHING, {k: v for k, v in job.items() if k != 'steps'})):
            found.append(job_id)
        found += [f'{job_id}: {step.get("name") or step.get("uses")}' for step in job.get('steps') or []
                  if matches(PUBLISHING, step)]
    return found


def imported(path: 'str') -> 'set[str]':
    """``path``, a script under :file:`util/`, and each module of :file:`util/` it imports, transitively."""
    found, todo = set(), [path]  # type: set[str], list[str]
    while todo:
        path = todo.pop()
        if path in found:
            continue
        found.add(path)
        tree = ast.parse((ROOT / path).read_text(encoding='utf-8'))
        names = [alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names]
        names += [alias.name if node.module == 'util' else str(node.module) for node in ast.walk(tree)
                  if isinstance(node, ast.ImportFrom) and not node.level for alias in node.names]
        todo += [f'util/{name}.py' for name in names if (ROOT / 'util' / f'{name}.py').is_file()]
    return found


def named(path: 'str') -> 'set[str]':
    """Each file of the repository ``path``, a script under :file:`util/`, names at its top as ``ROOT / ...``."""
    found = set()
    for node in ast.parse((ROOT / path).read_text(encoding='utf-8')).body:
        value = node.value if isinstance(node, (ast.Assign, ast.AnnAssign)) else None
        parts = []  # type: list[str]
        while isinstance(value, ast.BinOp) and isinstance(value.op, ast.Div) and isinstance(value.right, ast.Constant):
            parts.insert(0, str(value.right.value))
            value = value.left
        if isinstance(value, ast.Name) and value.id == 'ROOT' and parts and ROOT.joinpath(*parts).is_file():
            found.add('/'.join(parts))
    return found


def versioned() -> 'str':
    """The module :file:`pyproject.toml`'s dynamic version reads ``__version__`` from."""
    if tomllib is None:  # pragma: no cover
        raise unittest.SkipTest('tomllib is Python 3.11 or later')
    project = tomllib.loads((ROOT / 'pyproject.toml').read_text(encoding='utf-8'))
    module = project['tool']['setuptools']['dynamic']['version']['attr'].rpartition('.')[0].replace('.', '/')
    return f'{module}/__init__.py' if (ROOT / module).is_dir() else f'{module}.py'


def read(spec: 'dict[str, Any]') -> 'set[str]':
    """Each file of the repository a job of ``spec``, the dry run, reads.

    Of the package, only :func:`versioned`'s module; of a sparse checkout, the files
    it names, as a directory's are the scripts run from it.
    """
    found = {f'.github/workflows/{NAME}', f'.github/workflows/{RELEASE}', *BUILT_FROM, versioned()}
    for job in spec['jobs'].values():
        for step in job.get('steps') or []:
            found.update(entry for entry in str((step.get('with') or {}).get('sparse-checkout', '')).split()
                         if (ROOT / entry).is_file())
            for script in SCRIPT.findall(str(step.get('run', ''))):
                for path in imported(f'util/{script}.py'):
                    found |= {path, *named(path)}
    found.update(path.relative_to(ROOT).as_posix() for path in (ROOT / 'conda').rglob('*') if path.is_file())
    for block in LICENSE_FILES.findall((ROOT / RECIPE).read_text(encoding='utf-8')):
        found.update(line.strip()[2:].strip() for line in block.splitlines())
    return found


def matched(path: 'str', entries: 'list[str]') -> 'bool':
    """Whether ``path`` is one of ``entries``, or under one ending in ``/**``."""
    return any(path == entry or (entry.endswith('/**') and path.startswith(entry[:-2])) for entry in entries)


def unfiltered(spec: 'dict[str, Any]', entries: 'list[str]') -> 'list[str]':
    """Each file :func:`read` finds that no entry of ``entries`` matches, sorted."""
    return [path for path in sorted(read(spec)) if not matched(path, entries)]


@unittest.skipUnless(_workflows.HAS_YAML, _workflows.NO_YAML)
class TestTheJobsAreCreateReleases(unittest.TestCase):

    def test_it_runs_the_shared_jobs_alone(self) -> 'None':
        self.assertEqual(list(_workflows.load(NAME)['jobs']), list(SHARED))

    def test_each_job_is_create_releases(self) -> 'None':
        dry, release = _workflows.load(NAME)['jobs'], shared(_workflows.load(RELEASE)['jobs'])
        for job_id in SHARED:
            with self.subTest(job=job_id):
                self.assertEqual(dry[job_id], release[job_id])

    def test_no_job_or_step_has_an_if_but_the_conda_tests_own(self) -> 'None':
        """:func:`shared` keeps an ``if:`` both copies carry, which passes the comparison.

        In the dry run, on every dispatch and pull request, one on a job could skip it and each job needing it, and
        one on a step could skip a step the release runs, while the run shows green.
        """
        for name, jobs in ((RELEASE, shared(_workflows.load(RELEASE)['jobs'])), (NAME, _workflows.load(NAME)['jobs'])):
            for job_id in SHARED:
                tests = job_id.startswith('conda-test')
                found = [(step.get('name') or step.get('uses'), step['if']) for step in jobs[job_id]['steps']
                         if 'if' in step]
                retry = [RETRY_IF] if any(step.get('name') == RETRY_IF[0]
                                          for step in jobs[job_id]['steps']) else []
                with self.subTest(workflow=name, job=job_id):
                    self.assertEqual(jobs[job_id].get('if'),
                                     KTLO_IF if job_id == 'conda-test-ktlo' else KEPT_IF if tests else None)
                    self.assertEqual(found, [*retry, *(KEPT_STEP_IFS if tests else [])])

    def test_only_what_reads_the_release_is_left_out(self) -> 'None':
        """What :func:`shared` takes away: each need of a job no dry run has, each step and ``if:`` reading the release."""
        release = _workflows.load(RELEASE)['jobs']
        dry = shared(release)
        self.assertEqual({name for job_id in SHARED for name in needs(release[job_id])} - set(SHARED), RELEASE_ONLY)
        steps = {job_id: [step.get('name') or step.get('id') for step in release[job_id]['steps']
                          if matches(EVIDENCE, step)] for job_id in SHARED}
        self.assertEqual(steps, LEFT_OUT)
        self.assertEqual([job_id for job_id in SHARED if 'if' in release[job_id] and 'if' not in dry[job_id]],
                         ['version_check', 'conda-build'])
        self.assertEqual(sorted(set(release['version_check']['outputs']) - set(dry['version_check']['outputs'])),
                         ['PCAPKIT_CONDA_COMPLETE', 'PCAPKIT_CONDA_TAG_EXISTS', 'PCAPKIT_PYPI_COMPLETE',
                          'PCAPKIT_RELEASED_AT', 'PCAPKIT_RELEASED_ELSEWHERE', 'PCAPKIT_TAG_EXISTS'])

    def test_a_script_reading_the_release_on_a_later_line_is_left_out(self) -> 'None':
        for script in ('util/release_tags.py check', 'util/release_tiers.py', 'util/release_published.py'):
            with self.subTest(script=script):
                release = _workflows.load(RELEASE)['jobs']
                release['conda-build']['steps'].append({'name': 'Read the release', 'run': f'set -e\n{script}'})
                kept = [step.get('name') for step in shared(release)['conda-build']['steps']]
                self.assertNotIn('Read the release', kept)

    def test_the_ktlo_legs_run_conda_tests_steps(self) -> 'None':
        """The ``&conda-test-steps`` alias, as in Create Release."""
        text = (_workflows.WORKFLOWS / NAME).read_text(encoding='utf-8')
        self.assertRegex(text, r'(?m)^    steps: &conda-test-steps$')
        self.assertRegex(text, r'(?m)^    steps: \*conda-test-steps$')


@unittest.skipUnless(_workflows.HAS_YAML, _workflows.NO_YAML)
class TestItPublishesNothing(unittest.TestCase):

    def test_no_job_or_step_publishes(self) -> 'None':
        spec = _workflows.load(NAME)
        self.assertEqual(spec['permissions'], {})
        self.assertEqual(exposed(spec), [])

    def test_the_scan_finds_each_of_create_releases_publishers(self) -> 'None':
        found = exposed(_workflows.load(RELEASE))
        for publisher in PUBLISHERS:
            with self.subTest(publisher=publisher):
                self.assertIn(publisher, found)

    def test_a_command_opening_a_later_line_of_a_run_is_caught(self) -> 'None':
        step = 'Build conda packages'
        for command in ('gh release upload v1 pypcapkit.conda', 'git push origin v1', 'git tag v1'):
            with self.subTest(command=command):
                spec = _workflows.load(NAME)
                target = next(found for found in spec['jobs']['conda-build']['steps'] if found.get('name') == step)
                target['run'] += '\n' + command
                self.assertEqual(exposed(spec), [f'conda-build: {step}'])

    def test_each_read_opening_a_later_line_is_caught(self) -> 'None':
        """Each of :data:`tests._workflows.FORMS`, on the line after its expression's ``${{``."""
        step = 'Upload the conda package'
        flagged = {'workflow': 'workflow', 'job': 'conda-build', 'step': f'conda-build: {step}'}
        for where, value, _ in _workflows.FORMS:
            with self.subTest(where=where, value=value):
                self.assertTrue(value.startswith('${{ '), value)
                spec = _workflows.load(NAME)
                job = spec['jobs']['conda-build']
                target = {'workflow': spec, 'job': job,
                          'step': next(found for found in job['steps'] if found.get('name') == step)}[where]
                target.setdefault('env', {})['LEAKED'] = '${{\n' + value[len('${{ '):]
                self.assertEqual(exposed(spec), [flagged[where]])

    def test_a_read_outside_a_step_or_not_by_name_is_caught(self) -> 'None':
        """Each of :data:`tests._workflows.FORMS`: Create Release reads each secret by name in a step, so these have no
        publisher there to find."""
        step = 'Upload the conda package'
        flagged = {'workflow': 'workflow', 'job': 'conda-build', 'step': f'conda-build: {step}'}
        for where, value, _ in _workflows.FORMS:
            with self.subTest(where=where, value=value):
                spec = _workflows.load(NAME)
                job = spec['jobs']['conda-build']
                target = {'workflow': spec, 'job': job,
                          'step': next(found for found in job['steps'] if found.get('name') == step)}[where]
                target.setdefault('env', {})['LEAKED'] = value
                self.assertEqual(exposed(spec), [flagged[where]])
        spec = _workflows.load(NAME)
        spec['jobs']['conda-build']['secrets'] = 'inherit'
        self.assertEqual(exposed(spec), ['conda-build'])

    def test_a_read_in_a_bare_if_is_caught(self) -> 'None':
        """An ``if:`` without ``${{ }}`` is an expression too, so a bare ``github`` there reads the context whole."""
        step = 'Build conda packages'
        for where, key, value, flagged in (
                ('job', 'if', 'github || false', ['conda-build']),
                ('step', 'if', "github && github.event_name == 'workflow_dispatch'", [f'conda-build: {step}']),
                ('step', 'if', "github.event_name == 'workflow_dispatch'", []),
                ('step', 'name', 'github || false', []),
        ):
            with self.subTest(where=where, key=key, value=value):
                spec = _workflows.load(NAME)
                job = spec['jobs']['conda-build']
                target = {'job': job, 'step': next(found for found in job['steps'] if found.get('name') == step)}[where]
                target[key] = value
                self.assertEqual(exposed(spec), flagged)
                self.assertEqual(_workflows.job_reads(spec, 'conda-build'), {'github'} if flagged else set())

    def test_github_in_a_string_or_in_another_name_is_no_read(self) -> 'None':
        """Negative controls for :data:`tests._workflows.READ` (#4049): ``github`` in a string, as another context's
        key, or within a longer name refers to no context. Each value is excluded by a guard of the bare form:
        ``'github'`` by its passing over a string, ``github.event_name`` by the ``.`` it may not precede,
        ``steps.github.outputs.x`` by either ``.`` guard, ``inputs.github`` by the ``.`` it may not follow,
        ``inputs.my-github`` and ``inputs.my_github`` by the hyphen and the word character it may not follow, and
        ``github-x`` by the hyphen and ``githubx`` and ``github_x`` by the word character it may not precede; ``github``
        after ``}}`` by the end of the expression, past which the bare form does not look, and ``github .sha`` and
        ``github ['sha']`` by the ``.`` and the ``[`` it may not precede across spaces."""
        step = 'Build conda packages'
        for value in ("${{ github.event_name == 'github' }}", '${{ steps.github.outputs.x }}', '${{ inputs.github }}',
                      '${{ inputs.my-github }}', '${{ inputs.my_github }}', '${{ github-x }}', '${{ githubx }}',
                      '${{ github_x }}', '${{ inputs.x }} github', '${{ github .sha }}', "${{ github ['sha'] }}"):
            with self.subTest(value=value):
                spec = _workflows.load(NAME)
                job = spec['jobs']['conda-build']
                target = next(found for found in job['steps'] if found.get('name') == step)
                target.setdefault('env', {})['NOT_A_READ'] = value
                self.assertEqual(exposed(spec), [])
                self.assertEqual(_workflows.job_reads(spec, 'conda-build'), set())

    def test_its_one_upload_is_the_artifact_conda_test_installs(self) -> 'None':
        spec = _workflows.load(NAME)
        uploads = [(job_id, step) for job_id, job in spec['jobs'].items() for step in job['steps']
                   if re.search('upload', repr(step), re.IGNORECASE)]
        self.assertEqual([(job_id, step['name']) for job_id, step in uploads],
                         [('conda-build', 'Upload the conda package')])
        self.assertTrue(_workflows.pinned(uploads[0][1]['uses'], 'actions/upload-artifact'))
        for job_id in ('conda-test', 'conda-test-ktlo'):
            with self.subTest(job=job_id):
                download = next(step for step in spec['jobs'][job_id]['steps'] if step.get('id') == 'download')
                # #3970: named by attempt, and read by pattern; test_artifact_attempts.py runs the pick.
                name, attempt = uploads[0][1]['with']['name'].rsplit('-', 1)
                self.assertEqual(attempt, '${{ github.run_attempt }}')
                self.assertEqual(download['with']['pattern'], f'{name}-*')


@unittest.skipUnless(_workflows.HAS_YAML, _workflows.NO_YAML)
class TestWhenItRuns(unittest.TestCase):

    def test_a_dispatch_or_a_pull_request_into_unit_tests_branches(self) -> 'None':
        """No input, as a dispatch only builds, and Unit Tests' branches, whose runs build the rest of the package."""
        on = _workflows.load(NAME)['on']
        self.assertEqual(set(on), {'pull_request', 'workflow_dispatch'})
        self.assertIsNone(on['workflow_dispatch'])
        self.assertEqual(list(on['pull_request']), ['branches', 'paths'])
        self.assertEqual(on['pull_request']['branches'], _workflows.load('unit-tests.yml')['on']['pull_request']['branches'])

    def test_the_filter_names_every_file_the_jobs_read(self) -> 'None':
        spec = _workflows.load(NAME)
        self.assertEqual(unfiltered(spec, spec['on']['pull_request']['paths']), [])

    def test_the_scan_finds_the_files_the_jobs_read(self) -> 'None':
        self.assertLessEqual({'.github/python-versions.toml', 'LICENSE', RECIPE, 'conda/requirements.txt',
                              'pcapkit/__init__.py', 'util/_actions.py', 'util/conda_vendor.py',
                              'util/leg_summary.py', 'util/python_versions.py', 'util/release_conda.py',
                              'util/release_published.py'},
                             read(_workflows.load(NAME)))

    def test_a_file_left_out_of_the_filter_is_caught(self) -> 'None':
        spec = _workflows.load(NAME)
        entries = spec['on']['pull_request']['paths']
        for entry, missing in (('util/_actions.py', ['util/_actions.py']),
                               ('util/release_published.py', ['util/release_published.py']),
                               ('.github/python-versions.toml', ['.github/python-versions.toml']),
                               ('LICENSE', ['LICENSE']), ('pyproject.toml', ['pyproject.toml']),
                               ('pcapkit/__init__.py', ['pcapkit/__init__.py'])):
            with self.subTest(dropped=entry):
                self.assertEqual(unfiltered(spec, [kept for kept in entries if kept != entry]), missing)
        with self.subTest(dropped='conda/**'):
            self.assertLessEqual({RECIPE, 'conda/requirements.txt'},
                                 set(unfiltered(spec, [kept for kept in entries if kept != 'conda/**'])))

    def test_each_entry_names_what_exists_and_passes_over_the_rest(self) -> 'None':
        entries = _workflows.load(NAME)['on']['pull_request']['paths']
        self.assertEqual(entries, sorted(entries))
        for entry in entries:
            with self.subTest(entry=entry):
                self.assertRegex(entry, f'^{ENTRY.pattern}$')
                directory = entry.endswith('/**')
                target = ROOT / (entry[:-3] if directory else entry)
                self.assertTrue(target.is_dir() if directory else target.is_file(), entry)
        for path in PASSED_OVER:
            with self.subTest(path=path):
                self.assertTrue((ROOT / path).is_file(), path)
                self.assertFalse(matched(path, entries))

    def test_a_pull_requests_runs_supersede_each_other_and_a_dispatchs_never(self) -> 'None':
        """GitHub drops a pending run when a newer one joins its group, so a dispatch keys on its run."""
        self.assertEqual(_workflows.load(NAME)['concurrency'], {
            'group': "conda-dry-run-${{ github.event_name == 'pull_request' && github.ref || github.run_id }}",
            'cancel-in-progress': "${{ github.event_name == 'pull_request' }}",
        })


if __name__ == '__main__':
    unittest.main()
