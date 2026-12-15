# -*- coding: utf-8 -*-
"""#3404: every CI install of Scapy is the release the ``scapy`` Mimic Mode rows follow.

:file:`.github/constraints.txt` pins ``scapy`` to one series, and in every workflow job with
a step installing Scapy, ``PIP_CONSTRAINT`` names that file, absolute, as that step runs. A
step installs Scapy when it runs pip and names Scapy, an extra of :file:`pyproject.toml`
carrying it, or a requirements file naming it. The pin is set by a step appending it to
``$GITHUB_ENV``, after the checkout and every ``actions/setup-python`` step, whose own pip
upgrade of a Python it downloads runs outside the checkout: no ``setup-python`` step runs
with it set, as one did on a job-level relative value. A later step sees it too, as the
steps of ``engine-tests`` that run the cell script another step writes do.

Dependabot's ``/`` pip job reads the file, one directory down, as a requirements file, so
every line is blank, a comment or a requirement. The pages naming the release the rows
follow name the pinned series, so a bump fails here until the rows are re-checked.

Left out: the benchmark, which pins its own Scapy exactly in
:file:`examples/benchmark/requirements-common.txt`, and Read the Docs, whose
:file:`.readthedocs.yaml` sets no environment and runs no test.

"""

from __future__ import annotations

import re
import unittest
from typing import TYPE_CHECKING

from tests import _dependency_gates, _workflows
from tests._support import CONSTRAINTS, pinned_series
from tests._tiers import ROOT
from tests._workflows import HAS_YAML

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): reads the repository's text.
__tier__ = 'LATEST'

#: The pin's path from the checkout's root.
PIN = CONSTRAINTS.relative_to(ROOT).as_posix()
#: What ``PIP_CONSTRAINT`` may hold: the pin's path, absolute, from the shell or an expression.
ABSOLUTE = (f'$GITHUB_WORKSPACE/{PIN}', f'${{{{ github.workspace }}}}/{PIN}')
#: The one ``run:`` that sets the pin for the steps after it.
SETS_PIN = f'echo "PIP_CONSTRAINT={ABSOLUTE[0]}" >> "$GITHUB_ENV"'
#: The Dependabot configuration, whose ``/`` pip job reads :data:`CONSTRAINTS`.
DEPENDABOT = ROOT / '.github' / 'dependabot.yml'
#: The pages naming the release the ``scapy`` rows follow.
PAGES = (ROOT / 'docs' / 'source' / 'contributing' / 'conventions' / 'rfc-conformance.rst',
         ROOT / 'docs' / 'source' / 'pcapkit' / 'foundation' / 'engines' / 'index.rst')
#: Jobs that install Scapy, one per way of doing it, so the search cannot pass by finding none:
#: through the ``Scapy`` extra, a cell script's ``$EXTRA``, and the ``dev`` extra.
KNOWN = frozenset({('unit-tests.yml', 'test'), ('unit-tests.yml', 'engine-tests'), ('lint.yml', 'lint'),
                   ('deploy-pages.yml', 'deploy-pages')})

#: A pip run, directly or through util/pip_install.py.
PIP = re.compile(r'\bpip3?\s+install\b|util/pip_install\.py')
#: The extras of an install of the checkout, ``.[test,Scapy]``.
EXTRAS = re.compile(r'\.\[(?P<extras>[^\]\s]*)\]')
#: A requirements file a pip run reads.
REQUIREMENTS = re.compile(r'(?:\s-r|--requirement)\s+(?P<path>[^\s\'"]+)')
#: A requirement line, as Dependabot's ``requirements_file?`` would take one.
REQUIREMENT = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[^\]]*\])?\s*(?:[=!<>~]=?|===)\s*[\w.*+!-]+$')


def scapy_extras() -> 'frozenset[str]':
    """The extras of :file:`pyproject.toml` that install Scapy."""
    return frozenset(name for name, requirements in _dependency_gates.declared_requirements().items()
                     if name != _dependency_gates.CORE and _dependency_gates.provided_by(requirements, 'scapy'))


def installs_scapy(run: 'str') -> 'bool':
    """Whether a step's ``run`` installs Scapy."""
    if not PIP.search(run):
        return False
    if re.search(r'(?i)\bscapy\b', run):
        return True
    for match in EXTRAS.finditer(run):
        if scapy_extras() & set(match['extras'].split(',')):
            return True
    return any(re.search(r'(?im)^\s*scapy\b', (ROOT / match['path']).read_text(encoding='utf-8'))
               for match in REQUIREMENTS.finditer(run) if (ROOT / match['path']).is_file())


def workflows() -> 'Iterator[tuple[str, dict[str, Any]]]':
    """Each workflow file's name and its parsed contents."""
    for path in sorted(_workflows.WORKFLOWS.glob('*.y*ml')):
        yield path.name, _workflows.load(path.name)


def scapy_jobs() -> 'dict[tuple[str, str], tuple[dict[str, Any], dict[str, Any], list[str]]]':
    """``(workflow, job)`` to the workflow, the job and the names of its steps installing Scapy."""
    found = {}  # type: dict[tuple[str, str], tuple[dict[str, Any], dict[str, Any], list[str]]]
    for name, workflow in workflows():
        for job_id, job in (workflow.get('jobs') or {}).items():
            steps = [str(step.get('name') or step.get('id')) for step in job.get('steps') or []
                     if installs_scapy(str(step.get('run') or ''))]
            if steps:
                found[(name, job_id)] = (workflow, job, steps)
    return found


def in_effect(workflow: 'dict[str, Any]', job: 'dict[str, Any]') -> 'list[tuple[dict[str, Any], Optional[str]]]':
    """Each step of ``job``, with the ``PIP_CONSTRAINT`` it runs under, :data:`None` for none.

    The workflow's and the job's ``env:`` hold for every step and a step's own for itself;
    a value a step appends to ``$GITHUB_ENV`` holds from the next step on.

    """
    value = (job.get('env') or {}).get('PIP_CONSTRAINT', (workflow.get('env') or {}).get('PIP_CONSTRAINT'))
    found = []  # type: list[tuple[dict[str, Any], Optional[str]]]
    for step in job.get('steps') or []:
        found.append((step, (step.get('env') or {}).get('PIP_CONSTRAINT', value)))
        if str(step.get('run') or '').strip() == SETS_PIN:
            value = ABSOLUTE[0]
    return found


def is_setup_python(step: 'dict[str, Any]') -> 'bool':
    return _workflows.pinned(step.get('uses'), 'actions/setup-python')


@unittest.skipUnless(HAS_YAML, _workflows.NO_YAML)
class TestEveryJobInstallingScapyReadsThePin(unittest.TestCase):

    def test_the_search_finds_each_way_of_installing_it(self) -> None:
        self.assertEqual(scapy_extras(), {'Scapy', 'dev'})
        self.assertLessEqual(KNOWN, set(scapy_jobs()))

    def test_every_scapy_install_runs_under_the_absolute_pin(self) -> None:
        for (name, job_id), (workflow, job, _) in scapy_jobs().items():
            for step, value in in_effect(workflow, job):
                if installs_scapy(str(step.get('run') or '')):
                    with self.subTest(workflow=name, job=job_id, step=step.get('name')):
                        self.assertIn(value, ABSOLUTE)

    def test_no_setup_python_runs_under_it(self) -> None:
        """setup-python upgrades the pip of a Python it downloads outside the checkout."""
        for name, workflow in workflows():
            for job_id, job in (workflow.get('jobs') or {}).items():
                for step, value in in_effect(workflow, job):
                    if is_setup_python(step):
                        with self.subTest(workflow=name, job=job_id):
                            self.assertIsNone(value)

    def test_it_is_set_in_bash_after_the_checkout(self) -> None:
        for name, workflow in workflows():
            for job_id, job in (workflow.get('jobs') or {}).items():
                steps = job.get('steps') or []
                for index, step in enumerate(steps):
                    if str(step.get('run') or '').strip() != SETS_PIN:
                        continue
                    with self.subTest(workflow=name, job=job_id):
                        self.assertEqual(step.get('shell'), 'bash')
                        self.assertTrue(any(_workflows.pinned(each.get('uses'), 'actions/checkout')
                                            for each in steps[:index]))

    def test_each_checks_the_pin_out_in_place(self) -> None:
        for (name, job_id), (_, job, _) in scapy_jobs().items():
            with self.subTest(workflow=name, job=job_id):
                [checkout, *_] = [step for step in job['steps']
                                  if _workflows.pinned(step.get('uses'), 'actions/checkout')]
                options = checkout.get('with') or {}
                self.assertNotIn('path', options)
                sparse = str(options.get('sparse-checkout') or '').split()
                self.assertTrue(not sparse or PIN in sparse, sparse)

    def test_no_job_points_it_elsewhere(self) -> None:
        for name, workflow in workflows():
            scopes = [workflow, *(workflow.get('jobs') or {}).values()]
            steps = [step for job in scopes[1:] for step in job.get('steps') or []]
            for scope in scopes + steps:
                value = (scope.get('env') or {}).get('PIP_CONSTRAINT')
                with self.subTest(workflow=name, value=value):
                    self.assertIn(value, (None, *ABSOLUTE))
            for step in steps:
                run = str(step.get('run') or '')
                if 'PIP_CONSTRAINT' in run:
                    with self.subTest(workflow=name, step=step.get('name')):
                        self.assertEqual(run.strip(), SETS_PIN)


class TestTheConstraintsFile(unittest.TestCase):

    def setUp(self) -> None:
        self.assertTrue(CONSTRAINTS.is_file(), f'{PIN} is missing')
        self.lines = CONSTRAINTS.read_text(encoding='utf-8').splitlines()

    def test_it_pins_scapy_to_one_series(self) -> None:
        self.assertRegex(pinned_series('scapy') or '', r'^\d+\.\d+$')
        self.assertEqual([line for line in self.lines if line.lower().startswith('scapy')],
                         [f'scapy=={pinned_series("scapy")}.*'])

    def test_dependabot_reads_it_as_requirements(self) -> None:
        for line in self.lines:
            with self.subTest(line=line):
                self.assertTrue(not line.strip() or line.startswith('#') or REQUIREMENT.match(line), line)

    @unittest.skipUnless(HAS_YAML, _workflows.NO_YAML)
    def test_dependabots_root_job_reaches_it(self) -> None:
        """The ``/`` job reads it as a requirements file, one directory down.

        In dependabot-core's :file:`python/lib/dependabot/python/shared_file_fetcher.rb`,
        ``req_txt_and_in_files`` hands each directory the job's root lists, ``.github``
        among them, to ``req_files_for_dir``, which keeps a ``.txt`` file that
        ``requirements_file?`` takes: each line blank, a comment or a valid requirement.

        """
        [pip] = [entry for entry in _workflows.loads(DEPENDABOT.read_text(encoding='utf-8'))['updates']
                 if entry['package-ecosystem'] == 'pip']
        self.assertIn('/', pip.get('directories') or [pip.get('directory')])
        self.assertEqual(CONSTRAINTS.parent.parent, ROOT)
        self.assertEqual(CONSTRAINTS.suffix, '.txt')
        self.assertNotIn(PIN, pip.get('exclude-paths') or [])


class TestThePagesNameThePinnedRelease(unittest.TestCase):

    def test_each_names_the_series(self) -> None:
        series = pinned_series('scapy')
        for page in PAGES:
            with self.subTest(page=page.relative_to(ROOT).as_posix()):
                text = re.sub(r'\s+', ' ', page.read_text(encoding='utf-8').replace('**', ''))
                named = re.findall(r'``scapy`` rows follow Scapy (\d+(?:\.\d+)+)', text)
                self.assertTrue(named, 'the page names no release the scapy rows follow')
                self.assertEqual(set(named), {f'{series}.0'})

    def test_the_conventions_page_names_the_pin(self) -> None:
        self.assertIn(f'``scapy=={pinned_series("scapy")}.*``', PAGES[0].read_text(encoding='utf-8'))


if __name__ == '__main__':
    unittest.main()
