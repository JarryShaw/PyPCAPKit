# -*- coding: utf-8 -*-
"""#3861: every workflow holds the least token it needs, keeps none, and splices nothing.

* :class:`TestPermissions`: a workflow grants nothing at the top, so each job
  states the scopes it uses, but for the reusable Unit Tests and Cron Head and
  for Python Compatibility, at ``contents: read``. A caller grants what the
  called jobs use, and none of their jobs asks for a write scope.
* :class:`TestUntrustedInput`: no ``run:`` splices an expression into its shell
  text, which a branch name or a matrix value could turn into code; values reach
  scripts through ``env:``. No checkout keeps its token in the repository's git
  config for a later step to reuse: a push goes over the deploy key's ssh, or
  through ``gh auth setup-git`` with the release App's token.
* :class:`TestCaps`: every job that runs steps has a whole-minute
  ``timeout-minutes``. A call of a reusable workflow cannot take one, so it calls
  a workflow here, held to the same test.

"""

from __future__ import annotations

import unittest
from typing import TYPE_CHECKING

from tests import _workflows

if TYPE_CHECKING:
    import pathlib
    from typing import Any, Iterator

#: Test tier (#1958): reads the workflow files, a question about the tree.
__tier__ = 'LATEST'

#: The workflows that grant a scope at the top, and the scope; every other grants none.
TOP_LEVEL = {
    'cron-head.yml': {'contents': 'read'},
    'python-compatibility.yml': {'contents': 'read'},
    'unit-tests.yml': {'contents': 'read'},
}
#: How a job-level ``uses:`` names a workflow of this repository.
LOCAL = './.github/workflows/'


def paths() -> 'list[pathlib.Path]':
    return sorted(_workflows.WORKFLOWS.glob('*.yml'))


def uncapped(jobs: 'dict[str, Any]') -> 'list[str]':
    """The jobs with no whole-minute ``timeout-minutes``, bar a call of a reusable workflow."""
    return [job_id for job_id, job in jobs.items()
            if 'uses' not in job and not isinstance(job.get('timeout-minutes'), int)]


def all_steps() -> 'Iterator[tuple[str, str, int, dict[str, Any]]]':
    """``(workflow, job, index, step)`` for every step of every workflow."""
    for path in paths():
        for job_id, job in _workflows.load(path.name)['jobs'].items():
            for index, step in enumerate(job.get('steps') or []):
                yield path.name, job_id, index, step


@unittest.skipUnless(_workflows.HAS_YAML, _workflows.NO_YAML)
class TestPermissions(unittest.TestCase):
    """The token each job holds."""

    def test_each_workflow_grants_its_scope_at_the_top(self) -> None:
        names = [path.name for path in paths()]
        self.assertLessEqual(set(TOP_LEVEL), set(names))
        for name in names:
            with self.subTest(workflow=name):
                self.assertEqual(_workflows.load(name)['permissions'], TOP_LEVEL.get(name, {}))

    def test_no_job_of_the_read_workflows_writes(self) -> None:
        """A called job may ask no more than its caller grants, and the callers grant ``contents: read``.

        Python Compatibility, which nothing calls, runs a pull request's code.

        """
        for name, top in TOP_LEVEL.items():
            for job_id, job in _workflows.load(name)['jobs'].items():
                scopes = job.get('permissions', top)
                with self.subTest(workflow=name, job=job_id):
                    self.assertNotIn('write', str(scopes))


@unittest.skipUnless(_workflows.HAS_YAML, _workflows.NO_YAML)
class TestUntrustedInput(unittest.TestCase):
    """What a pull request supplies stays data, and no checkout leaves its token behind."""

    def test_no_run_splices_an_expression(self) -> None:
        for name, job_id, index, step in all_steps():
            if 'run' in step:
                with self.subTest(workflow=name, job=job_id, step=step.get('name') or index):
                    self.assertNotIn('${{', step['run'])

    def test_no_checkout_persists_its_token(self) -> None:
        found = 0
        for name, job_id, index, step in all_steps():
            if str(step.get('uses', '')).startswith('actions/checkout@'):
                found += 1
                with self.subTest(workflow=name, job=job_id, step=index):
                    self.assertIs((step.get('with') or {}).get('persist-credentials'), False)
        self.assertTrue(found)


@unittest.skipUnless(_workflows.HAS_YAML, _workflows.NO_YAML)
class TestCaps(unittest.TestCase):
    """No job runs to GitHub's six-hour limit."""

    def test_every_job_that_runs_steps_is_capped(self) -> None:
        for path in paths():
            with self.subTest(workflow=path.name):
                self.assertEqual(uncapped(_workflows.load(path.name)['jobs']), [])

    def test_every_call_is_of_a_workflow_here(self) -> None:
        """So the called jobs are held to :meth:`test_every_job_that_runs_steps_is_capped`."""
        calls = 0
        for path in paths():
            for job_id, job in _workflows.load(path.name)['jobs'].items():
                if 'uses' in job:
                    calls += 1
                    with self.subTest(workflow=path.name, job=job_id):
                        self.assertTrue(job['uses'].startswith(LOCAL), job['uses'])
                        self.assertTrue((_workflows.WORKFLOWS / job['uses'][len(LOCAL):]).is_file(), job['uses'])
        self.assertTrue(calls)

    def test_the_cap_check_exempts_a_call_alone(self) -> None:
        jobs = {
            'call': {'uses': f'{LOCAL}unit-tests.yml'},
            'capped': {'runs-on': 'ubuntu-latest', 'timeout-minutes': 5, 'steps': [{'run': 'true'}]},
            'uncapped': {'runs-on': 'ubuntu-latest', 'steps': [{'run': 'true'}]},
            'expression': {'runs-on': 'ubuntu-latest', 'timeout-minutes': '${{ matrix.cap }}',
                           'steps': [{'run': 'true'}]},
            'quoted-cap': {'runs-on': 'ubuntu-latest', 'timeout-minutes': '5', 'steps': [{'run': 'true'}]},
        }
        self.assertEqual(uncapped(jobs), ['uncapped', 'expression', 'quoted-cap'])


if __name__ == '__main__':
    unittest.main()
