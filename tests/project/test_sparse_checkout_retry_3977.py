# -*- coding: utf-8 -*-
"""#3977: every sparse ``actions/checkout`` has a second attempt for when a stall fails the first.

A sparse checkout fetches with ``--filter=blob:none``, so its blobs come from the
promisor remote in ``git checkout``, which the action runs once, outside the
retry its ``git fetch`` gets. A second run of the action recovers: its
``prepareExistingDirectory`` resets the ``.git`` the first left, or deletes it
for ``getSource`` to initialise afresh.

* :class:`TestPairs`: each sparse checkout is a first attempt with an ``id``,
  ``continue-on-error: true`` and a ``timeout-minutes`` of its own, followed by
  ``Retry the checkout``, of the same ``uses`` and ``with``, with the ``id``
  ``<id>-retry`` and run only when the first attempt failed, on the first's own
  ``if:``, which a job's other steps may name (#2648). It has no cap of its
  own, and continues on error only as its job's steps do: on a KTLO leg, or
  in a job of :data:`FAIL_OPEN`. Twice the first attempt's cap, with every
  other step's cap, fits in its job's.
* :class:`TestSummary`: :file:`util/leg_summary.py` reports a failed first
  attempt through its second, so a recovered checkout raises no KTLO warning.

"""

from __future__ import annotations

import re
import unittest
from typing import TYPE_CHECKING

from tests import _workflows
from util.leg_summary import failed_steps

if TYPE_CHECKING:
    from typing import Any, Iterator

#: Test tier (#1958): reads the workflow files, a question about the tree.
__tier__ = 'LATEST'

#: The name of every second attempt.
RETRY = 'Retry the checkout'
#: An ``if:`` with its ``${{ }}`` wrapper, if any.
WRAPPED = re.compile(r'\$\{\{\s*(?P<expr>.*?)\s*\}\}')
#: The ``continue-on-error`` of a KTLO job's steps, which holds on a KTLO leg only.
KTLO_GUARD = '${{ matrix.ktlo == true }}'
#: The jobs whose every step continues on error, the checkout's too before #3977.
FAIL_OPEN = {('experimental.yml', 'current')}


def sparse(step: 'dict[str, Any]') -> 'bool':
    """Whether ``step`` is a sparse ``actions/checkout``."""
    return (_workflows.pinned(step.get('uses'), 'actions/checkout')
            and 'sparse-checkout' in (step.get('with') or {}))


def condition(step: 'dict[str, Any]') -> 'str':
    """The step's ``if:``, unwrapped from ``${{ }}``."""
    text = str(step.get('if', '')).strip()
    match = WRAPPED.fullmatch(text)
    return match['expr'] if match else text


def jobs() -> 'Iterator[tuple[str, str, dict[str, Any]]]':
    """``(workflow, job, job)`` for every job of every workflow that runs steps."""
    for path in sorted(_workflows.WORKFLOWS.glob('*.yml')):
        for job_id, job in _workflows.load(path.name)['jobs'].items():
            if 'steps' in job:
                yield path.name, job_id, job


def ktlo(job: 'dict[str, Any]') -> 'bool':
    """Whether ``job``'s matrix has a ``ktlo`` key, at its top or in an ``include`` entry."""
    matrix = (job.get('strategy') or {}).get('matrix')
    if not isinstance(matrix, dict):
        return False
    return 'ktlo' in matrix or any(isinstance(entry, dict) and 'ktlo' in entry
                                   for entry in matrix.get('include') or [])


def firsts(job: 'dict[str, Any]') -> 'list[int]':
    """The index of each first attempt of a sparse checkout in ``job``."""
    return [index for index, step in enumerate(job['steps']) if sparse(step) and step.get('name') != RETRY]


class TestPairs(unittest.TestCase):

    def test_found(self) -> 'None':
        self.assertTrue(any(firsts(job) for _, _, job in jobs()), 'no sparse checkout found')

    def test_first_attempt(self) -> 'None':
        for workflow, job_id, job in jobs():
            for index in firsts(job):
                step = job['steps'][index]
                with self.subTest(workflow=workflow, job=job_id, step=index):
                    self.assertIsInstance(step.get('id'), str)
                    self.assertIs(step.get('continue-on-error'), True)
                    self.assertIsInstance(step.get('timeout-minutes'), int)

    def test_second_attempt(self) -> 'None':
        for workflow, job_id, job in jobs():
            for index in firsts(job):
                first = job['steps'][index]
                with self.subTest(workflow=workflow, job=job_id, step=index):
                    self.assertLess(index + 1, len(job['steps']), 'no second attempt')
                    second = job['steps'][index + 1]
                    self.assertEqual(second.get('name'), RETRY)
                    self.assertEqual(second.get('id'), f"{first.get('id')}-retry")
                    retry = f"steps.{first.get('id')}.outcome == 'failure'"
                    gate = condition(first)
                    self.assertEqual(condition(second), f'{gate} && {retry}' if gate else retry)
                    self.assertEqual(second.get('uses'), first.get('uses'))
                    self.assertEqual(second.get('with'), first.get('with'))

    def test_second_attempt_guard_and_cap(self) -> 'None':
        for workflow, job_id, job in jobs():
            for index in firsts(job):
                second = job['steps'][index + 1]
                guard = True if (workflow, job_id) in FAIL_OPEN else KTLO_GUARD if ktlo(job) else None
                with self.subTest(workflow=workflow, job=job_id, step=index + 1):
                    self.assertEqual(second.get('continue-on-error'), guard)
                    self.assertNotIn('timeout-minutes', second)

    def test_every_second_attempt_follows_a_first(self) -> 'None':
        for workflow, job_id, job in jobs():
            for index, step in enumerate(job['steps']):
                if step.get('name') == RETRY:
                    with self.subTest(workflow=workflow, job=job_id, step=index):
                        self.assertIn(index - 1, firsts(job))

    def test_caps_fit(self) -> 'None':
        for workflow, job_id, job in jobs():
            pairs = firsts(job)
            if not pairs:
                continue
            seconds = {index + 1 for index in pairs}
            first = sum(2 * job['steps'][index].get('timeout-minutes', 0) for index in pairs)
            other = sum(step.get('timeout-minutes', 0) for index, step in enumerate(job['steps'])
                        if index not in pairs and index not in seconds)
            with self.subTest(workflow=workflow, job=job_id):
                self.assertLessEqual(first + other, job['timeout-minutes'])


class TestSummary(unittest.TestCase):

    def test_recovered(self) -> 'None':
        steps = {'checkout': {'outcome': 'failure'}, 'checkout-retry': {'outcome': 'success'}}
        self.assertEqual(failed_steps(steps), [])

    def test_both_failed(self) -> 'None':
        steps = {'checkout': {'outcome': 'failure'}, 'checkout-retry': {'outcome': 'failure'}}
        self.assertEqual(failed_steps(steps), ['checkout-retry'])

    def test_no_retry(self) -> 'None':
        steps = {'checkout': {'outcome': 'failure'}, 'install': {'outcome': 'success'}}
        self.assertEqual(failed_steps(steps), ['checkout'])


if __name__ == '__main__':
    unittest.main()
