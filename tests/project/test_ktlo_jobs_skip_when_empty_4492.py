# -*- coding: utf-8 -*-
"""#4492: a KTLO job whose matrix the tier file can leave empty skips by its own ``if:``.

The owner's option B: the KTLO tier lists only versions at or above a maintained
line's floor, so CPython's KTLO versions can run out while the jobs that hold
only them stay. Each such job skips while its KTLO list is empty, rather than
expand a matrix with no leg, and runs again once a version joins. Its ``if:``
reads the same output its matrix does, so the two cannot disagree.

The tiers here are synthetic: the file's, with CPython's KTLO tier emptied, or
holding one version below the oldest supported one, so both the skip and the
run are checked whatever the file lists.

"""

from __future__ import annotations

import copy
import re
import unittest
from typing import TYPE_CHECKING

from tests.project.test_python_versions_1660 import legs, matrix, script, script_output, workflow, workflows
from tests.project.test_python_versions_update_1660 import updater
from tests.project.test_release_gates import STATUS, evaluate_condition

if TYPE_CHECKING:
    from typing import Any

#: Each job that holds only CPython's KTLO legs, so an empty CPython KTLO tier leaves it none.
GUARDED = (('unit-tests.yml', 'pypcap-parity-ktlo'), ('create-release.yml', 'conda-test-ktlo'),
           ('cron-conda.yml', 'conda-test-ktlo'), ('conda-dry-run.yml', 'conda-test-ktlo'))
#: The clause by which a job skips while the list it reads is empty: the list's
#: items joined, or those of its matrix's ``python-version`` axis.
SKIP = re.compile(r"join\(fromJSON\((?P<ref>needs\.[\w-]+\.outputs\.[\w-]+)\)(?P<axis>\.python-version)?\) != ''")
#: Whatever the rest of each guarded ``if:`` reads, set so that it lets the job run.
RUNS = {'inputs': {}, 'needs': {'changes': {'outputs': {'code': 'true', 'test-only': 'false'}},
                                'conda-build': {'result': 'success'}},
        STATUS: {'cancelled': False}}


def tiers(ktlo: 'bool') -> 'dict[str, Any]':
    """The file's tiers, CPython's KTLO tier holding one version below the oldest supported one or none."""
    data = copy.deepcopy(script().load())
    cpython = {version: entry for version, entry in data['versions']['cpython'].items() if entry['tier'] != 'ktlo'}
    if ktlo:
        oldest = min((version for version, entry in cpython.items() if entry['tier'] == 'supported'),
                     key=script().key)
        cpython = {f'3.{script().key(oldest)[1] - 1}': {'tier': 'ktlo'}, **cpython}
    data['versions']['cpython'] = cpython
    return data


def outputs(ktlo: 'bool') -> 'dict[str, str]':
    return script().outputs(tiers(ktlo))


def guard(name: 'str', job_id: 'str') -> 're.Match[str]':
    condition = str(workflow(name)['jobs'][job_id].get('if', ''))
    found = list(SKIP.finditer(condition))
    assert len(found) == 1, f'{name} {job_id} skips on no empty list, or on several: {condition!r}'
    return found[0]


def context(name: 'str', job_id: 'str', values: 'dict[str, str]') -> 'dict[str, Any]':
    """:data:`RUNS`, with the guard's output as the script writes it from ``values``."""
    ref = guard(name, job_id).group('ref')
    _, target, _, output = ref.split('.')
    found = copy.deepcopy(RUNS)
    found['needs'].setdefault(target, {})['outputs'] = {output: values[script_output(name, job_id, ref)]}
    return found


def ktlo_legs(name: 'str', job_id: 'str', values: 'dict[str, str]') -> 'list[dict[str, Any]]':
    """The legs naming a Python that job ``job_id``'s matrix expands to from ``values``."""
    return [leg for leg in legs(matrix(name, job_id, values)) if 'python-version' in leg]


class TestAnEmptyKTLOTierSkipsTheJob(unittest.TestCase):

    def test_the_guard_reads_what_the_matrix_reads(self) -> None:
        """The ``if:`` joins the list the matrix expands, whole or as its ``python-version`` axis."""
        for name, job_id in GUARDED:
            with self.subTest(workflow=name, job=job_id):
                found = guard(name, job_id)
                raw = workflow(name)['jobs'][job_id]['strategy']['matrix']
                read = raw if found.group('axis') else raw['python-version']
                self.assertEqual(read, f"${{{{ fromJSON({found.group('ref')}) }}}}")

    def test_an_empty_tier_skips_and_a_tier_holding_a_version_runs(self) -> None:
        for name, job_id in GUARDED:
            condition = str(workflow(name)['jobs'][job_id]['if'])
            for ktlo in (False, True):
                values = outputs(ktlo)
                with self.subTest(workflow=name, job=job_id, ktlo=ktlo):
                    self.assertIs(evaluate_condition(condition, context(name, job_id, values)), ktlo)
                    self.assertEqual(bool(ktlo_legs(name, job_id, values)), ktlo)

    def test_the_file_as_it_stands_runs_each(self) -> None:
        """While CPython's KTLO tier holds a version each job can run, each runs."""
        values = script().outputs(script().load())
        for name, job_id in GUARDED:
            with self.subTest(workflow=name, job=job_id):
                legs_now = ktlo_legs(name, job_id, values)
                condition = str(workflow(name)['jobs'][job_id]['if'])
                self.assertIs(evaluate_condition(condition, context(name, job_id, values)), bool(legs_now))

    def test_every_job_an_empty_tier_empties_is_guarded(self) -> None:
        """A job the tier leaves with no leg is one of :data:`GUARDED`, so none expands a matrix with no leg."""
        full, empty = outputs(True), outputs(False)
        emptied = []
        for name, spec in workflows():
            for job_id, job in (spec.get('jobs') or {}).items():
                if not isinstance(job.get('strategy'), dict) or 'matrix' not in job['strategy']:
                    continue
                try:
                    before, after = ktlo_legs(name, job_id, full), ktlo_legs(name, job_id, empty)
                except (AssertionError, AttributeError, KeyError, TypeError, ValueError):
                    continue  # a matrix reading no output of the script
                if before and not after:
                    emptied.append((name, job_id))
        self.assertEqual(sorted(emptied), sorted(GUARDED))

    def test_the_updater_reads_these_as_skipping_and_no_other(self) -> None:
        """So its proposal asks for none of them to be retired, and for any other job it empties (#1747)."""
        found = [(name, job_id) for name, spec in workflows() for job_id, job in (spec.get('jobs') or {}).items()
                 if updater().skips_when_empty(job)]
        self.assertEqual(sorted(found), sorted(GUARDED))

    def test_the_updater_reads_a_guard_only_on_the_list_the_matrix_reads(self) -> None:
        """An ``if:`` joining another output, or one another operand can pass, is no skip while the matrix is empty."""
        for name, job_id in GUARDED:
            job = workflow(name)['jobs'][job_id]
            ref = guard(name, job_id).group('ref')
            other = ref.rsplit('.', 1)[0] + '.another-list'
            for label, condition in (('another output', job['if'].replace(ref, other)),
                                     ('or always()', job['if'].replace(' }}', ' || always() }}'))):
                with self.subTest(workflow=name, job=job_id, guard=label):
                    self.assertNotEqual(condition, job['if'])
                    self.assertFalse(updater().skips_when_empty(dict(job, **{'if': condition})))


if __name__ == '__main__':
    unittest.main()
