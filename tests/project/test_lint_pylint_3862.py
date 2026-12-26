# -*- coding: utf-8 -*-
"""#3862: Lint's pylint checks against the requires-python floor, and its summary says when it found nothing.

* :class:`TestTheFloor`: the Makefile's ``PYLINT_FLAGS`` pass ``requires-python``'s
  floor as ``--py-version``. pylint otherwise assumes the Python it runs on, the
  ``latest`` Lint sets up, and skips each check that ends before it, such as
  ``unspecified-encoding`` (W1514) from 3.15.
* :class:`TestTheSummary` runs Lint's ``pylint`` step with a stand-in ``make``:
  the job summary counts the messages by class or says ``none``, and the step
  exits with ``make``'s status.

"""

from __future__ import annotations

import os
import pathlib
import re
import shutil
import subprocess  # nosec: B404
import tempfile
import unittest

from tests import _workflows
from tests._support import bash_argv, scale_timeout

#: Test tier (#1958): reads the Makefile and the workflow, and runs one step's script.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]
BASH = shutil.which('bash')
#: The stand-in ``make``: prints the file ``$FAKE_MAKE_LOG``, then exits ``$FAKE_MAKE_STATUS``.
FAKE_MAKE = '#!/bin/sh\ncat "$FAKE_MAKE_LOG"\nexit "$FAKE_MAKE_STATUS"\n'
#: A clean run's output.
CLEAN = '\n--------------------------------------------------------------------\nYour code has been rated at 10.00/10\n'
#: Three messages of two classes, as ``make pylint`` prints them.
FOUND = ('pcapkit/a.py:1:0: W1514: Using open without explicitly specifying an encoding (unspecified-encoding)\n'
         'pcapkit/b.py:2:0: C0301: Line too long (121/120) (line-too-long)\n'
         'pcapkit/c.py:3:0: W0611: Unused import os (unused-import)\n')


class TestTheFloor(unittest.TestCase):

    def test_pylint_checks_against_the_requires_python_floor(self) -> None:
        [flags] = re.findall(r'(?m)^PYLINT_FLAGS = (.*)$', (ROOT / 'Makefile').read_text(encoding='utf-8'))
        floor = re.findall(r'(?m)^requires-python = ">=([\d.]+)"$',
                           (ROOT / 'pyproject.toml').read_text(encoding='utf-8'))
        self.assertEqual(floor, ['3.11'])
        self.assertEqual(re.findall(r'--py-version[= ](\S+)', flags), floor)


@unittest.skipUnless(_workflows.HAS_YAML, _workflows.NO_YAML)
@unittest.skipIf(not BASH, 'needs bash on PATH')
class TestTheSummary(unittest.TestCase):
    """The step's block in the job summary, which it also appends to ``lint-summary.md`` for the run report."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix='pcapkit-3862-')  # pylint: disable=consider-using-with
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        (self.root / 'bin').mkdir()
        make = self.root / 'bin' / 'make'
        make.write_text(FAKE_MAKE, encoding='utf-8')
        make.chmod(0o755)
        (self.root / 'work').mkdir()

    def run_step(self, log: 'str', status: 'int') -> 'tuple[int, list[str]]':
        """The step's exit status, and the lines of its block."""
        [step] = [entry for entry in _workflows.steps('lint.yml', 'lint') if entry.get('name') == 'pylint']
        script = self.root / 'step.sh'
        script.write_text(step['run'], encoding='utf-8')
        (self.root / 'make.log').write_text(log, encoding='utf-8')
        summary = self.root / 'summary.md'
        env = {'PATH': f'{self.root / "bin"}{os.pathsep}{os.environ.get("PATH", "")}',
               'FAKE_MAKE_LOG': str(self.root / 'make.log'), 'FAKE_MAKE_STATUS': str(status),
               'RUNNER_TEMP': str(self.root), 'GITHUB_STEP_SUMMARY': str(summary)}
        argv = bash_argv('-e', str(script), executable=str(BASH))
        result = subprocess.run(argv, cwd=self.root / 'work', env=env, capture_output=True, text=True,  # nosec: B603
                                check=False, timeout=scale_timeout(60))
        block = summary.read_text(encoding='utf-8')
        self.assertEqual((self.root / 'lint-summary.md').read_text(encoding='utf-8'), block)
        return result.returncode, block.splitlines()

    def test_a_clean_run_says_none(self) -> None:
        self.assertEqual(self.run_step(CLEAN, 0),
                         (0, ['### pylint', '```', 'messages by class (C/E/R/W):', 'none', '```']))

    def test_messages_are_counted_by_class_and_the_status_kept(self) -> None:
        """pylint's status is a bit mask, 4 for a warning; the step is ``continue-on-error``, so it only warns."""
        status, lines = self.run_step(FOUND, 4)
        self.assertEqual(status, 4)
        self.assertEqual(lines[:3] + lines[-1:], ['### pylint', '```', 'messages by class (C/E/R/W):', '```'])
        counts = [re.fullmatch(r'\s*(\d+) ([A-Z])', line) for line in lines[3:-1]]
        self.assertTrue(all(counts), lines)
        self.assertEqual({match[2]: int(match[1]) for match in counts}, {'C': 1, 'W': 2})


if __name__ == '__main__':
    unittest.main()
