# -*- coding: utf-8 -*-
"""#4259: the engine benchmark drops a version below the checked-out tree's ``requires-python``.

:file:`.github/workflows/benchmark.yml` installs the package on every version the
engines are tested on, inside :file:`examples/benchmark/native.sh`. Pinned here:

* :class:`TestNativeDropsAVersionBelowTheFloor`: ``native.sh`` runs
  :file:`util/python_floor.py` on each version's own interpreter before it builds
  anything, and drops a version below the floor with the script's notice, measuring
  the rest; with every version below it, it exits 4 having built nothing;
* :class:`TestNativeReadsTheVerdictStrictly`: ``below=true`` ending ``\\r\\n``, as
  Windows writes it, drops a version, and a reader that exits non-zero keeps it;
* :class:`TestNativeFailsOpen`: where the floor cannot be read, or the checkout has
  no :file:`util/python_floor.py`, every version goes on to be measured;
* :class:`TestTheWorkflowEndsThere`: the measure step reads exit status 4 as
  ``skipped`` and succeeds, and the ``discussion`` job does not run on it.

Each ``native.sh`` run stands in an interpreter that is this one but refuses
``-m venv``, so a version that is kept stops at its first virtualenv, as a gap,
with no install and no network.

"""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess  # nosec: B404
import sys
import tempfile
import textwrap
import unittest
from typing import TYPE_CHECKING

from tests._support import scale_timeout
from tests._workflows import job
from tests.project.test_benchmark_workflow_2125 import BASH, FAKE_NATIVE, MEASURE, NATIVE, PINS, SHELL, WORKFLOW, step

if TYPE_CHECKING:
    from typing import Optional

#: Test tier (#1958): runs the tree's native.sh and workflow step, a question about the tree.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]
#: This interpreter's series, the version each run asks native.sh for.
VERSION = f'{sys.version_info[0]}.{sys.version_info[1]}'
#: A series with no interpreter anywhere, which native.sh keeps and makes a gap.
ABSENT = '3.99'
#: Where the stand-in interpreter is asked to build a virtualenv.
VENV = 'VENV-ATTEMPTED'
#: The stand-in ``python<version>``: this interpreter, except that ``-m venv`` fails.
FAKE_PYTHON = textwrap.dedent('''\
    #!/bin/sh
    if [ "$1" = -m ] && [ "$2" = venv ]; then
        echo "{venv} $3" >&2
        exit 1
    fi
    exec {python} "$@"
''')
#: A stand-in floor reader: appends ``line`` to ``$GITHUB_OUTPUT`` as bytes, then exits ``code``.
FAKE_READER = textwrap.dedent('''\
    import os
    import sys
    with open(os.environ['GITHUB_OUTPUT'], 'ab') as file:
        file.write({line!r})
    sys.exit({code})
''')
#: The notice util/python_floor.py writes, for the leg native.sh names.
NOTICE = f"::notice title=Python {VERSION} is below the tree's Python floor::"


@unittest.skipIf(not BASH, 'needs bash on PATH')
class _Tree(unittest.TestCase):
    """A copy of ``native.sh`` in a checkout whose ``pyproject.toml`` this test writes."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix='pcapkit-4259-')  # pylint: disable=consider-using-with
        self.addCleanup(tmp.cleanup)
        self.tree = pathlib.Path(tmp.name)
        directory = self.tree / 'examples' / 'benchmark'
        directory.mkdir(parents=True)
        shutil.copy(NATIVE, directory / 'native.sh')
        pins = PINS.read_text(encoding='utf-8')
        known = {line.split()[0] for line in pins.splitlines() if not line.startswith('#') and len(line.split()) >= 4}
        for version in (VERSION, ABSENT):
            if version not in known:
                pins += f'{version} python:{version}-slim-bookworm@sha256:00 no-pypcap opt-in\n'
        (directory / 'python-images.txt').write_text(pins, encoding='utf-8')
        self.script = directory / 'native.sh'
        self.bindir = self.tree / 'bin'
        self.bindir.mkdir()
        fake = self.bindir / f'python{VERSION}'
        fake.write_text(FAKE_PYTHON.format(venv=VENV, python=sys.executable), encoding='utf-8')
        fake.chmod(0o755)
        self.summary = self.tree / 'summary.md'
        self.summary.write_text('', encoding='utf-8')

    def checkout(self, floor: 'Optional[str]', reader: 'bool' = True) -> 'None':
        """Give the checkout ``floor`` as ``pyproject.toml``'s text, and the floor reader where ``reader``."""
        if floor is not None:
            (self.tree / 'pyproject.toml').write_text(floor, encoding='utf-8')
        if reader:
            (self.tree / 'util').symlink_to(ROOT / 'util')

    def native(self, *versions: 'str') -> 'subprocess.CompletedProcess[str]':
        """``native.sh --pythons`` ``versions``, with the stand-in interpreter first on ``PATH``."""
        command = [SHELL[0], str(self.script), '--out', str(self.tree / 'out'), '--work', str(self.tree / 'work'),
                   '--pythons', ','.join(versions)]
        env = {key: value for key, value in os.environ.items() if not key.startswith('GITHUB_')}
        env.update(PATH=f'{self.bindir}{os.pathsep}{os.defpath}', RUNNER_TOOL_CACHE='',
                   GITHUB_STEP_SUMMARY=str(self.summary))
        return subprocess.run(command, cwd=self.tree, capture_output=True, text=True,  # nosec: B603
                              check=False, timeout=scale_timeout(60), env=env)

    def gaps(self) -> 'list[str]':
        """The versions ``native.sh`` recorded as gaps."""
        return sorted(path.stem for path in (self.tree / 'out' / 'missing').glob('*.txt'))

    def assert_kept(self, result: 'subprocess.CompletedProcess[str]') -> 'None':
        """``VERSION`` went on to its first virtualenv, and so became a gap with no table."""
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(f'==> Python {VERSION}', result.stderr)
        self.assertIn(f'{VENV} {self.tree / "work" / VERSION / "pcap_ct"}', result.stderr)
        self.assertEqual(self.gaps(), [VERSION])
        self.assertNotIn(NOTICE, result.stdout)
        self.assertEqual(self.summary.read_text(encoding='utf-8'), '')


class TestNativeDropsAVersionBelowTheFloor(_Tree):
    """Below the floor, a version is dropped with the notice, before anything is built."""

    def test_every_version_below_the_floor_exits_4_having_built_nothing(self) -> None:
        self.checkout('[project]\nrequires-python = ">=99"\n')
        result = self.native(VERSION)
        self.assertEqual(result.returncode, 4, result.stderr)
        self.assertIn(NOTICE + f'Python {VERSION}.', result.stdout)
        self.assertIn('is below requires-python ">=99" in the checked-out pyproject.toml', result.stdout)
        self.assertIn("every version asked for is below the checked-out tree's requires-python", result.stderr)
        self.assertNotIn(VENV, result.stderr)
        self.assertNotIn('==> Python', result.stderr)
        self.assertFalse((self.tree / 'work' / VERSION).exists())
        self.assertEqual(self.gaps(), [])
        self.assertEqual(sorted(path.name for path in (self.tree / 'out').iterdir()), ['missing'])
        self.assertTrue(self.summary.read_text(encoding='utf-8').startswith(
            f'- Python {VERSION}: skipped, as Python {VERSION}.'))

    def test_the_rest_of_the_list_is_still_measured(self) -> None:
        """A version kept past the floor, here one with no interpreter, goes on alone."""
        self.checkout('[project]\nrequires-python = ">=99"\n')
        result = self.native(VERSION, ABSENT)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(NOTICE, result.stdout)
        self.assertNotIn(f'==> Python {VERSION}', result.stderr)
        self.assertIn(f'==> Python {ABSENT}', result.stderr)
        self.assertNotIn(VENV, result.stderr)
        self.assertEqual(self.gaps(), [ABSENT])

    def test_at_the_floor_a_version_is_measured(self) -> None:
        self.checkout(f'[project]\nrequires-python = ">={VERSION}"\n')
        result = self.native(VERSION)
        self.assert_kept(result)
        self.assertIn(f'Python {VERSION}: Python {VERSION}.', result.stdout)
        self.assertIn(f"meets requires-python '>={VERSION}'.", result.stdout)

    def test_it_runs_the_reader_on_the_versions_interpreter_before_the_loop(self) -> None:
        text = NATIVE.read_text(encoding='utf-8')
        check = text.index('"${python}" "${FLOOR_SCRIPT}" --pyproject "${REPO_ROOT}/pyproject.toml"')
        self.assertLess(text.index('python="$(interpreter "${version}")"; then\n        floor_out='), check)
        self.assertLess(check, text.index('"${python}" -m venv'))
        self.assertLess(text.index('rm -f "${OUT_DIR}/missing/"*.txt'), check)
        self.assertEqual(text.count('util/python_floor.py"'), 1)
        self.assertIn('LEG="Python ${version}"', text)


class TestNativeReadsTheVerdictStrictly(_Tree):
    """``below=true`` with Windows' line ending drops a version; a reader that fails keeps it."""

    def reader(self, line: 'bytes', code: 'int') -> 'None':
        """Stand in a floor reader that writes ``line`` to ``$GITHUB_OUTPUT`` and exits ``code``."""
        self.checkout('[project]\nrequires-python = ">=99"\n', reader=False)
        (self.tree / 'util').mkdir()
        (self.tree / 'util' / 'python_floor.py').write_text(FAKE_READER.format(line=line, code=code),
                                                            encoding='utf-8')

    def test_a_crlf_verdict_drops_the_version(self) -> None:
        """util/_actions.py appends in text mode, so on Windows the line ends ``\\r\\n``."""
        self.reader(b'below=true\r\n', 0)
        result = self.native(VERSION)
        self.assertEqual(result.returncode, 4, result.stderr)
        self.assertNotIn(VENV, result.stderr)
        self.assertFalse((self.tree / 'work' / VERSION).exists())

    def test_a_reader_that_exits_non_zero_keeps_the_version(self) -> None:
        """Its ``below=true`` is not a verdict, so the check fails open."""
        self.reader(b'below=true\n', 1)
        self.assert_kept(self.native(VERSION))


class TestNativeFailsOpen(_Tree):
    """What the reader cannot read, or a checkout without it, measures every version as before."""

    def test_a_pyproject_that_is_not_toml(self) -> None:
        self.checkout('[project\n')
        result = self.native(VERSION)
        self.assert_kept(result)
        self.assertIn(f"::warning title=Python {VERSION}%3A the tree's Python floor could not be read::", result.stdout)

    def test_no_pyproject(self) -> None:
        self.checkout(None)
        result = self.native(VERSION)
        self.assert_kept(result)
        self.assertIn('could not be read', result.stdout)

    def test_an_invalid_specifier(self) -> None:
        self.checkout('[project]\nrequires-python = "at least 3.11"\n')
        self.assert_kept(self.native(VERSION))

    def test_no_floor_declared(self) -> None:
        self.checkout('[project]\nname = "x"\n')
        result = self.native(VERSION)
        self.assert_kept(result)
        self.assertIn(f'Python {VERSION}: the tree declares no requires-python.', result.stdout)

    def test_no_reader_beside_the_checkout(self) -> None:
        self.checkout('[project]\nrequires-python = ">=99"\n', reader=False)
        self.assert_kept(self.native(VERSION))


@unittest.skipIf(not BASH, 'needs bash on PATH')
class TestTheWorkflowEndsThere(unittest.TestCase):
    """A dispatch naming only versions below the floor ends with the notices, not a failure."""

    def test_exit_4_is_skipped_and_the_step_succeeds(self) -> None:
        with tempfile.TemporaryDirectory(prefix='pcapkit-4259-') as tmp:
            tree = pathlib.Path(tmp)
            script = tree / 'examples' / 'benchmark' / 'native.sh'
            script.parent.mkdir(parents=True)
            script.write_text(FAKE_NATIVE, encoding='utf-8')
            script.chmod(0o755)
            output = tree / 'output'
            output.write_text('', encoding='utf-8')
            env = dict(os.environ, GITHUB_OUTPUT=str(output), GITHUB_STEP_SUMMARY=str(tree / 'summary.md'),
                       INSTALLED='3.10 3.11', PYTHONS='3.10', ENGINES='', ROUNDS='', REPEATS='',
                       RUNNER_LABEL='ubuntu-latest', NATIVE_LOG=str(tree / 'native.log'), NATIVE_EXIT='4')
            result = subprocess.run([*SHELL, str(step('benchmark', MEASURE)['run'])], env=env,  # nosec: B603
                                    cwd=tree, capture_output=True, text=True, check=False,
                                    timeout=scale_timeout(60))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(output.read_text(encoding='utf-8'), 'status=skipped\n')
            self.assertNotIn('::warning', result.stdout)
            self.assertNotIn('::error', result.stdout)

    def test_the_discussion_job_does_not_run_on_it(self) -> None:
        self.assertIn("needs.benchmark.outputs.status != 'skipped'", job(WORKFLOW, 'discussion')['if'])


if __name__ == '__main__':
    unittest.main()
