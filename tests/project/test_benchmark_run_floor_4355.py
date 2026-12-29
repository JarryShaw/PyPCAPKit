# -*- coding: utf-8 -*-
"""#4355: ``run.sh`` drops a version below the checked-out tree's ``requires-python``.

:file:`examples/benchmark/run.sh` builds an image per version, as
:file:`examples/benchmark/native.sh` builds a virtualenv (#4259). Pinned here:

* :class:`TestRunDropsAVersionBelowTheFloor`: ``run.sh`` runs
  :file:`util/python_floor.py` on the host's ``python3`` with ``--python-version``
  before it builds anything, and drops a version below the floor with the script's
  notice, building the rest; with every version below it, it exits 4 having built
  nothing;
* :class:`TestRunFailsOpen`: with no host interpreter, a floor that cannot be read, a
  reader that exits non-zero, or a checkout with no :file:`util/python_floor.py`, every
  version is built.

Each run stands in a ``docker`` that answers ``info`` and fails every other command,
so a version that is kept stops at its ``docker build``, as a gap, with no image and
no network.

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
from tests.project.test_benchmark_floor_4259 import FAKE_READER
from tests.project.test_benchmark_workflow_2125 import BASH, PINS, SHELL

if TYPE_CHECKING:
    from typing import Optional

#: Test tier (#1958): runs the tree's run.sh, a question about the tree.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]
RUN = ROOT / 'examples' / 'benchmark' / 'run.sh'
#: What run.sh runs on the host, besides ``docker`` and ``python3``.
TOOLS = ('awk', 'cat', 'cut', 'dirname', 'grep', 'ls', 'mkdir', 'mktemp', 'rm', 'tr', 'uname')
#: The stand-in ``docker``: logs each command, answers ``info``, and fails the rest.
FAKE_DOCKER = textwrap.dedent('''\
    #!/bin/sh
    echo "docker $*" >> "{log}"
    [ "$1" = info ]
''')
#: The stand-in ``python3``: this interpreter.
FAKE_PYTHON = '#!/bin/sh\nexec {python} "$@"\n'
#: A floor 3.10 is below and 3.11 meets.
FLOOR = '[project]\nrequires-python = ">=3.11"\n'
#: The notice util/python_floor.py writes for a version, after its leg's name.
NOTICE = "::notice title=Python {0} is below the tree's Python floor::Python {0}"


def pins() -> 'dict[str, tuple[str, str]]':
    """Each row of ``python-images.txt``: its base image and its tier."""
    rows = {}
    for line in PINS.read_text(encoding='utf-8').splitlines():
        fields = line.split()
        if fields and not fields[0].startswith('#') and len(fields) >= 4:
            rows[fields[0]] = (fields[1], fields[3])
    return rows


@unittest.skipIf(not BASH or not all(map(shutil.which, TOOLS)), 'needs bash and the tools run.sh calls on PATH')
class _Tree(unittest.TestCase):
    """A copy of ``run.sh`` in a checkout whose ``pyproject.toml`` this test writes."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix='pcapkit-4355-')  # pylint: disable=consider-using-with
        self.addCleanup(tmp.cleanup)
        self.tree = pathlib.Path(tmp.name)
        directory = self.tree / 'examples' / 'benchmark'
        directory.mkdir(parents=True)
        shutil.copy(RUN, directory / 'run.sh')
        shutil.copy(PINS, directory / 'python-images.txt')
        self.script = directory / 'run.sh'
        self.log = self.tree / 'docker.log'
        self.bindir = self.tree / 'bin'
        self.bindir.mkdir()
        for tool in TOOLS:
            (self.bindir / tool).symlink_to(shutil.which(tool))  # type: ignore[arg-type]
        self.stub('docker', FAKE_DOCKER.format(log=self.log))
        self.stub('python3', FAKE_PYTHON.format(python=sys.executable))
        self.summary = self.tree / 'summary.md'
        self.summary.write_text('', encoding='utf-8')

    def stub(self, name: 'str', text: 'str') -> 'None':
        """Put an executable ``name`` holding ``text`` on the run's ``PATH``."""
        path = self.bindir / name
        path.write_text(text, encoding='utf-8')
        path.chmod(0o755)

    def checkout(self, floor: 'Optional[str]', reader: 'bool' = True) -> 'None':
        """Give the checkout ``floor`` as ``pyproject.toml``'s text, and the floor reader where ``reader``."""
        if floor is not None:
            (self.tree / 'pyproject.toml').write_text(floor, encoding='utf-8')
        if reader:
            (self.tree / 'util').symlink_to(ROOT / 'util')

    def run_sh(self, *versions: 'str') -> 'subprocess.CompletedProcess[str]':
        """``run.sh --pythons`` ``versions``, or with no ``--pythons``, on the stand-ins alone."""
        command = [SHELL[0], str(self.script), '--out', str(self.tree / 'out'), '--platform', 'linux/amd64']
        if versions:
            command += ['--pythons', ','.join(versions)]
        env = {key: value for key, value in os.environ.items() if not key.startswith('GITHUB_')}
        env.update(PATH=str(self.bindir), GITHUB_STEP_SUMMARY=str(self.summary), TMPDIR=str(self.tree))
        return subprocess.run(command, cwd=self.tree, capture_output=True, text=True,  # nosec: B603
                              check=False, timeout=scale_timeout(60), env=env)

    def built(self) -> 'list[str]':
        """The base image of each ``docker build`` the run asked for, in order."""
        if not self.log.exists():
            return []
        return [word.split('=', 1)[1] for line in self.log.read_text(encoding='utf-8').splitlines()
                if line.startswith('docker build ') for word in line.split() if word.startswith('PYTHON_IMAGE=')]

    def gaps(self) -> 'list[str]':
        """The versions ``run.sh`` recorded as gaps."""
        return sorted(path.stem for path in (self.tree / 'out' / 'missing').glob('*.txt'))

    def assert_built(self, result: 'subprocess.CompletedProcess[str]', *versions: 'str') -> 'None':
        """Exactly ``versions`` went on to ``docker build``, and so became gaps with no table."""
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(self.built(), [pins()[version][0] for version in versions])
        self.assertEqual(self.gaps(), sorted(versions))
        self.assertIn('no environment produced a measurement', result.stderr)
        self.assertEqual(sorted(path.name for path in self.tree.iterdir() if path.name.startswith('pcapkit-floor')),
                         [])


class TestRunDropsAVersionBelowTheFloor(_Tree):
    """Below the floor, a version is dropped with the notice, before anything is built."""

    def test_every_version_below_the_floor_exits_4_having_built_nothing(self) -> None:
        self.checkout(FLOOR)
        result = self.run_sh('3.10')
        self.assertEqual(result.returncode, 4, result.stderr)
        self.assertIn(NOTICE.format('3.10') + ' is below requires-python ">=3.11" in the checked-out pyproject.toml',
                      result.stdout)
        self.assertIn("every version asked for is below the checked-out tree's requires-python", result.stderr)
        self.assertNotIn('==> Python', result.stderr)
        self.assertEqual(self.built(), [])
        self.assertEqual(sorted(path.name for path in (self.tree / 'out').iterdir()), ['missing'])
        self.assertEqual(self.gaps(), [])
        self.assertTrue(self.summary.read_text(encoding='utf-8').startswith(
            '- Python 3.10: skipped, as Python 3.10 is below requires-python `>=3.11`'))

    def test_the_rest_of_the_list_is_still_built(self) -> None:
        self.checkout(FLOOR)
        result = self.run_sh('3.10', '3.11')
        self.assertIn(NOTICE.format('3.10'), result.stdout)
        self.assertNotIn(NOTICE.format('3.11'), result.stdout)
        self.assertNotIn('==> Python 3.10', result.stderr)
        self.assert_built(result, '3.11')

    def test_a_plain_run_drops_the_default_rows_below_the_floor(self) -> None:
        """The issue's case: on a 3.11 floor, no ``--pythons`` builds every default row but 3.10's."""
        self.checkout(FLOOR)
        result = self.run_sh()
        defaults = [version for version, (_, tier) in pins().items() if tier == 'default']
        self.assertIn('3.10', defaults)
        self.assertIn(NOTICE.format('3.10'), result.stdout)
        self.assert_built(result, *(version for version in defaults if version != '3.10'))

    def test_at_the_floor_a_version_is_built(self) -> None:
        self.checkout('[project]\nrequires-python = ">=3.10"\n')
        result = self.run_sh('3.10')
        self.assertIn("Python 3.10: Python 3.10 meets requires-python '>=3.10'.", result.stdout)
        self.assert_built(result, '3.10')

    def test_it_reads_the_floor_after_the_arguments_and_before_the_loop(self) -> None:
        text = RUN.read_text(encoding='utf-8')
        check = text.index('--pyproject "${REPO_ROOT}/pyproject.toml" --python-version "$1"')
        self.assertLess(text.index("*,default,*) ;;"), check)
        self.assertLess(text.index('rm -f "${OUT_DIR}/missing/"*.txt'), check)
        self.assertLess(check, text.index('if ! docker build'))
        self.assertIn('4   every version asked for is below', text[:text.index('USAGE\n}')])


class TestRunFailsOpen(_Tree):
    """Where the floor cannot be read, every version is built as before."""

    def test_no_host_interpreter(self) -> None:
        self.checkout(FLOOR)
        (self.bindir / 'python3').unlink()
        result = self.run_sh('3.10')
        self.assertIn("no python3 or python on PATH to read the tree's Python floor; building every version.",
                      result.stderr)
        self.assert_built(result, '3.10')

    def test_a_pyproject_that_is_not_toml(self) -> None:
        self.checkout('[project\n')
        result = self.run_sh('3.10')
        self.assertIn("::warning title=Python 3.10%3A the tree's Python floor could not be read::", result.stdout)
        self.assert_built(result, '3.10')

    def test_no_pyproject(self) -> None:
        self.checkout(None)
        result = self.run_sh('3.10')
        self.assertIn('could not be read', result.stdout)
        self.assert_built(result, '3.10')

    def test_a_reader_that_exits_non_zero_keeps_the_version(self) -> None:
        """Its ``below=true`` is not a verdict."""
        self.checkout(FLOOR, reader=False)
        (self.tree / 'util').mkdir()
        (self.tree / 'util' / 'python_floor.py').write_text(FAKE_READER.format(line=b'below=true\n', code=1),
                                                            encoding='utf-8')
        self.assert_built(self.run_sh('3.10'), '3.10')

    def test_no_reader_beside_the_checkout(self) -> None:
        self.checkout(FLOOR, reader=False)
        result = self.run_sh('3.10')
        self.assertNotIn('python3 or python', result.stderr)
        self.assert_built(result, '3.10')


if __name__ == '__main__':
    unittest.main()
