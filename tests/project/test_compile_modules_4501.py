# -*- coding: utf-8 -*-
"""#4501: :file:`util/compile_modules.py`, the one compile-and-annotate every ``Compat`` leg runs.

Pinned here: the script, run on a scratch directory holding one module that compiles
and one that does not, writes the annotation the inline shell wrote, counting the
failures and naming the first, and exits as it did; it keeps to 3.8's syntax, as every
leg runs it; and :file:`.github/workflows/python-compatibility.yml`'s ``compatibility``
job compiles through it at all three sites, with none of the inline shell left. What
each site compiles, and on which legs, is
:file:`tests/project/test_compat_util_floor_2206.py`'s.

"""

from __future__ import annotations

import ast
import importlib.util
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import scale_timeout
from tests._workflows import job
from tests.project.test_compat_util_floor_2206 import run_step
from tests.project.test_requires_python_floor_2051 import UTIL_FLOOR, UTIL_FLOOR_SCRIPTS

if TYPE_CHECKING:
    from typing import Optional

#: Test tier (#1958): reads the workflow and runs the script on this interpreter.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'util' / 'compile_modules.py'
WORKFLOW = 'python-compatibility.yml'
JOB = 'compatibility'
#: The script's call at each site, by step: the title, the noun and what it compiles.
SITES = (
    ('Verify package', "python util/compile_modules.py --title 'pcapkit does not compile' pcapkit"),
    ('Compile the modules outside pcapkit',
     "python util/compile_modules.py --title 'util/ does not compile' --noun scripts --git 'util/*.py'"),
    ('Compile the modules outside pcapkit',
     "python util/compile_modules.py --title 'modules outside pcapkit/ and util/ do not compile' \\\n"
     "  --git '*.py' ':!pcapkit/' ':!util/'"),
)
#: What only the inline compile-and-annotate shell held (#4501).
INLINE = ('compileall', 'PYTHONWARNINGS', 'Error compiling', 'awk', 'git ls-files', 'does not compile on')
#: A KTLO leg's name, and as a ``title=`` carries it.
LEG = 'Python 3.8 (KTLO, non-blocking)'
TITLE = 'Python 3.8 (KTLO%2C non-blocking)'
#: The ``util/`` compile as the step ran it inline before #4501, its list read from git, as
#: :file:`tests/project/test_compat_util_floor_2206.py` pinned the inline list to be.
INLINE_UTIL = (
    'log="$RUNNER_TEMP/compileall-util.log"\n'
    "if ! PYTHONWARNINGS=error::SyntaxWarning python -m compileall -q -f $(git ls-files -- 'util/*.py') "
    '> "$log" 2>&1; then\n'
    '  cat "$log"\n'
    "  count=$(awk '/^\\*\\*\\* Error compiling /{n++} END{print n+0}' \"$log\")\n"
    "  first=$(awk '/^  File \"/{sub(/^  /, \"\"); print; exit}' \"$log\")\n"
    '  echo "::${ANNOTATION_LEVEL} title=util/ does not compile on ${LEG//,/%2C}::$count scripts fail to compile, '
    'the first at ${first:-an unreported place}; see this step\'s log."\n'
    '  exit 1\n'
    'fi\n'
)
#: A module that compiles, and one that does not, at its second line.
GOOD = 'PROBE = 1\n'
BAD = 'PROBE = 1\ndef (:\n'


def run(cwd: 'pathlib.Path', *args: 'str', level: 'str' = 'warning',
        python: 'Optional[str]' = None) -> 'subprocess.CompletedProcess[str]':
    """The script, on ``python`` or this interpreter, in ``cwd``, as a KTLO leg's step runs it."""
    env = {key: value for key, value in os.environ.items() if key != 'PYTHONWARNINGS'}
    env.update(ANNOTATION_LEVEL=level, LEG=LEG)
    return subprocess.run([python or sys.executable, '-B', str(SCRIPT), *args], cwd=cwd, env=env,  # nosec
                          capture_output=True, text=True, check=False, timeout=scale_timeout(60))


def annotations(output: 'str') -> 'list[str]':
    """The workflow-command lines of ``output``."""
    return [line for line in output.splitlines() if line.startswith('::')]


def load() -> 'object':
    """The script as a module."""
    spec = importlib.util.spec_from_file_location('compile_modules_4501', SCRIPT)
    assert spec is not None and spec.loader is not None  # nosec: B101
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestTheScript(unittest.TestCase):
    """The script on a scratch directory, ``pkg/``, of :data:`GOOD` and :data:`BAD`."""

    def setUp(self) -> None:
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        (self.tmp / 'pkg').mkdir()
        (self.tmp / 'pkg' / 'good.py').write_text(GOOD, encoding='utf-8')
        (self.tmp / 'pkg' / 'bad.py').write_text(BAD, encoding='utf-8')

    def test_a_module_that_does_not_compile_fails_with_one_annotation(self) -> None:
        result = run(self.tmp, '--title', 'pkg does not compile', 'pkg')
        self.assertEqual((result.returncode, result.stderr), (1, ''))
        self.assertEqual(annotations(result.stdout), [
            f'::warning title=pkg does not compile on {TITLE}::1 modules fail to compile, the first at '
            'File "pkg/bad.py", line 2; see this step\'s log.'])
        self.assertIn("*** Error compiling 'pkg/bad.py'", result.stdout, "compileall's output, ahead of it")
        self.assertLess(result.stdout.index('SyntaxError'), result.stdout.index('::warning'))
        self.assertNotIn('good.py', result.stdout)

    def test_each_failure_is_counted_and_the_noun_and_level_are_the_callers(self) -> None:
        (self.tmp / 'pkg' / 'worse.py').write_text(BAD, encoding='utf-8')
        result = run(self.tmp, '--title', 'pkg does not compile', '--noun', 'scripts', 'pkg/bad.py', 'pkg/good.py',
                     'pkg/worse.py', level='error')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(annotations(result.stdout), [
            f'::error title=pkg does not compile on {LEG.replace(",", "%2C")}::2 scripts fail to compile, the first '
            'at File "pkg/bad.py", line 2; see this step\'s log.'])

    def test_modules_that_compile_pass_quietly(self) -> None:
        (self.tmp / 'pkg' / 'bad.py').unlink()
        result = run(self.tmp, '--title', 'pkg does not compile', 'pkg')
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, '', ''))

    def test_a_syntax_warning_fails_the_compile_from_the_cpython_raising_it(self) -> None:
        """#4293: ``PYTHONWARNINGS`` on the compile alone, ``-f`` past a fresh ``.pyc``."""
        if sys.implementation.name != 'cpython':
            self.skipTest("Python Compatibility's legs are CPython")
        (self.tmp / 'pkg' / 'bad.py').write_text("PROBE = '\\d'\n", encoding='utf-8')
        subprocess.run([sys.executable, '-m', 'compileall', '-q', 'pkg'], cwd=self.tmp,  # nosec
                       capture_output=True, check=True)
        result = run(self.tmp, '--title', 'pkg does not compile', 'pkg')
        if sys.version_info >= (3, 12):
            self.assertEqual((result.returncode, annotations(result.stdout)), (1, [
                f'::warning title=pkg does not compile on {TITLE}::1 modules fail to compile, the first at '
                'File "pkg/bad.py", line 1; see this step\'s log.']))
        else:
            self.assertEqual((result.returncode, result.stdout), (0, ''))

    @unittest.skipIf(shutil.which('git') is None, 'needs git')
    def test_git_lists_the_files_and_an_empty_list_fails(self) -> None:
        """An untracked module is never compiled, and nothing listed fails rather than compile :data:`sys.path`."""
        subprocess.run(['git', 'init', '-q'], cwd=self.tmp, capture_output=True, check=True)  # nosec
        subprocess.run(['git', 'add', 'pkg/good.py'], cwd=self.tmp, capture_output=True, check=True)  # nosec
        result = run(self.tmp, '--title', 'pkg does not compile', '--git', 'pkg/*.py')
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, '', ''))
        result = run(self.tmp, '--title', 'pkg does not compile', '--git', 'nothing/*.py', ':!pkg/')
        self.assertEqual((result.returncode, result.stderr), (1, ''))
        self.assertEqual(annotations(result.stdout), [
            f'::warning title=pkg does not compile on {TITLE}::git lists no modules matching nothing/*.py :!pkg/ '
            'to compile.'])

    def test_a_failed_git_ends_it_with_gits_status(self) -> None:
        """As ``set -e`` and ``pipefail`` ended the shell's listing: no annotation."""
        (self.tmp / 'bin').mkdir()
        (self.tmp / 'bin' / 'git').write_text('#!/bin/sh\nexit 128\n', encoding='utf-8')
        (self.tmp / 'bin' / 'git').chmod(0o755)
        env = dict(os.environ, ANNOTATION_LEVEL='warning', LEG=LEG,
                   PATH=f'{self.tmp / "bin"}{os.pathsep}{os.environ["PATH"]}')
        result = subprocess.run([sys.executable, '-B', str(SCRIPT), '--title', 't', '--git', '*.py'],  # nosec
                                cwd=self.tmp, env=env, capture_output=True, text=True, check=False,
                                timeout=scale_timeout(60))
        self.assertEqual((result.returncode, annotations(result.stdout)), (128, []))

    def test_an_unknown_level_exits_2_before_compiling(self) -> None:
        result = run(self.tmp, '--title', 'pkg does not compile', 'pkg', level='notice')
        self.assertEqual((result.returncode, result.stdout), (2, ''))
        self.assertFalse(list(self.tmp.rglob('*.pyc')))

    def test_the_first_location_is_the_shells(self) -> None:
        """The first ``  File "`` line, unindented, as ``awk`` read it, or :data:`NOWHERE`."""
        module = load()
        self.assertEqual(module.failures(b"*** Error compiling 'a.py'...\n  File \"a.py\", line 3\n"  # type: ignore
                                         b"*** Error compiling 'b.py'...\n  File \"b.py\", line 1\n"),
                         (2, 'File "a.py", line 3'))
        self.assertEqual(module.failures(b'Killed\n'), (0, None))  # type: ignore[attr-defined]
        self.assertEqual(module.NOWHERE, 'an unreported place')  # type: ignore[attr-defined]

    def test_it_escapes_as_the_shared_helper_does(self) -> None:
        """It repeats util/_actions.py's escaping rather than import it (#4501), so the two must agree."""
        from util import _actions  # pylint: disable=import-outside-toplevel
        module = load()
        for text in ('100% done: a, b', 'a\r\nb', 'Python 3.8 (KTLO, non-blocking)', '%2C'):
            with self.subTest(text=text):
                self.assertEqual(module.escape_data(text), _actions.escape_data(text))  # type: ignore
                self.assertEqual(module.escape_property(text), _actions.escape_property(text))  # type: ignore
                written = []  # type: list[bytes]
                with mock.patch.object(module, 'emit', written.append):
                    module.annotate('warning', text, text)  # type: ignore[attr-defined]
                self.assertEqual(written, [_actions.annotation('warning', text, title=text).encode() + b'\n'])


@unittest.skipIf(shutil.which('git') is None or shutil.which('bash') is None, 'the step runs git under bash')
class TestAUtilScriptThatDoesNotCompile(unittest.TestCase):
    """The compile step in a git repository holding a copy of :file:`util/`, against the inline shell it replaced."""

    def setUp(self) -> None:
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.tree = self.tmp / 'tree'
        shutil.copytree(ROOT / 'util', self.tree / 'util', ignore=shutil.ignore_patterns('__pycache__'))
        for args in (('init', '-q'), ('add', '--', 'util')):
            subprocess.run(['git', *args], cwd=self.tree, capture_output=True, check=True)  # nosec

    def plant(self, name: 'str') -> 'int':
        """Append a syntax error to ``util/name``; the line it is reported at."""
        target = self.tree / 'util' / name
        lines = target.read_text(encoding='utf-8').count('\n')
        with target.open('a', encoding='utf-8') as file:
            file.write('def (:\n')
        return lines + 1

    def test_a_broken_helper_is_annotated_as_the_inline_shell_did(self) -> None:
        """#4501: the script imports nothing of :file:`util/`, so a syntax error in :file:`util/_actions.py`,
        which the other scripts import, is one annotation at its line, and exit 1, as before."""
        line = self.plant('_actions.py')
        result = run_step(self.tree, self.tmp)
        inline = run_step(self.tree, self.tmp, INLINE_UTIL)
        self.assertEqual((result.returncode, annotations(result.stdout)), (1, [
            f'::warning title=util/ does not compile on {TITLE}::1 scripts fail to compile, the first at '
            f'File "util/_actions.py", line {line}; see this step\'s log.']))
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (inline.returncode, inline.stdout, inline.stderr))

    def test_an_error_in_the_script_itself_is_a_traceback_alone(self) -> None:
        """The limit its docstring states: no annotation, though the step still fails, with the status the
        inline shell had."""
        self.plant('compile_modules.py')
        result = run_step(self.tree, self.tmp)
        self.assertEqual((result.returncode, annotations(result.stdout)), (1, []))
        self.assertIn('SyntaxError', result.stderr)
        self.assertEqual(run_step(self.tree, self.tmp, INLINE_UTIL).returncode, 1)


class TestEveryLegRunsIt(unittest.TestCase):
    """The script runs on each ``Compat`` leg's interpreter, the KTLO ones included."""

    def test_it_parses_as_python_3_8(self) -> None:
        """Best-effort on a newer interpreter, as ``feature_version`` is (#2206); the compat legs'
        ``Compile the modules outside pcapkit``, 3.8's included, is the authoritative check."""
        self.assertEqual(UTIL_FLOOR, (3, 8))
        self.assertIn('util/compile_modules.py', UTIL_FLOOR_SCRIPTS)
        ast.parse(SCRIPT.read_text(encoding='utf-8'), filename=str(SCRIPT), feature_version=UTIL_FLOOR)

    def test_it_needs_only_util_and_the_standard_library(self) -> None:
        tree = ast.parse(SCRIPT.read_text(encoding='utf-8'))
        imported = {alias.name.partition('.')[0] for node in ast.walk(tree) if isinstance(node, ast.Import)
                    for alias in node.names}
        imported |= {(node.module or '').partition('.')[0] for node in ast.walk(tree)
                     if isinstance(node, ast.ImportFrom)}
        self.assertEqual(imported, {'__future__', 'argparse', 'os', 'subprocess', 'sys', 'typing'},
                         'nothing of util/, _actions included, so a util/ script that does not compile is reported')


class TestTheWorkflowCallsIt(unittest.TestCase):
    """Each of the three compile-and-annotate sites is the script, and none of the shell is left."""

    def test_each_site_calls_the_script(self) -> None:
        steps = {spec.get('name'): str(spec.get('run', '')) for spec in job(WORKFLOW, JOB)['steps']}
        for name, call in SITES:
            with self.subTest(step=name, call=call.splitlines()[0]):
                self.assertIn(' '.join(call.split()), ' '.join(steps[name].split()))
        self.assertEqual(sum(' '.join(run.split()).count('python util/compile_modules.py ') for run in steps.values()),
                         len(SITES))

    def test_no_inline_compile_shell_is_left(self) -> None:
        for spec in job(WORKFLOW, JOB)['steps']:
            run_ = str(spec.get('run', ''))
            for piece in INLINE:
                with self.subTest(step=spec.get('name'), piece=piece):
                    self.assertNotIn(piece, run_)


if __name__ == '__main__':
    unittest.main()
