# -*- coding: utf-8 -*-
"""Pins the watchdog :file:`docs/source/conf.py` arms on a Read the Docs build (#3388).

Read the Docs saves a command's output only when the command exits, so a build it
kills at its time limit logs nothing of Sphinx. Armed, the watchdog prints every
thread's stack and exits first, so the log ends where the build stalled.

* :class:`ArmedTests` -- :file:`conf.py` arms it on Read the Docs alone, with a
  finite bound, ahead of every import that could stall, read by AST.
* :class:`FiresTests` -- :file:`conf.py`'s arming, its bound cut to seconds, run in
  a child whose output is one pipe, as Read the Docs captures it: a stalled child
  exits with every thread's stack after what it printed. The Sphinx test needs
  Sphinx, and skips without it. Each deadline there is a multiple of one second
  as ``PCAPKIT_TEST_TIMEOUT_SCALE`` stretches it, so a scale keeps their ratios.

"""

from __future__ import annotations

import ast
import math
import os
import subprocess  # nosec: B404 - runs this interpreter on generated scripts
import sys
import tempfile
import textwrap
import time
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import TIMEOUT_SCALE_ENV, scale_timeout
from tests.project.test_docs_ambiguous_xrefs_1775_unit import CONF, HAS_SPHINX, SPHINX_SKIP_REASON
from tests.project.test_docs_intersphinx_timeout_3388_unit import assigned

if TYPE_CHECKING:
    from typing import Dict, List, Tuple

#: Test tier (#1958): reads docs/source/conf.py, and runs its arming, under Sphinx
#: where it is installed.
__tier__ = 'LATEST'

#: What faulthandler prints ahead of the stacks once the bound passes.
TIMEOUT = 'Timeout ('
#: The bound a script child runs with, in seconds, in place of conf.py's. Like every
#: deadline below, :func:`scaled` stretches it before a child gets it.
BOUND = 1
#: The bound a Sphinx child runs with. Sphinx loads its built-in extensions between
#: conf.py's arming and the stall: 0.2 s on an idle core, 3.6 s on a sixteenth of one,
#: and 5.7 s on a quarter of one compiling every module afresh, measured.
SPHINX_BOUND = 15 * BOUND
#: How long a stalled child blocks, far past either bound: without the watchdog it
#: would exit 0 after this, with no stack.
STALL = 4 * SPHINX_BOUND


def scaled(seconds: 'int') -> 'int':
    """*seconds* times one second as :func:`~tests._support.scale_timeout` stretches it.

    One whole factor, never below one, keeps every ratio here and shrinks no deadline.
    Scaled one by one, a scale below one would cut :data:`SPHINX_BOUND` under what
    Sphinx needs, and the sleep past :data:`BOUND` down to the bound itself.

    """
    return seconds * scale_timeout(1)


def module() -> 'Tuple[str, List[ast.stmt]]':
    """The text of :file:`conf.py`, and its statements at module level."""
    text = CONF.read_text(encoding='utf-8')
    return text, ast.parse(text).body


def arms(node: 'ast.stmt') -> 'bool':
    """Whether *node* calls ``faulthandler.dump_traceback_later`` anywhere."""
    return any(isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
               and call.func.attr == 'dump_traceback_later'
               and isinstance(call.func.value, ast.Name) and call.func.value.id == 'faulthandler'
               for call in ast.walk(node))


def arming() -> 'Tuple[str, int, ast.If]':
    """The text of :file:`conf.py`, and the position and node of the one module-level ``if`` arming the watchdog."""
    text, body = module()
    found = [(index, node) for index, node in enumerate(body) if arms(node)]
    if len(found) != 1 or not isinstance(found[0][1], ast.If):
        raise AssertionError(f'conf.py arms the watchdog in {len(found)} module-level statements, '
                             'not in one if statement')
    return text, found[0][0], found[0][1]


def armed_call(node: 'ast.AST') -> 'ast.Call':
    """The ``dump_traceback_later`` call in *node*."""
    return next(call for call in ast.walk(node) if isinstance(call, ast.Call) and arms(call))


def bounded_by_name(call: 'ast.Call') -> 'bool':
    """Whether *call* takes its bound from ``BUILD_WATCHDOG``, which a child can cut short."""
    return bool(call.args) and isinstance(call.args[0], ast.Name) and call.args[0].id == 'BUILD_WATCHDOG'


def child(body: 'str', bound: 'int') -> 'str':
    """A script running :file:`conf.py`'s arming with *bound* as its bound, then *body*."""
    text, _, node = arming()
    if not bounded_by_name(armed_call(node)):
        raise AssertionError('conf.py arms the watchdog with no BUILD_WATCHDOG to cut short')
    return (f'import faulthandler, os\nBUILD_WATCHDOG = {bound!r}\n'
            f'{ast.get_source_segment(text, node)}\n{textwrap.dedent(body)}')


def run(args: 'List[str]', *, on_read_the_docs: 'bool', cwd: 'str') -> 'Dict[str, object]':
    """Run *args*, stdout and stderr on one pipe, and return its output, exit code and duration."""
    env = {key: value for key, value in os.environ.items() if key != 'READTHEDOCS'}
    if on_read_the_docs:
        env['READTHEDOCS'] = 'True'
    start = time.monotonic()
    done = subprocess.run(args, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,  # nosec: B603
                          timeout=scaled(STALL) * 2, check=False)
    return {'output': done.stdout.decode('utf-8', 'replace'), 'returncode': done.returncode,
            'seconds': time.monotonic() - start}


def stalled() -> 'str':
    """A script body that prints, then stalls with a second thread blocked too."""
    return f'''
import threading, time
print('before the stall', flush=True)
threading.Thread(target=threading.Event().wait, daemon=True).start()
def stall():
    time.sleep({scaled(STALL)})
stall()
'''


class ArmedTests(unittest.TestCase):

    def test_it_is_armed_on_read_the_docs_alone(self) -> None:
        text, _, node = arming()
        self.assertIn('READTHEDOCS', ast.get_source_segment(text, node.test) or '',
                      'armed off Read the Docs too, where a build has no time limit to beat')
        keywords = {keyword.arg: keyword.value for keyword in armed_call(node).keywords}
        self.assertIn('exit', keywords, 'a dump with no exit is lost with the rest when the build is killed')
        self.assertIs(ast.literal_eval(keywords['exit']), True)

    def test_the_bound_is_finite(self) -> None:
        bound = assigned('BUILD_WATCHDOG')
        self.assertIn(type(bound), (int, float), 'faulthandler takes the bound in seconds')
        self.assertTrue(math.isfinite(bound) and bound > 0, f'BUILD_WATCHDOG = {bound!r} bounds nothing')
        self.assertTrue(bounded_by_name(armed_call(arming()[2])), 'the bound is not BUILD_WATCHDOG')

    def test_it_is_armed_ahead_of_every_other_import(self) -> None:
        text, position, _ = arming()
        late = [ast.get_source_segment(text, node) for node in module()[1][:position]
                if isinstance(node, (ast.Import, ast.ImportFrom))
                and not all((alias.name if isinstance(node, ast.Import) else node.module or '').split('.')[0]
                            in sys.stdlib_module_names for alias in node.names)]
        self.assertEqual(late, [], 'imported before the watchdog is armed, so a stall there goes unlogged')


class FiresTests(unittest.TestCase):

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name

    def script(self, text: 'str') -> 'str':
        path = os.path.join(self.tmp, 'stalled.py')
        with open(path, 'w', encoding='utf-8') as file:
            file.write(text)
        return path

    def test_a_stalled_build_prints_every_stack_and_exits(self) -> None:
        done = run([sys.executable, self.script(child(stalled(), scaled(BOUND)))], on_read_the_docs=True,
                   cwd=self.tmp)
        output = str(done['output'])
        self.assertEqual(done['returncode'], 1, output)
        self.assertLess(done['seconds'], scaled(STALL), output)
        self.assertIn(TIMEOUT, output)
        self.assertLess(output.index('before the stall'), output.index(TIMEOUT), output)
        self.assertIn('in stall', output)
        self.assertGreaterEqual(output.count('most recent call first'), 2, 'not every thread was dumped')

    def test_off_read_the_docs_it_is_not_armed(self) -> None:
        # Past the bound, so an armed watchdog would fire inside the sleep.
        body = f'import time\ntime.sleep({scaled(3 * BOUND)})\n'
        done = run([sys.executable, self.script(child(body, scaled(BOUND)))], on_read_the_docs=False,
                   cwd=self.tmp)
        self.assertEqual(done['returncode'], 0, done['output'])
        self.assertNotIn(TIMEOUT, str(done['output']))

    def test_a_scale_keeps_the_ratios_of_the_deadlines(self) -> None:
        deadlines = (BOUND, SPHINX_BOUND, STALL)
        for scale in ('0.25', '1', '2.5'):
            with self.subTest(scale=scale), mock.patch.dict(os.environ, {TIMEOUT_SCALE_ENV: scale}):
                factor = scaled(1)
                self.assertGreaterEqual(factor, 1, 'a scale shrinks a bound under what its child needs')
                self.assertEqual([scaled(seconds) for seconds in deadlines],
                                 [factor * seconds for seconds in deadlines])

    @unittest.skipUnless(HAS_SPHINX, SPHINX_SKIP_REASON)
    def test_sphinx_output_ahead_of_the_stall_is_kept(self) -> None:
        src = os.path.join(self.tmp, 'src')
        os.mkdir(src)
        with open(os.path.join(src, 'index.rst'), 'w', encoding='utf-8') as file:
            file.write('Index\n=====\n')
        conf = child(f'''
import time
def stall(app):
    time.sleep({scaled(STALL)})
def setup(app):
    app.connect('builder-inited', stall)
''', scaled(SPHINX_BOUND))
        with open(os.path.join(src, 'conf.py'), 'w', encoding='utf-8') as file:
            file.write(conf)
        done = run([sys.executable, '-m', 'sphinx', '-T', '-b', 'html', '-D', 'html_theme=basic', src,
                    os.path.join(self.tmp, 'out')], on_read_the_docs=True, cwd=src)
        output = str(done['output'])
        self.assertEqual(done['returncode'], 1, output)
        self.assertLess(output.index('Running Sphinx v'), output.index(TIMEOUT), output)
        self.assertIn('in stall', output)


if __name__ == '__main__':
    unittest.main()
