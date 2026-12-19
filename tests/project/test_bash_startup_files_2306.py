# -*- coding: utf-8 -*-
"""#2306: every ``bash`` a test starts skips the startup files, as a runner's does.

A ``bash -c`` started with ``SHLVL`` unset or 0, as a top-level shell is, sources
:file:`~/.bashrc` when ``SSH_CLIENT`` is set or its stdin is a socket. At ``SHLVL``
1 or 2 it never does, so only a ``bash -c`` the tests start with ``SHLVL`` unset or 0
leaks that file's output and ``PATH`` into the step under test: a stray line in output a
test compares, or the real ``gh`` found ahead of a stub. GitHub Actions runs a
``shell: bash`` step as ``bash --noprofile --norc``, and the tests run theirs
through :func:`tests._support.bash_argv`, which does the same. Pinned here:

* :class:`TestTheHelperSkipsTheStartupFiles`: at ``SHLVL`` 0, with a socket on
  stdin and ``SSH_CLIENT`` set, a plain ``bash -c`` sources a stand-in
  :file:`~/.bashrc`, and the helper's argv does not;
* :class:`TestEveryBashGoesThroughTheHelper`: no module under :file:`tests/` spells
  out a ``bash`` argv of its own: a list or tuple, alone or leftmost in a ``+``,
  whose head is ``'bash'`` or a path to it, ``str()`` or :func:`shutil.which` of one,
  a name or attribute called ``BASH`` or bound to one in the module, or, splatted
  with ``*``, a list or tuple opening with one or a name bound to such a list. A
  binding marks its identifier for the whole module: once ``shell`` or ``x.shell`` is
  bound to one, every name ``shell`` and every attribute ``.shell``, on any object,
  counts in every scope, even after a rebinding, so the scan errs towards flagging. The
  scan does not see a ``shell=True`` string, an argv a helper assembles from its
  arguments, or an alias of an alias. This module is exempt, since its control run
  is the plain ``bash -c`` the others must not be.

"""

from __future__ import annotations

import ast
import os
import pathlib
import shutil
import socket
import subprocess  # nosec: B404
import tempfile
import unittest

from tests import _support

#: Test tier (#1958): reads the test sources and runs ``bash``.
__tier__ = 'LATEST'

TESTS = pathlib.Path(__file__).resolve().parents[1]
BASH = shutil.which('bash')

#: What the stand-in :file:`~/.bashrc` prints, so a run that sourced it shows it.
MARKER = 'pcapkit-2306-bashrc-ran'
#: The name the tests resolve ``bash`` into: a ``bash`` in any module, as a name or an attribute, bound there or not.
BOUND = frozenset({'BASH'})


@unittest.skipIf(os.name == 'nt' or BASH is None, 'needs bash and a POSIX socket on stdin')
class TestTheHelperSkipsTheStartupFiles(unittest.TestCase):
    """The flags :func:`~tests._support.bash_argv` adds are what keeps the bashrc out."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix='pcapkit-2306-')  # pylint: disable=consider-using-with
        self.addCleanup(tmp.cleanup)
        home = pathlib.Path(tmp.name)
        (home / '.bashrc').write_text(f'echo {MARKER}\n', encoding='utf-8')
        # SHLVL 0 makes the child a top-level shell, as one sshd starts is.
        self.env = {'HOME': str(home), 'PATH': os.environ.get('PATH', ''),
                    'SSH_CLIENT': '192.0.2.1 50000 22', 'SHLVL': '0'}

    def run_bash(self, argv: 'list[str]') -> 'str':
        ours, theirs = socket.socketpair()
        self.addCleanup(ours.close)
        self.addCleanup(theirs.close)
        result = subprocess.run(argv, stdin=theirs, env=self.env, capture_output=True,  # nosec: B603
                                text=True, check=False, timeout=_support.scale_timeout(30))
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_a_plain_bash_sources_the_bashrc(self) -> None:
        self.assertIn(MARKER, self.run_bash([str(BASH), '-c', 'echo step']))

    def test_the_helper_does_not(self) -> None:
        self.assertEqual(self.run_bash(_support.bash_argv('-e', '-c', 'echo step', executable=str(BASH))), 'step\n')


def names_bash(node: 'ast.expr', bound: 'frozenset[str]' = BOUND) -> 'bool':
    """Whether ``node`` is ``'bash'``, a path to it, a name or attribute in ``bound``, or a list or tuple
    opening with one, splatted or not."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value.replace('\\', '/').rsplit('/', 1)[-1] in ('bash', 'bash.exe')
    if isinstance(node, (ast.Name, ast.Attribute)):
        return (node.id if isinstance(node, ast.Name) else node.attr) in bound
    if isinstance(node, ast.Starred):
        return names_bash(node.value, bound)
    if isinstance(node, (ast.List, ast.Tuple)):
        return bool(node.elts) and names_bash(node.elts[0], bound)
    if isinstance(node, ast.Call) and node.args:
        callee = node.func.id if isinstance(node.func, ast.Name) else getattr(node.func, 'attr', None)
        return callee in ('str', 'which') and names_bash(node.args[0], bound)
    if isinstance(node, ast.BoolOp):
        return any(names_bash(value, bound) for value in node.values)
    return False


def bash_names(tree: 'ast.AST') -> 'frozenset[str]':
    """:data:`BOUND`, and each name or attribute ``tree`` binds to what :func:`names_bash` takes for a ``bash``."""
    found = set(BOUND)
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
            targets = [node.target]
        else:
            continue
        if names_bash(node.value):
            found.update(name for target in targets if (name := getattr(target, 'id', getattr(target, 'attr', None))))
    return frozenset(found)


def items(node: 'ast.AST') -> 'list[ast.AST]':
    """The elements of a list or tuple, or of each in a ``+`` of them; any other operand stands as itself."""
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return items(node.left) + items(node.right)
    return list(node.elts) if isinstance(node, (ast.List, ast.Tuple)) else [node]


def is_bash_argv(node: 'ast.AST', bound: 'frozenset[str]' = BOUND) -> 'bool':
    """A list or tuple opening with a ``bash``, alone or leftmost in a ``+``, and not a list of tool names."""
    leftmost = node
    while isinstance(leftmost, ast.BinOp) and isinstance(leftmost.op, ast.Add):
        leftmost = leftmost.left
    elts = items(node)
    if not (isinstance(leftmost, (ast.List, ast.Tuple)) and len(elts) > 1 and names_bash(elts[0], bound)):
        return False
    return not all(isinstance(item, ast.Constant)
                   and (item.value is None or isinstance(item.value, str) and not item.value.startswith('-'))
                   for item in elts[1:])


def spelled_out(source: 'str', filename: 'str' = '<unknown>') -> 'list[ast.AST]':
    """Each ``bash`` argv ``source`` writes out, none inside another."""
    tree = ast.parse(source, filename)
    bound, found, inside = bash_names(tree), [], set()  # type: frozenset[str], list[ast.AST], set[int]
    for node in ast.walk(tree):  # outermost first
        if id(node) not in inside and is_bash_argv(node, bound):
            found.append(node)
            inside.update(id(child) for child in ast.walk(node))
    return found


class TestEveryBashGoesThroughTheHelper(unittest.TestCase):
    """A ``bash`` argv written out by hand is one that can drop the flags."""

    def test_no_module_spells_out_a_bash_argv(self) -> None:
        found = []
        for path in sorted(TESTS.rglob('*.py')):
            if path.resolve() == pathlib.Path(__file__).resolve():
                continue
            source = path.read_text(encoding='utf-8')
            found.extend(f'{path.relative_to(TESTS.parent).as_posix()}:{node.lineno}: '
                         f'{ast.get_source_segment(source, node)}' for node in spelled_out(source, str(path)))
        self.assertEqual(found, [], 'build these with tests._support.bash_argv')

    def test_the_scan_sees_the_shapes_it_replaced(self) -> None:
        for source in ("['bash', '-e', '-c', script]", "(str(BASH), '-e')", "[BASH or 'bash', *flags]",
                       "['/bin/bash', str(path), py]", "[str(shutil.which('bash')), '-c', 'true']",
                       "['bash'] + ['-eu', '-o', 'pipefail', str(path)]", "list(('bash',) + ('-eu', str(path)))",
                       "[BASH, '-e'] + flags + [script]", "shell = shutil.which('bash')\n[shell, '-c', run]",
                       "SHELL: str = '/bin/bash'\n(SHELL, '-e', x)", "[*['bash'], '-eu', str(path)]",
                       "head = ['bash']\n[*head, '-eu', x]", "[_support.BASH, '-eu', str(path)]",
                       "self.shell = shutil.which('bash')\n[self.shell, '-c', run]"):
            with self.subTest(source=source):
                self.assertEqual(len(spelled_out(source)), 1)
        # The last three are what the module docstring says the scan does not see.
        for source in ("('bash', 'timeout', 'prlimit')", "('bash', None)", "bash_argv('-e', '-c', script)",
                       "('bash',) + ('timeout', 'prlimit')", "shell = shutil.which('sh')\n[shell, '-c', run]",
                       "subprocess.run('bash -c true', shell=True)", "def argv(exe, *args):\n    return [exe, *args]",
                       "shell = BASH\nalias = shell\n[alias, '-c', run]"):
            with self.subTest(source=source):
                self.assertEqual(spelled_out(source), [])


if __name__ == '__main__':
    unittest.main()
