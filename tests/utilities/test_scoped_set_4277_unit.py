# -*- coding: utf-8 -*-
"""GitHub issue #4277: :func:`pcapkit.utilities.compat.scoped_set` scopes a context variable's set.

From 3.14 the token a set returns is its own context manager, which ``compat``
re-exports; below it a backport does the same. Both are checked here: the one the
running interpreter takes, and the other loaded under a faked
:data:`sys.version_info`. So is that no ``set`` / ``try`` / ``finally: reset``
block is left in :mod:`pcapkit` but the two whose reset is conditional.

"""
from __future__ import annotations

import ast
import contextvars
import pathlib
import sys
import unittest
from unittest import mock

from tests._support import load_module

#: Test tier (#1958): a ``sys.version_info`` gate picks the helper, so every leg runs it.
__tier__ = 'ALL'

ROOT = pathlib.Path(__file__).resolve().parents[2]

#: GraalPy 25.4's ``ContextVar.reset`` checks that a token is unused and is the
#: variable's, but not which Context made it: its token records no Context, so a
#: reset from another Context goes through. GraalPy's main branch records it and
#: refuses (oracle/graalpython da6261a529). ``scoped_set`` does what ``reset`` does,
#: which the interpreter-independent case checks there too.
SKIP_CONTEXT_CHECK_ON_GRAALPY = ("GraalPy 25.4's ContextVar.reset does not check the Context a "
                                 'token was made in, so it refuses no reset from another one')

#: The blocks left as ``try`` / ``finally``, by file and function: each sets the
#: variable, and so resets it, only on a condition.
CONDITIONAL_RESETS = frozenset({
    ('pcapkit/protocols/internet/internet.py', '_decode_next_layer'),
    ('pcapkit/protocols/protocol.py', '__post_init__'),
})


class _ScopedSetCases:
    """The cases each implementation passes."""

    scoped_set: object

    def setUp(self) -> None:
        self.var = contextvars.ContextVar('test_scoped_set_4277', default='outer')

    def test_sets_in_the_block_and_resets_on_exit(self) -> None:
        with self.scoped_set(self.var, 'inner') as token:
            self.assertEqual(self.var.get(), 'inner')
            self.assertIsInstance(token, contextvars.Token)
            self.assertIs(token.var, self.var)
            self.assertEqual(token.old_value, contextvars.Token.MISSING)
        self.assertEqual(self.var.get(), 'outer')

    def test_sets_at_the_call(self) -> None:
        """As a 3.14 token is: the set happens when the helper is called, before the block."""
        scope = self.scoped_set(self.var, 'inner')
        self.assertEqual(self.var.get(), 'inner')
        with scope:
            pass
        self.assertEqual(self.var.get(), 'outer')

    def test_resets_on_an_exception(self) -> None:
        with self.assertRaises(KeyError):
            with self.scoped_set(self.var, 'inner'):
                raise KeyError('boom')
        self.assertEqual(self.var.get(), 'outer')

    def test_does_not_swallow_the_exception(self) -> None:
        scope = self.scoped_set(self.var, 'inner')
        self.assertFalse(scope.__exit__(KeyError, KeyError('boom'), None))
        self.assertEqual(self.var.get(), 'outer')

    def test_nested_scopes_reset_in_turn(self) -> None:
        with self.scoped_set(self.var, 'first'):
            with self.scoped_set(self.var, 'second') as token:
                self.assertEqual(self.var.get(), 'second')
                self.assertEqual(token.old_value, 'first')
            self.assertEqual(self.var.get(), 'first')
            with self.assertRaises(ValueError):
                with self.scoped_set(self.var, 'third'):
                    raise ValueError('boom')
            self.assertEqual(self.var.get(), 'first')
        self.assertEqual(self.var.get(), 'outer')

    def test_several_variables_in_one_statement(self) -> None:
        other = contextvars.ContextVar('test_scoped_set_4277_other', default=0)
        with self.assertRaises(RuntimeError):
            with self.scoped_set(self.var, 'inner'), self.scoped_set(other, 1):
                self.assertEqual((self.var.get(), other.get()), ('inner', 1))
                raise RuntimeError('boom')
        self.assertEqual((self.var.get(), other.get()), ('outer', 0))

    def test_leaving_in_another_context_does_as_reset_does(self) -> None:
        """Leaving the block in another context does what ``var.reset`` does with such a token."""
        def trial(make, leave):
            var = contextvars.ContextVar('test_scoped_set_4277_trial', default='outer')
            handle = make(var)
            outcomes = []
            for run in (contextvars.copy_context().run, lambda func, *args: func(*args)):
                try:
                    run(leave, var, handle)
                except (ValueError, RuntimeError) as exc:
                    outcomes.append(type(exc))
                else:
                    outcomes.append(None)
            return outcomes, var.get()

        plain = trial(lambda var: var.set('inner'), lambda var, token: var.reset(token))
        scoped = trial(lambda var: self.scoped_set(var, 'inner'),
                       lambda var, scope: scope.__exit__(None, None, None))
        self.assertEqual(scoped, plain)

    @unittest.skipIf(sys.implementation.name == 'graalpy', SKIP_CONTEXT_CHECK_ON_GRAALPY)
    def test_reset_in_another_context_raises(self) -> None:
        """As ``var.reset`` does: a token made in one context cannot reset another."""
        scope = self.scoped_set(self.var, 'inner')
        with self.assertRaises(ValueError):
            contextvars.copy_context().run(scope.__exit__, None, None, None)
        scope.__exit__(None, None, None)
        self.assertEqual(self.var.get(), 'outer')


class RunningInterpreterTests(_ScopedSetCases, unittest.TestCase):
    """What the running interpreter's ``compat`` gives."""

    def setUp(self) -> None:
        self.scoped_set = load_module('pcapkit.utilities.compat', 'pcapkit/utilities/compat.py').scoped_set
        super().setUp()

    def test_native_token_from_3_14(self) -> None:
        if sys.version_info >= (3, 14):
            self.assertIs(self.scoped_set, contextvars.ContextVar.set)
        else:
            self.assertIsNot(self.scoped_set, contextvars.ContextVar.set)


class BackportTests(_ScopedSetCases, unittest.TestCase):
    """The backport below 3.14, loaded under a faked :data:`sys.version_info`."""

    def setUp(self) -> None:
        with mock.patch.object(sys, 'version_info', (3, 13, 0, 'final', 0)):
            compat = load_module('pcapkit.utilities.compat', 'pcapkit/utilities/compat.py')
        self.scoped_set = compat.scoped_set
        super().setUp()

    def test_is_the_backport(self) -> None:
        self.assertIsInstance(self.scoped_set, type)
        self.assertEqual(self.scoped_set.__slots__, ('_var', '_token'))


class NoTryFinallyResetTests(unittest.TestCase):
    """GitHub issue #4277: a scoped set is a ``with`` block, not a ``try`` / ``finally``."""

    def test_no_reset_in_a_finally_outside_the_conditional_ones(self) -> None:
        found = set()
        for path in sorted((ROOT / 'pcapkit').rglob('*.py')):
            rel = path.relative_to(ROOT).as_posix()
            tree = ast.parse(path.read_text(encoding='utf-8'), rel)
            for func in ast.walk(tree):
                if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                for node in ast.walk(func):
                    if not isinstance(node, ast.Try):
                        continue
                    for stmt in node.finalbody:
                        for call in ast.walk(stmt):
                            if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) \
                                    and call.func.attr == 'reset':
                                found.add((rel, func.name, call.lineno))
        left = {(rel, name) for rel, name, _ in found}
        self.assertEqual(left - CONDITIONAL_RESETS, set(), sorted(found))
        self.assertEqual(CONDITIONAL_RESETS - left, set(), 'a listed exception is gone; drop it from the list')


if __name__ == '__main__':
    unittest.main()
