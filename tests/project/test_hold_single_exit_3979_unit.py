# -*- coding: utf-8 -*-
"""A block holding warnings leaves its body on one path (GitHub issue #3979).

PyPy 3.11's compiler closes a ``with`` block's exception scope on the first early
exit from its body alone (pypy/pypy#5815, fixed for 3.12 only), so an ``__exit__``
raised on a later ``return`` runs the block's own handler, which calls the return
value as if it were ``__exit__``. A hold raises from ``__exit__`` when it replays a
warning an error filter turns into an exception, so every ``hold_warnings`` or
``_hold_parse`` block under :file:`pcapkit/` leaves its body by one ``return``,
``break`` or ``continue`` at most.

This module is unit-tier: it parses source and imports nothing it scans.

"""
import ast
import unittest

from tests._tiers import ROOT

#: Test tier (#1958): parses every module under ``pcapkit/`` for a question about
#: the tree, which does not differ by interpreter.
__tier__ = 'LATEST'

#: The context managers that hold warnings.
HOLDS = frozenset({'hold_warnings', '_hold_parse'})
#: Nodes whose body is a scope of its own, so an exit there leaves no block.
SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)
#: Loops, inside which a ``break`` or ``continue`` stays in the block.
LOOPS = (ast.For, ast.AsyncFor, ast.While)


def exits(node: 'ast.AST', in_loop: 'bool' = False) -> 'int':
    """Count the early exits under ``node``: each ``return``, and each ``break`` or ``continue`` outside a loop."""
    count = 0
    for child in ast.iter_child_nodes(node):
        if isinstance(child, SCOPES):
            continue
        if isinstance(child, ast.Return) or isinstance(child, (ast.Break, ast.Continue)) and not in_loop:
            count += 1
        count += exits(child, in_loop or isinstance(child, LOOPS))
    return count


def holds(tree: 'ast.AST') -> 'list[tuple[int, int]]':
    """The line and early-exit count of each block in ``tree`` that holds warnings."""
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.With, ast.AsyncWith)):
            continue
        for item in node.items:
            func = getattr(item.context_expr, 'func', None)
            if getattr(func, 'id', getattr(func, 'attr', None)) in HOLDS:
                found.append((node.lineno, exits(ast.Module(body=node.body, type_ignores=[]))))
                break
    return found


def scan() -> 'dict[str, list[tuple[int, int]]]':
    """The blocks holding warnings in each module under :file:`pcapkit/`, by path."""
    return {str(path.relative_to(ROOT)): found
            for path in sorted((ROOT / 'pcapkit').rglob('*.py'))
            if (found := holds(ast.parse(path.read_text(encoding='utf-8'))))}


class HoldSingleExitTests(unittest.TestCase):
    """Every block holding warnings leaves its body on one path."""

    def test_every_hold_leaves_its_body_on_one_path(self) -> None:
        many = {path: [line for line, count in found if count > 1] for path, found in scan().items()}
        many = {path: lines for path, lines in many.items() if lines}
        self.assertEqual(many, {}, 'a block holding warnings leaves its body on more than one path, so on '
                                   'PyPy 3.11 an __exit__ raised on a later one runs the wrong handler '
                                   '(pypy/pypy#5815): give it one exit, e.g. return after the block')

    def test_the_scan_finds_the_holds(self) -> None:
        self.assertLessEqual({'pcapkit/protocols/protocol.py', 'pcapkit/protocols/application/tls/protocol.py',
                              'pcapkit/protocols/internet/icmpv6/protocol.py'}, set(scan()))

    def test_the_scan_counts_each_early_exit(self) -> None:
        tree = ast.parse('''
def unpack(flag, items):
    with hold_warnings(hand_on=True) as held:
        for item in items:
            if item:
                break
            continue
        def inner():
            return None
        if flag:
            with self._hold():
                return 1
        while flag:
            return 2
    with warnings.catch_warnings():
        return 3
    with _hold_parse(True):
        return 4
''')
        self.assertEqual(holds(tree), [(3, 2), (17, 1)])


if __name__ == '__main__':
    unittest.main()
