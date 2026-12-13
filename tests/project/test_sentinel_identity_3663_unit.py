# -*- coding: utf-8 -*-
"""Every match against a sentinel in :mod:`pcapkit` is by identity (GitHub issue #3663).

The owner ruled on #3663 that a match is ``x is SENTINEL`` or ``x is not SENTINEL``,
with a ``cast`` after the guard where mypy needs the narrowing, as the "Matching a
Sentinel" section of the sentinel convention page records. So the scan walks every
module under :file:`pcapkit/` by AST and flags, against a concrete sentinel type or
object of :mod:`pcapkit.corekit.sentinels`, an :func:`isinstance`, an
:func:`issubclass`, a ``type(x) is``, an ``==`` or ``!=``, and an ``in``. It
follows each module's imports from there, aliases, the module imported whole and
relative imports included.

What the page leaves allowed is not flagged: truthiness, and :func:`isinstance`
against the abstract ``Sentinel`` or the metaclass. The tests of the sentinel types
themselves are under :file:`tests/`, which the scan does not walk. Without #3663 it
flags the ``isinstance(file, NoValueType)`` guards of the protocols' ``__init__``
and ``__new__`` and :mod:`pcapkit.dumpkit.common`'s ``object_hook``.

The sentinels are read from :file:`pcapkit/corekit/sentinels.py` by AST, so this
module imports nothing from :mod:`pcapkit`: a concrete type is a class whose body
sets ``_name``, and its object the module-level name that ``_name`` gives.

"""

from __future__ import annotations

import ast
import pathlib
import textwrap
import unittest
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Iterator, Optional

#: Test tier (#1958): reads the source of pcapkit/, a question about the tree.
__tier__ = 'LATEST'

#: Repository root.
ROOT = pathlib.Path(__file__).resolve().parents[2]

#: Module defining the sentinels, and its path.
MODULE = 'pcapkit.corekit.sentinels'
SENTINELS = ROOT / 'pcapkit' / 'corekit' / 'sentinels.py'

#: Builtins whose second argument names a type.
TYPE_CHECKS = frozenset({'isinstance', 'issubclass'})


def _sentinels(tree: 'ast.Module') -> 'dict[str, str]':
    """Each concrete sentinel type's name, mapped to its object's name.

    A concrete type is a module-level class whose body sets ``_name``; the value
    is the module-level name holding its one instance.

    """
    found = {}  # type: dict[str, str]
    for node in tree.body:
        if not isinstance(node, ast.ClassDef):
            continue
        for stmt in node.body:
            if isinstance(stmt, ast.Assign):
                targets = stmt.targets
            elif isinstance(stmt, ast.AnnAssign):
                targets = [stmt.target]
            else:
                continue
            if (any(isinstance(t, ast.Name) and t.id == '_name' for t in targets)
                    and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str)):
                found[node.name] = stmt.value.value
    return found


#: Concrete sentinel type name to object name, and the objects and types alone.
TYPE_OBJECT = _sentinels(ast.parse(SENTINELS.read_text(encoding='utf-8')))
TYPES = frozenset(TYPE_OBJECT)
OBJECTS = frozenset(TYPE_OBJECT.values())


def _dotted(node: 'ast.AST') -> 'Optional[str]':
    """The dotted name ``node`` spells, as ``a.b.c``, or :obj:`None` if it is no such chain."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        head = _dotted(node.value)
        return None if head is None else f'{head}.{node.attr}'
    return None


def _absolute(module: 'str', node: 'ast.ImportFrom', is_package: 'bool') -> 'str':
    """The absolute module ``node`` imports from, inside ``module``."""
    if not node.level:
        return node.module or ''
    parts = module.split('.')
    if not is_package:
        parts = parts[:-1]
    parts = parts[:len(parts) - node.level + 1]
    return '.'.join(parts + ([node.module] if node.module else []))


class _Scope:
    """How one module reaches the sentinels: names bound to them, and to their module."""

    def __init__(self, tree: 'ast.Module', module: 'str', is_package: 'bool') -> 'None':
        #: Local name to the sentinel type or object it is bound to.
        self.names = {}  # type: dict[str, str]
        #: Dotted local names bound to :mod:`pcapkit.corekit.sentinels` itself.
        self.modules = set()  # type: set[str]
        if module == MODULE:
            self.names.update({name: name for name in TYPES | OBJECTS})
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                source = _absolute(module, node, is_package)
                for alias in node.names:
                    if source == MODULE:
                        self.names[alias.asname or alias.name] = alias.name
                    elif f'{source}.{alias.name}' == MODULE:
                        self.modules.add(alias.asname or alias.name)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == MODULE:
                        self.modules.add(alias.asname or MODULE)

    def resolve(self, node: 'ast.AST') -> 'Optional[str]':
        """The concrete sentinel type or object ``node`` names, if any."""
        if isinstance(node, ast.Name):
            name = self.names.get(node.id)
        elif isinstance(node, ast.Attribute) and _dotted(node.value) in self.modules:
            name = node.attr
        elif self._is_type_of(node):
            obj = self.resolve(node.value if isinstance(node, ast.Attribute) else node.args[0])
            name = next((kind for kind, value in TYPE_OBJECT.items() if value == obj), None)
        else:
            name = None
        return name if name in TYPES or name in OBJECTS else None

    def resolve_type(self, node: 'ast.AST') -> 'Optional[str]':
        """The concrete sentinel type ``node`` names, if any."""
        name = self.resolve(node)
        return name if name in TYPES else None

    @staticmethod
    def _is_type_of(node: 'ast.AST') -> 'bool':
        """Whether ``node`` is ``type(x)`` or ``x.__class__``."""
        if isinstance(node, ast.Attribute):
            return node.attr == '__class__'
        return (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'type'
                and len(node.args) == 1 and not node.keywords)


def _elements(node: 'ast.AST') -> 'Iterator[ast.AST]':
    """``node``, or each element of it, nested, if it is a tuple, list or set literal."""
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        for elt in node.elts:
            yield from _elements(elt)
    else:
        yield node


def violations(source: 'str', module: 'str', is_package: 'bool' = False) -> 'list[tuple[int, str]]':
    """Line and source of every non-identity match against a sentinel in ``source``."""
    tree = ast.parse(source)
    scope = _Scope(tree, module, is_package)
    found = []  # type: list[tuple[int, str]]
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in TYPE_CHECKS
                and len(node.args) == 2):
            if any(scope.resolve_type(elt) for elt in _elements(node.args[1])):
                found.append((node.lineno, ast.get_source_segment(source, node) or ''))
        elif isinstance(node, ast.Compare):
            operands = [node.left, *node.comparators]
            for left, op, right in zip(operands, node.ops, operands[1:]):
                if isinstance(op, (ast.Eq, ast.NotEq)):
                    hit = scope.resolve(left) or scope.resolve(right)
                elif isinstance(op, (ast.In, ast.NotIn)):
                    hit = scope.resolve(left) or any(scope.resolve(elt) for elt in _elements(right))
                elif isinstance(op, (ast.Is, ast.IsNot)):
                    hit = any(_Scope._is_type_of(a) and scope.resolve_type(b)
                              for a, b in ((left, right), (right, left)))
                else:
                    hit = False
                if hit:
                    found.append((node.lineno, ast.get_source_segment(source, node) or ''))
                    break
    return found


class SentinelSetTests(unittest.TestCase):
    """The scan knows every sentinel :mod:`pcapkit.corekit.sentinels` defines."""

    def test_each_object_is_its_types_instance_at_module_level(self) -> 'None':
        tree = ast.parse(SENTINELS.read_text(encoding='utf-8'))
        bound = {}  # type: dict[str, str]
        for node in tree.body:
            if (isinstance(node, ast.Assign) and isinstance(node.value, ast.Call)
                    and isinstance(node.value.func, ast.Name)):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        bound[target.id] = node.value.func.id
        self.assertTrue(TYPE_OBJECT)
        self.assertEqual({obj: bound.get(obj) for obj in OBJECTS},
                         {obj: kind for kind, obj in TYPE_OBJECT.items()})

    def test_every_class_built_into_a_module_level_object_is_known(self) -> 'None':
        """A class some module-level ``X = Cls()`` instantiates, deriving from ``Sentinel``, sets ``_name``."""
        tree = ast.parse(SENTINELS.read_text(encoding='utf-8'))
        derived = {node.name for node in tree.body if isinstance(node, ast.ClassDef)
                   and any(isinstance(base, ast.Name) and base.id == 'Sentinel' for base in node.bases)}
        built = {node.value.func.id for node in tree.body
                 if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call)
                 and isinstance(node.value.func, ast.Name)}
        self.assertTrue(derived & built)
        self.assertLessEqual(derived & built, TYPES)


class IdentityMatchTests(unittest.TestCase):
    """No module under :file:`pcapkit/` matches a sentinel but by ``is``."""

    def test_pcapkit_matches_every_sentinel_by_identity(self) -> 'None':
        found = []  # type: list[str]
        for path in sorted((ROOT / 'pcapkit').rglob('*.py')):
            rel = path.relative_to(ROOT)
            parts = rel.with_suffix('').parts
            is_package = parts[-1] == '__init__'
            module = '.'.join(parts[:-1] if is_package else parts)
            found.extend(f'{rel.as_posix()}:{line}: {text}'
                         for line, text in violations(path.read_text(encoding='utf-8'), module, is_package))
        self.assertEqual(found, [], 'match a sentinel by ``is`` or ``is not``, with a ``cast`` after '
                                    'the guard where mypy needs it (sentinel-convention.rst, '
                                    '"Matching a Sentinel")')


class ScanTests(unittest.TestCase):
    """The scan flags each non-identity spelling and leaves the allowed ones."""

    def test_flagged_spellings(self) -> 'None':
        source = textwrap.dedent('''\
            import pcapkit.corekit.sentinels
            import pcapkit.corekit.sentinels as whole
            from pcapkit.corekit import sentinels
            from pcapkit.corekit.sentinels import NO_VALUE, NULL, NoValueType
            from pcapkit.corekit.sentinels import NullType as Null
            isinstance(x, NoValueType)
            isinstance(x, (int, Null))
            issubclass(t, sentinels.NoDefaultType)
            type(x) is NoValueType
            x.__class__ is not whole.AbsentType
            x == NULL
            NO_VALUE != x
            x in (None, NULL)
            NULL not in values
            x == pcapkit.corekit.sentinels.MISSING
            isinstance(x, type(NO_VALUE))
            def f():
                from pcapkit.corekit.sentinels import NO_DEFAULT
                return x == NO_DEFAULT
        ''')
        self.assertEqual(sorted(line for line, _ in violations(source, 'pcapkit.example')),
                         [6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 19])

    def test_relative_imports_are_followed(self) -> 'None':
        sibling = 'from .sentinels import NoValueType\nisinstance(x, NoValueType)\n'
        nested = 'from ..sentinels import NULL\nx == NULL\n'
        package = 'from . import sentinels\nx == sentinels.NULL\n'
        self.assertEqual(len(violations(sibling, 'pcapkit.corekit.example')), 1)
        self.assertEqual(len(violations(nested, 'pcapkit.corekit.fields.example')), 1)
        self.assertEqual(len(violations(package, 'pcapkit.corekit', is_package=True)), 1)

    def test_allowed_spellings(self) -> 'None':
        source = textwrap.dedent('''\
            from pcapkit.corekit.sentinels import NO_VALUE, NULL, Sentinel, SentinelMeta
            x is NO_VALUE
            x is not NULL
            if not x:
                pass
            isinstance(x, Sentinel)
            isinstance(base, SentinelMeta)
            not isinstance(length, int)
            type(x) is int
        ''')
        self.assertEqual(violations(source, 'pcapkit.example'), [])

    def test_the_defining_module_is_scanned_by_its_own_names(self) -> 'None':
        source = 'class NoValueType: ...\nisinstance(x, NoValueType)\n'
        self.assertEqual(len(violations(source, MODULE)), 1)
        self.assertEqual(violations(source, 'pcapkit.example'), [])


if __name__ == '__main__':
    unittest.main()
