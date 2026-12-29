# -*- coding: utf-8 -*-
"""A guarded import strands no name its source binds at runtime (#4328).

The documentation build runs each module's ``if TYPE_CHECKING:`` block one
statement at a time. A guarded ``from`` import of a name its source binds only
under its own ``TYPE_CHECKING`` block raises :exc:`ImportError` there, and
``sphinx-autodoc-typehints`` then binds the guard-only names from the source's
guard but none of the runtime names after them, so an annotation using one fails
to resolve. So no guarded import names a runtime name after a guard-only one, and
none names a guard-only name of :data:`SOURCES`.

Unit tier: it reads source text and imports no module of the package.

"""
from __future__ import annotations

import ast
import pathlib
import tempfile
import unittest
from typing import TYPE_CHECKING

from tests._tiers import ROOT

if TYPE_CHECKING:
    from typing import Iterator, Optional

#: Test tier (#1958): checks the AST of the package's sources, the same text on every
#: leg.
__tier__ = 'LATEST'

#: Modules whose guard-only names are refused outright, as the protocols import
#: them throughout.
SOURCES = 'pcapkit.utilities'


def _is_guard(test: 'ast.expr') -> bool:
    """Whether an ``if`` test is ``TYPE_CHECKING``, bare or as ``typing.TYPE_CHECKING``."""
    if isinstance(test, ast.Name):
        return test.id == 'TYPE_CHECKING'
    return isinstance(test, ast.Attribute) and test.attr == 'TYPE_CHECKING'


def module_statements(body: 'list[ast.stmt]',
                      guarded: bool = False) -> 'Iterator[tuple[ast.stmt, bool]]':
    """Yield each module-level statement, and whether only a type checker runs it.

    ``if`` and ``try`` bodies are module level too; an ``else`` of a guard runs.
    """
    for statement in body:
        if isinstance(statement, ast.If):
            yield from module_statements(statement.body, guarded or _is_guard(statement.test))
            yield from module_statements(statement.orelse, guarded)
        elif isinstance(statement, ast.Try) or type(statement).__name__ == 'TryStar':
            for block in (statement.body, statement.orelse, statement.finalbody):  # type: ignore[attr-defined]
                yield from module_statements(block, guarded)
            for handler in statement.handlers:  # type: ignore[attr-defined]
                yield from module_statements(handler.body, guarded)
        else:
            yield statement, guarded


def bound_names(statement: 'ast.stmt') -> 'Iterator[str]':
    """The names ``statement`` binds in its module's namespace."""
    if isinstance(statement, (ast.Import, ast.ImportFrom)):
        for alias in statement.names:
            yield alias.asname or alias.name.split('.')[0]
    elif isinstance(statement, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
        yield statement.name
    elif isinstance(statement, ast.AnnAssign):
        if statement.value is not None and isinstance(statement.target, ast.Name):
            yield statement.target.id
    else:
        for node in ast.walk(statement):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                yield node.id


def _module_path(root: 'pathlib.Path', module: str) -> 'pathlib.Path | None':
    """The source file of ``module``, under ``root``, if it has one."""
    path = root.joinpath(*module.split('.'))
    for candidate in (path.with_suffix('.py'), path / '__init__.py'):
        if candidate.is_file():
            return candidate
    return None


def guarded_imports(root: 'pathlib.Path', package: str) \
        -> 'Iterator[tuple[str, str, list[tuple[str, Optional[bool]]]]]':
    """Every guarded ``from`` import in ``package`` of one of its own modules.

    A source with a module ``__getattr__`` is skipped, as it may bind any name at
    runtime.

    Args:
        root: Directory holding ``package``.
        package: Top-level package whose modules are read.

    Yields:
        ``path:line``, the source module, and each imported name with whether the
        source binds it only under its own ``TYPE_CHECKING`` block (:data:`True`),
        at runtime or as a submodule (:data:`False`), or not at all (:data:`None`).

    """
    scopes = {}  # type: dict[pathlib.Path, tuple[set[str], set[str]]]

    def scope(path: 'pathlib.Path') -> 'tuple[set[str], set[str]]':
        if path not in scopes:
            runtime, guard = set(), set()  # type: set[str], set[str]
            tree = ast.parse(path.read_text(encoding='utf-8'), str(path))
            for statement, guarded in module_statements(tree.body):
                (guard if guarded else runtime).update(bound_names(statement))
            scopes[path] = runtime, guard
        return scopes[path]

    for path in sorted((root / package).rglob('*.py')):
        tree = ast.parse(path.read_text(encoding='utf-8'), str(path))
        parts = list(path.relative_to(root).with_suffix('').parts)
        if parts[-1] == '__init__':
            parts.pop()
        for statement, guarded in module_statements(tree.body):
            if not guarded or not isinstance(statement, ast.ImportFrom):
                continue
            if statement.level:
                base = parts[:len(parts) - statement.level + (path.name == '__init__.py')]
                module = '.'.join(base + ([statement.module] if statement.module else []))
            else:
                module = statement.module or ''
            if module.partition('.')[0] != package:
                continue
            source = _module_path(root, module)
            if source is None:
                continue
            runtime, guard = scope(source)
            if '__getattr__' in runtime:
                continue
            names = []  # type: list[tuple[str, Optional[bool]]]
            for alias in statement.names:
                if alias.name in runtime or _module_path(root, f'{module}.{alias.name}'):
                    names.append((alias.name, False))
                else:
                    names.append((alias.name, True if alias.name in guard else None))
            yield f'{path.relative_to(root)}:{statement.lineno}', module, names


def guard_only_imports(root: 'pathlib.Path', package: str, sources: str) -> 'list[str]':
    """Every guarded ``from`` import in ``package`` of a guard-only name of ``sources``.

    Args:
        root: Directory holding ``package``.
        package: Top-level package whose modules are read.
        sources: The package, or a subpackage of it, whose modules are imported from.

    Returns:
        ``path:line: name from module`` findings, sorted.

    """
    return sorted(f'{where}: {name} from {module}'
                  for where, module, names in guarded_imports(root, package)
                  if module == sources or module.startswith(f'{sources}.')
                  for name, guard_only in names if guard_only)


def stranding_imports(root: 'pathlib.Path', package: str) -> 'list[str]':
    """Every guarded ``from`` import in ``package`` naming a runtime name after a guard-only one.

    Args:
        root: Directory holding ``package``.
        package: Top-level package whose modules are read.

    Returns:
        ``path:line: runtime after guard-only from module`` findings, sorted.

    """
    findings = []
    for where, module, names in guarded_imports(root, package):
        first = next((index for index, (_, guard_only) in enumerate(names) if guard_only), None)
        if first is None:
            continue
        after = [name for name, guard_only in names[first + 1:] if guard_only is False]
        if after:
            findings.append(f'{where}: {", ".join(after)} after {names[first][0]} from {module}')
    return sorted(findings)


class GuardedImportRuntimeNamesTests(unittest.TestCase):
    """Guarded imports from :mod:`pcapkit` name what their source binds at runtime."""

    def test_no_guarded_import_names_a_guard_only_name(self) -> None:
        self.assertEqual(guard_only_imports(ROOT, 'pcapkit', SOURCES), [])

    def test_no_guarded_import_strands_a_runtime_name(self) -> None:
        self.assertEqual(stranding_imports(ROOT, 'pcapkit'), [])

    def test_the_check_reads_this_tree(self) -> None:
        conformance = _module_path(ROOT, 'pcapkit.utilities.conformance')
        self.assertIsNotNone(conformance)
        self.assertTrue(str(conformance).startswith(str(ROOT)))
        dhcpv6 = ROOT / 'pcapkit' / 'protocols' / 'application' / 'dhcpv6' / 'protocol.py'
        guarded = [statement.module for statement, flag in module_statements(
            ast.parse(dhcpv6.read_text(encoding='utf-8')).body)
            if flag and isinstance(statement, ast.ImportFrom)]
        self.assertIn('pcapkit.utilities.conformance', guarded)

    def test_the_check_finds_a_planted_defect(self) -> None:
        files = {
            '__init__.py': ('from typing import TYPE_CHECKING\n'
                            'if TYPE_CHECKING:\n'
                            '    Pkg = int\n'),
            'source.py': ('from typing import TYPE_CHECKING\n'
                          'if TYPE_CHECKING:\n'
                          '    Only = int\n'
                          '    Both = int\n'
                          'else:\n'
                          '    Else = int\n'
                          'Both = Runtime = int\n'),
            'user.py': ('from typing import TYPE_CHECKING\n'
                        'if TYPE_CHECKING:\n'
                        '    from planted.source import Only, Runtime\n'
                        '    from .source import Both, Else, Only as Alias\n'
                        '    from planted.source import Runtime, Only\n'
                        '    from planted import Pkg, source\n'
                        'from planted.source import Runtime\n'),
        }
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / 'planted').mkdir()
            for name, text in files.items():
                (root / 'planted' / name).write_text(text, encoding='utf-8')
            found = guard_only_imports(root, 'planted', 'planted')
            stranded = stranding_imports(root, 'planted')
        prefix = str(pathlib.Path('planted', 'user.py'))
        self.assertEqual(found, [f'{prefix}:3: Only from planted.source',
                                 f'{prefix}:4: Only from planted.source',
                                 f'{prefix}:5: Only from planted.source',
                                 f'{prefix}:6: Pkg from planted'])
        self.assertEqual(stranded, [f'{prefix}:3: Runtime after Only from planted.source',
                                    f'{prefix}:6: source after Pkg from planted'])


if __name__ == '__main__':
    unittest.main()
