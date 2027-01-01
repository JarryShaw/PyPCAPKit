# -*- coding: utf-8 -*-
"""#4253: the helper modules' unbounded reader caches are emptied as a worker leaves a test module.

Kept, they hold every tree :mod:`tests._dependency_gates` and :mod:`tests._tiers`
parsed, and each later :func:`gc.collect` walks it, so a test on the same worker
collecting before it times a parse, as
:file:`tests/protocols/test_frame_layer_limit_1610_unit.py` does, waits on that
walk.

"""
from __future__ import annotations

import ast
import contextlib
import pathlib
import types
import unittest
from typing import TYPE_CHECKING, cast
from unittest import mock

from tests import _dependency_gates, _tiers, conftest

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): reads the repository's text and drives a conftest hook,
#: the same on every interpreter, on ``latest`` alone (#3547).
__tier__ = 'LATEST'

#: The decorators that give a function a cache, and the ``maxsize`` each gives by default.
CACHES = {'functools.lru_cache': 128, 'lru_cache': 128, 'functools.cache': None, 'cache': None}

#: The modules whose caches the conftest hook drops.
MODULES = (_dependency_gates, _tiers)


def dotted(node: 'ast.expr') -> 'str':
    """``name`` or ``module.name`` for a decorator spelled that way, else an empty string."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return f'{node.value.id}.{node.attr}'
    return ''


def cached_sizes(module: 'types.ModuleType') -> 'dict[str, Optional[int]]':
    """Each function ``module`` caches, with its ``maxsize``, from its text."""
    tree = ast.parse(pathlib.Path(cast('str', module.__file__)).read_text(encoding='utf-8'))
    sizes = {}  # type: dict[str, Optional[int]]
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for decorator in node.decorator_list:
                name = dotted(decorator.func if isinstance(decorator, ast.Call) else decorator)
                if name not in CACHES:
                    continue
                size = CACHES[name]
                if isinstance(decorator, ast.Call):
                    given = [keyword.value for keyword in decorator.keywords
                             if keyword.arg == 'maxsize']
                    given += decorator.args[:1]
                    if given:
                        assert isinstance(given[0], ast.Constant), ast.dump(given[0])
                        value = given[0].value
                        assert value is None or isinstance(value, int), value
                        size = value
                sizes[node.name] = size
    return sizes


def fill() -> 'list[tuple[types.ModuleType, str]]':
    """Fill the readers cheap to call, and name them."""
    tree = _dependency_gates._tree('import os\nx = os.sep\n')
    _dependency_gates.declared_requirements()
    _dependency_gates._walked(tree)
    _dependency_gates._bindings_of(tree)
    _dependency_gates._imported(tree)
    _tiers._parse_module(pathlib.Path(__file__))
    _tiers.sample_path_calls(__file__)
    _tiers._git_state()
    return [(_dependency_gates, name) for name in
            ('declared_requirements', '_tree', '_walked', '_bindings_of', '_imported')] + \
        [(_tiers, name) for name in ('_parse_module', 'sample_path_calls', '_git_state')]


def item(path: 'str') -> 'types.SimpleNamespace':
    """A stand-in test item in the module at ``path``."""
    return types.SimpleNamespace(path=pathlib.Path(path))


class ClearReaderCachesTests(unittest.TestCase):

    def setUp(self) -> None:
        self.sizes = {module.__name__: cached_sizes(module) for module in MODULES}
        for module, name in fill():
            self.assertGreater(getattr(module, name).cache_info().currsize, 0, name)
        self.clears = {}  # type: dict[tuple[str, str], mock.MagicMock]
        with contextlib.ExitStack() as stack:
            for module in MODULES:
                self.assertTrue(self.sizes[module.__name__], module.__name__)
                for name, size in self.sizes[module.__name__].items():
                    reader = getattr(module, name)
                    self.assertEqual(reader.cache_info().maxsize, size, name)
                    self.clears[module.__name__, name] = stack.enter_context(
                        mock.patch.object(reader, 'cache_clear', wraps=reader.cache_clear))
                _tiers.clear_reader_caches(module)

    def selected(self, unbounded: 'bool') -> 'list[tuple[types.ModuleType, str]]':
        return [(module, name) for module in MODULES
                for name, size in self.sizes[module.__name__].items()
                if (size is None or size > 1) is unbounded]

    def test_it_empties_every_unbounded_cache(self) -> None:
        for module in MODULES:
            self.assertIn(module, [found for found, _ in self.selected(True)])
        for module, name in self.selected(True):
            with self.subTest(f'{module.__name__}.{name}'):
                self.clears[module.__name__, name].assert_called_once_with()
                self.assertEqual(getattr(module, name).cache_info().currsize, 0)

    def test_it_keeps_every_summary(self) -> None:
        summaries = self.selected(False)
        self.assertIn((_dependency_gates, '_suite_readings'), summaries)
        self.assertIn((_tiers, '_git_state'), summaries)
        for module, name in summaries:
            with self.subTest(f'{module.__name__}.{name}'):
                self.clears[module.__name__, name].assert_not_called()
        self.assertEqual(_dependency_gates.declared_requirements.cache_info().currsize, 1)
        self.assertEqual(_tiers._git_state.cache_info().currsize, 1)


class ModuleBoundaryTests(unittest.TestCase):

    def setUp(self) -> None:
        fill()
        for module in MODULES:
            self.addCleanup(_tiers.clear_reader_caches, module)

    def run_hook(self, finished: 'types.SimpleNamespace', following: 'object') -> None:
        with mock.patch.object(conftest, '_collect_periodically'):
            hook = conftest.pytest_runtest_protocol(item=cast('Any', finished),
                                                    nextitem=cast('Any', following))
            next(hook)
            with self.assertRaises(StopIteration):
                next(hook)

    def filled(self) -> 'tuple[int, int]':
        return (_dependency_gates._tree.cache_info().currsize,
                _tiers._parse_module.cache_info().currsize)

    def test_leaving_a_module_empties_the_caches(self) -> None:
        self.run_hook(item('tests/project/test_a.py'), item('tests/project/test_b.py'))
        self.assertEqual(self.filled(), (0, 0))

    def test_the_last_test_empties_the_caches(self) -> None:
        self.run_hook(item('tests/project/test_a.py'), None)
        self.assertEqual(self.filled(), (0, 0))

    def test_staying_in_a_module_keeps_the_caches(self) -> None:
        self.run_hook(item('tests/project/test_a.py'), item('tests/project/test_a.py'))
        self.assertTrue(all(self.filled()), self.filled())


if __name__ == '__main__':
    unittest.main()
