# -*- coding: utf-8 -*-
"""What the dependency-gate test modules share: the module they write, its readers, and a case (#4415).

:mod:`tests.project.test_dependency_gates_745_a_coverage`, ``_b_scan`` and
``_c_selection`` were one module, cut in three so ``unittest-ordering`` can run
each in a part of its own. This module holds what more than one of them uses,
and is no test module, so neither pytest nor that leg collects it.

Importing it reads every suite-wide summary of the scan, at collection rather
than inside a test, where one test would otherwise pay for the whole scan within
its own ``--timeout`` (#4443). Each summary is kept on disk under a digest of the
tree (:func:`tests._dependency_gates.scan_key`), so a process importing it after
another kept them reads them: on CI, ``project-tests``' ``Prime the
dependency-gate scan`` step keeps them before its pins run. The trees the scan
leaves in the unbounded caches are then dropped, as a worker leaving a test
module drops them (#4253).

"""
from __future__ import annotations

import contextlib
import functools
import pathlib
import tempfile
import unittest
import unittest.mock
from typing import TYPE_CHECKING

from tests import _dependency_gates, _tiers
from tests._support import write_module

if TYPE_CHECKING:
    from typing import Iterator, Optional

_dependency_gates.prime()
for _module in (_dependency_gates, _tiers):
    _tiers.clear_reader_caches(_module)
del _module


#: A module opening with ``header`` that defines ``HAS_X`` as ``condition`` and gates a test on it inline.
GATED = '''
import unittest
{header}


HAS_X = {condition}


class Tests(unittest.TestCase):
    @unittest.skipUnless({condition}, 'skip')
    def test_it(self):
        pass
'''


def readings(case: 'unittest.TestCase', directory: 'pathlib.Path', header: 'str',
             condition: 'str') -> 'tuple[frozenset[str], Optional[frozenset[str]]]':
    """What ``condition`` requires as the flag and as the inline gate of :data:`GATED`; :data:`None` for the
    inline one where it probes nothing and so is no gate."""
    module = write_module(directory, 'test_read_unit.py', GATED.format(header=header, condition=condition))
    flags = _dependency_gates.module_flag_requirements(module)
    inline = _dependency_gates.module_inline_requirements(module)
    case.assertLessEqual(set(inline), {condition})
    return flags['HAS_X'], inline.get(condition)


def doctored_workflow(case: 'unittest.TestCase', old: 'str', new: 'str') -> 'pathlib.Path':
    """A throwaway copy of the unit-test workflow, with ``old`` replaced by ``new``.

    The only honest way to show a guard works is to break the thing it guards
    and watch it fire, and the thing
    :class:`~tests.project.test_dependency_gates_745_a_coverage.DependencyGateFalsifiabilityTests`
    guards is a file no test may edit
    in place -- so the break happens on a copy and
    :func:`~tests._dependency_gates.dependency_gate_gaps` is pointed at that.
    ``old`` has to still be present, or the test would be proving nothing about
    a workflow that has since been rewritten.

    """
    text = _dependency_gates.WORKFLOW.read_text(encoding='utf-8')
    case.assertIn(old, text, f'{old!r} is no longer in the workflow')
    tmpdir = tempfile.TemporaryDirectory(prefix='pcapkit-doctored-workflow-')
    case.addCleanup(tmpdir.cleanup)
    path = pathlib.Path(tmpdir.name) / 'unit-tests.yml'
    path.write_text(text.replace(old, new, 1), encoding='utf-8')
    return path


def doctored_pyproject(case: 'unittest.TestCase', old: 'str', new: 'str') -> 'pathlib.Path':
    """A throwaway copy of :file:`pyproject.toml`, with ``old`` replaced by ``new``.

    :func:`doctored_workflow` for the *other* input, and it needs one thing that
    one does not. :func:`~tests._dependency_gates.dependency_gate_gaps` takes a
    workflow path as an argument, so doctoring a workflow needs no patching at
    all; :file:`pyproject.toml` is reached through the
    :data:`~tests._dependency_gates.PYPROJECT` module constant by two
    :func:`functools.lru_cache`\\ d readers, so a caller has to patch the
    constant *and* clear both caches -- on the way in, or the real reading is
    still cached, and on the way out, or the doctored one leaks into every test
    that runs afterwards. Registering those cleanups here is the point of having
    a helper rather than open-coding it.

    """
    text = _dependency_gates.PYPROJECT.read_text(encoding='utf-8')
    case.assertIn(old, text, f'{old!r} is no longer in pyproject.toml')
    tmpdir = tempfile.TemporaryDirectory(prefix='pcapkit-doctored-pyproject-')
    case.addCleanup(tmpdir.cleanup)
    path = pathlib.Path(tmpdir.name) / 'pyproject.toml'
    path.write_text(text.replace(old, new, 1), encoding='utf-8')

    case.addCleanup(_dependency_gates.extras_providing.cache_clear)
    case.addCleanup(_dependency_gates.declared_requirements.cache_clear)
    _dependency_gates.declared_requirements.cache_clear()
    _dependency_gates.extras_providing.cache_clear()
    return path


@contextlib.contextmanager
def throwaway_suite(root: 'pathlib.Path') -> 'Iterator[None]':
    """Point the scan at the suite under ``root``, every cache of :mod:`tests._dependency_gates` swapped for an empty
    one of its size until the block ends, so a reading there neither sees nor replaces the real suite's scan.

    Clearing the caches on the way in and out instead throws that scan away, the summaries such as
    :func:`~tests._dependency_gates.gated_scopes` among it, and the next test reading the real suite rebuilds it, in
    minutes (#4418).

    """
    with contextlib.ExitStack() as stack:
        stack.enter_context(unittest.mock.patch.object(_tiers, 'ROOT', root))
        stack.enter_context(unittest.mock.patch.object(_tiers, 'TESTS_ROOT', root / 'tests'))
        for name, value in tuple(vars(_dependency_gates).items()):
            if getattr(value, '__module__', None) == _dependency_gates.__name__ and hasattr(value, 'cache_info'):
                empty = functools.lru_cache(maxsize=value.cache_info().maxsize)(value.__wrapped__)
                stack.enter_context(unittest.mock.patch.object(_dependency_gates, name, empty))
        yield


class DependencyGateScanCase(unittest.TestCase):
    """A throwaway directory per test, and a suite written into it, for both halves of
    :class:`~tests.project.test_dependency_gates_745_b_scan.DependencyGateScanTests`."""

    def setUp(self) -> None:
        tmpdir = tempfile.TemporaryDirectory(prefix='pcapkit-dependency-gates-')
        self.addCleanup(tmpdir.cleanup)
        self.tmp_path = pathlib.Path(tmpdir.name)

    def suite_reading(self, files: 'dict[str, str]', body: 'str') -> 'frozenset[str]':
        """What :data:`GATED`'s flag requires in a test module of a throwaway suite holding ``files`` beside it,
        its header ``body``."""
        root = self.tmp_path / f'suite{len(list(self.tmp_path.iterdir()))}'
        (root / 'tests').mkdir(parents=True)
        for name, text in {'__init__.py': '', **files}.items():
            (root / 'tests' / name).parent.mkdir(parents=True, exist_ok=True)
            write_module(root / 'tests', name, text)
        module = write_module(root / 'tests', 'test_read_unit.py', GATED.format(
            header='import sys\nfrom unittest import mock\nfrom importlib.util import find_spec\n' + body
            + "\nN = 'dpkt'\n", condition='find_spec(N) is not None'))
        with throwaway_suite(root):
            return _dependency_gates.module_flag_requirements(module)['HAS_X']
