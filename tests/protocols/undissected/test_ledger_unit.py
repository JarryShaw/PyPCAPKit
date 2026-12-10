# -*- coding: utf-8 -*-
"""The modules of :mod:`tests.protocols.undissected` against the tree (#3008).

Each module of :file:`examples/generators/option_families/` has a codes module, and
each placeholder under :file:`pcapkit/protocols/*/NotImplemented/` a stub module, named
after it and holding one ledger. So an item adding either is asked for its module, and
one deleting either deletes its module too.

"""
from __future__ import annotations

import importlib
import pathlib
import unittest
from typing import TYPE_CHECKING

from tests._support import reimport_once_per_class
from tests._tiers import ROOT
from tests.protocols.undissected import _ledger

if TYPE_CHECKING:
    from typing import Type

#: Test tier (#1958): a pin on every ledger module of this package matching the tree.
__tier__ = 'LATEST'

#: This package, on disk.
HERE = pathlib.Path(__file__).resolve().parent


def ledgers(kind: 'str', base: 'Type[unittest.TestCase]') -> 'dict[str, list[Type[unittest.TestCase]]]':
    """Per module of subpackage ``kind``, by what it is named after, the subclasses of ``base`` it defines."""
    found = {}  # type: dict[str, list[Type[unittest.TestCase]]]
    for path in sorted((HERE / kind).glob('test_*_unit.py')):
        module = importlib.import_module(f'{__package__}.{kind}.{path.stem}')
        found[path.stem[len('test_'):-len('_unit')]] = [
            value for value in vars(module).values()
            if isinstance(value, type) and issubclass(value, base) and value.__module__ == module.__name__
        ]
    return found


def module_path(kind: 'str', stem: 'str') -> 'str':
    """The module of subpackage ``kind`` named after ``stem``, relative to the repository root."""
    return (HERE / kind / f'test_{stem}_unit.py').relative_to(ROOT).as_posix()


class LedgerModulesTests(unittest.TestCase):
    """The codes and stub modules, one per family module and per placeholder."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_each_module_holds_one_ledger(self) -> None:
        """Each module defines exactly one ledger, of its subpackage's kind."""
        for kind, base in (('codes', _ledger.CodesLedger), ('stubs', _ledger.StubLedger)):
            for stem, classes in ledgers(kind, base).items():
                with self.subTest(module=module_path(kind, stem)):
                    self.assertEqual(len(classes), 1, f'{module_path(kind, stem)}: define one '
                                                      f'{base.__name__} subclass')

    def test_each_placeholder_has_its_stub_module(self) -> None:
        """Each placeholder has the stub module named after it, and each stub module a placeholder."""
        stubs = {path.relative_to(ROOT).as_posix()
                 for path in ROOT.glob('pcapkit/protocols/*/NotImplemented/*.py') if path.name != '__init__.py'}
        pinned = {}  # type: dict[str, str]
        for stem, classes in ledgers('stubs', _ledger.StubLedger).items():
            for cls in classes:
                pinned[cls.STUB] = stem
                self.assertEqual(stem, pathlib.PurePosixPath(cls.STUB).stem,
                                 f'{module_path("stubs", stem)}: name the module after {cls.STUB}')
        missing, gone = sorted(stubs - set(pinned)), sorted(set(pinned) - stubs)
        self.assertEqual(missing, [], 'add ' + ', '.join(module_path('stubs', pathlib.PurePosixPath(stub).stem)
                                                         for stub in missing) + ', pinning what each stub reaches')
        self.assertEqual(gone, [], 'these stubs are gone, so delete '
                                   + ', '.join(module_path('stubs', pinned[stub]) for stub in gone) + ' too')

    @unittest.skipUnless(_ledger.HAS_RUNTIME, 'runtime dependencies not installed')
    def test_each_family_module_has_its_codes_module(self) -> None:
        """Each family module has the codes module named after it, and each codes module a registry."""
        stems = set(_ledger.generator(self, 'options').FAMILY_MODULES)
        owned = {}  # type: dict[str, str]
        for stem, classes in ledgers('codes', _ledger.CodesLedger).items():
            for cls in classes:
                if cls.FAMILY_MODULE is None:
                    # A registry no family module owns: the module says where it is.
                    for hook in ('families', 'registry'):
                        self.assertIsNot(getattr(cls, hook), getattr(_ledger.CodesLedger, hook),
                                         f'{module_path("codes", stem)}: with no FAMILY_MODULE, '
                                         f'override {hook}()')
                    continue
                owned[cls.FAMILY_MODULE] = stem
                self.assertEqual(stem, cls.FAMILY_MODULE,
                                 f'{module_path("codes", stem)}: name the module after its FAMILY_MODULE')
        missing, gone = sorted(stems - set(owned)), sorted(set(owned) - stems)
        self.assertEqual(missing, [], 'add ' + ', '.join(module_path('codes', stem) for stem in missing)
                         + ', pinning the codes of the family module each is named after')
        self.assertEqual(gone, [], 'these family modules are gone, so delete '
                                   + ', '.join(module_path('codes', owned[stem]) for stem in gone) + ' too')
