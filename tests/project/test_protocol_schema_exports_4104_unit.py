# -*- coding: utf-8 -*-
"""Each protocol's ``schema`` and ``data`` module exports every public class it defines (:issue:`4104`).

The modules are those of a protocol's own package (:ref:`protocol-family-grouping`), so
:mod:`pcapkit.protocols.schema` and :mod:`pcapkit.protocols.data`, the framework's
bases, are not swept. A class counts as defined by a module when the module binds it
under its own name and is its ``__module__``, so an imported class or an alias does not.

"""

from __future__ import annotations

import importlib
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
PROTOCOLS = ROOT / 'pcapkit' / 'protocols'


def _modules() -> 'list[str]':
    """Every ``schema`` and ``data`` module of a protocol's package, by dotted name."""
    return sorted(
        '.'.join(path.relative_to(ROOT).with_suffix('').parts)
        for path in PROTOCOLS.glob('*/**/*.py') if path.name in ('schema.py', 'data.py')
    )


def _exports(name: 'str') -> 'tuple[list[str], list[str]]':
    """The module's ``__all__``, and the public classes it defines, in definition order."""
    module = importlib.import_module(name)
    defined = [
        attribute for attribute, value in vars(module).items()
        if isinstance(value, type) and not attribute.startswith('_')
        and value.__module__ == name and value.__qualname__ == attribute
    ]
    return list(getattr(module, '__all__', ())), defined


class ProtocolSchemaExportsTests(unittest.TestCase):
    """``__all__`` names each public class, and only real, public names, once."""

    maxDiff = None

    def test_modules_are_found(self) -> 'None':
        """The sweep reaches the modules :issue:`4104` found short."""
        for name in ('pcapkit.protocols.internet.icmpv6.schema', 'pcapkit.protocols.internet.igmpv3.schema',
                     'pcapkit.protocols.misc.pcapng.schema', 'pcapkit.protocols.transport.sctp.schema'):
            with self.subTest(module=name):
                self.assertIn(name, _modules())

    def test_every_public_class_is_exported(self) -> 'None':
        """``import *`` offers every public class the module defines."""
        missing = {}
        for name in _modules():
            declared, defined = _exports(name)
            unlisted = [cls for cls in defined if cls not in declared]
            if unlisted:
                missing[name] = unlisted
        self.assertEqual(missing, {}, 'add each class to its module\'s __all__')

    def test_all_names_only_public_bound_names(self) -> 'None':
        """No entry is private or names something the module does not bind."""
        wrong = {}
        for name in _modules():
            module = importlib.import_module(name)
            entries = [entry for entry in getattr(module, '__all__', ())
                       if entry.startswith('_') or not hasattr(module, entry)]
            if entries:
                wrong[name] = entries
        self.assertEqual(wrong, {})

    def test_all_has_no_duplicates(self) -> 'None':
        """No entry is listed twice."""
        repeated = {}
        for name in _modules():
            declared, _ = _exports(name)
            twice = sorted({entry for entry in declared if declared.count(entry) > 1})
            if twice:
                repeated[name] = twice
        self.assertEqual(repeated, {})


if __name__ == '__main__':
    unittest.main()
