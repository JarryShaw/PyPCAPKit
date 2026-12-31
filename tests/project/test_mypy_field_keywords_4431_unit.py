# -*- coding: utf-8 -*-
"""The mypy plugin in :file:`typings/mypy_field_keywords.py` names what it claims to (#4431).

``FieldMeta.__call__`` takes ``on_cut``, ``sized_by`` and ``rule``, and pops
``refused``, before a field's own ``__init__`` runs, and mypy checks a call against
that ``__init__`` alone. :file:`mypy.ini` loads the plugin, which adds the keywords to
each field class's signature. These cases pin, from source and without running
mypy, that its keyword list is the metaclass's, that the classes it keys on exist,
and that :file:`mypy.ini` loads it.

This module reads source and imports neither mypy nor :mod:`pcapkit`.

"""

from __future__ import annotations

import ast
import configparser
import unittest

from tests._tiers import ROOT

#: Test tier (#1958): reads the repository's text, the same on every interpreter.
__tier__ = 'LATEST'

PLUGIN = ROOT / 'typings' / 'mypy_field_keywords.py'
MYPY_INI = ROOT / 'mypy.ini'


def plugin_constants() -> 'dict[str, object]':
    """Return the plugin's module-level constants, read from its source."""
    tree = ast.parse(PLUGIN.read_text(encoding='utf-8'))
    return {node.targets[0].id: ast.literal_eval(node.value) for node in tree.body
            if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)}


def class_def(qualname: 'str') -> 'ast.ClassDef':
    """Return the class a dotted ``pcapkit`` name gives, read from its module's source."""
    module, _, name = qualname.rpartition('.')
    tree = ast.parse((ROOT / f"{module.replace('.', '/')}.py").read_text(encoding='utf-8'))
    return next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == name)


class PluginTests(unittest.TestCase):
    """What the plugin keys on, what it adds, and that mypy loads it."""

    def setUp(self) -> None:
        # A source distribution ships neither mypy.ini nor typings/, so is not a tree
        # to check. A checkout always has mypy.ini, so a missing plugin still fails.
        if not MYPY_INI.is_file():
            self.skipTest(f'{MYPY_INI} is not present, e.g. in a source distribution')

    def test_it_keys_on_the_field_base_and_its_metaclass(self) -> None:
        consts = plugin_constants()
        base, meta = class_def(str(consts['BASE'])), class_def(str(consts['META']))
        self.assertEqual(str(consts['BASE']).rpartition('.')[0], str(consts['META']).rpartition('.')[0])
        self.assertEqual([(kw.arg, getattr(kw.value, 'id', None)) for kw in base.keywords],
                         [('metaclass', meta.name)])
        kept = [node.target.id for node in base.body
                if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name)]
        self.assertIn(consts['REFUSED'], kept)

    def test_its_keywords_are_those_the_metaclass_reads(self) -> None:
        """``KEYWORDS`` are ``__call__``'s keyword-only parameters, and ``POPPED`` the one it pops."""
        consts = plugin_constants()
        meta = class_def(str(consts['META']))
        call = next(node for node in meta.body if isinstance(node, ast.FunctionDef) and node.name == '__call__')
        self.assertEqual(consts['KEYWORDS'], tuple(arg.arg for arg in call.args.kwonlyargs))
        popped = [node.args[0].value for node in ast.walk(call)
                  if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'pop'
                  and getattr(node.func.value, 'id', None) == getattr(call.args.kwarg, 'arg', None)
                  and node.args and isinstance(node.args[0], ast.Constant)]
        self.assertEqual(popped, [consts['POPPED']])

    def test_mypy_ini_loads_it(self) -> None:
        """By a path relative to :file:`mypy.ini`: ``plugins`` expands no ``$MYPY_CONFIG_FILE_DIR``."""
        config = configparser.ConfigParser(interpolation=None)
        config.read(MYPY_INI, encoding='utf-8')
        self.assertEqual(config['mypy']['plugins'], PLUGIN.relative_to(ROOT).as_posix())
        self.assertTrue(PLUGIN.is_file())


if __name__ == '__main__':
    unittest.main()
