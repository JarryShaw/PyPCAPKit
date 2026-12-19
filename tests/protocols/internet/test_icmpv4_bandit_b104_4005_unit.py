# -*- coding: utf-8 -*-
"""bandit's B104 on the ICMPv4 module's ``'0.0.0.0'`` defaults, each marked false. C.f. #4005.

B104 takes any ``'0.0.0.0'`` literal for a bind to all interfaces. In the ICMPv4 module
each is the default of a builder's address field, the Redirect gateway and the Address
Mask, so each line carries ``# nosec B104`` under a ``# NOTE:`` citing #4005, as #3610
marked asyncio's ``get_extra_info``. Only this module is read.

"""
from __future__ import annotations

import ast
import io
import pathlib
import tokenize
import unittest
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Dict, Tuple

#: Test tier (#1958): one module's text, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: The module bandit flags.
PATH = pathlib.Path(__file__).resolve().parents[3] / 'pcapkit' / 'protocols' / 'internet' / 'icmpv4' / 'protocol.py'

#: The builder and keyword each flagged literal defaults, as each ``# NOTE:`` says.
DEFAULTS = [('_make_data_type_address_mask', 'mask'), ('_make_data_type_redirect', 'gateway')]


def literals(source: 'str') -> 'Dict[int, Tuple[str, str]]':
    """The line of each literal B104 flags, mapped to the builder and keyword it defaults."""
    tree = ast.parse(source)
    owners = {}  # type: Dict[int, Tuple[str, str]]
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for arg, default in zip(node.args.kwonlyargs, node.args.kw_defaults):
                if default is not None:
                    owners[id(default)] = (node.name, arg.arg)
    return {node.lineno: owners.get(id(node), ('', '')) for node in ast.walk(tree)
            if isinstance(node, ast.Constant) and node.value == '0.0.0.0'}


class BanditB104MarkerTests(unittest.TestCase):
    """Each ``'0.0.0.0'`` in the ICMPv4 module is a builder default marked for B104."""

    @classmethod
    def setUpClass(cls) -> 'None':
        source = PATH.read_text(encoding='utf-8')
        cls.lines = source.splitlines()
        cls.sites = literals(source)
        cls.comments = {token.start[0]: token.string
                        for token in tokenize.generate_tokens(io.StringIO(source).readline)
                        if token.type == tokenize.COMMENT}

    def test_each_default_carries_nosec_b104(self) -> 'None':
        """B104 is skipped on each flagged line, and each flagged literal is a builder default."""
        self.assertEqual(sorted(self.sites.values()), DEFAULTS)
        for line, site in sorted(self.sites.items()):
            with self.subTest(line=line, site=site):
                self.assertIn('# nosec B104', self.comments.get(line, ''))

    def test_each_marker_sits_under_a_note_citing_4005(self) -> 'None':
        """The comment block directly above each flagged line is a ``# NOTE:`` citing B104 and #4005."""
        for line, site in sorted(self.sites.items()):
            block = []
            index = line - 2
            while index >= 0 and self.lines[index].lstrip().startswith('#'):
                block.insert(0, self.lines[index].strip())
                index -= 1
            with self.subTest(line=line, site=site):
                self.assertTrue(block and block[0].startswith('# NOTE:'), block)
                self.assertIn('B104', ' '.join(block))
                self.assertIn('(#4005)', ' '.join(block))


if __name__ == '__main__':
    unittest.main()
