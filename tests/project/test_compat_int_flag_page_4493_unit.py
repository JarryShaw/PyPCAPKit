# -*- coding: utf-8 -*-
"""#4493: ``compat.rst`` lists the ``IntFlag`` port's differences as its docstring does.

The page is :file:`docs/source/pcapkit/utilities/compat.rst`. The port is aenum's
``IntFlag`` on 3.10, and both texts list ways it differs from 3.11's, not
necessarily every one. The docstring is read from the source, as on 3.11+
``compat`` binds the standard library's class instead.

"""

from __future__ import annotations

import ast
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
COMPAT = ROOT / 'pcapkit' / 'utilities' / 'compat.py'
PAGE = ROOT / 'docs' / 'source' / 'pcapkit' / 'utilities' / 'compat.rst'


def listed(text: str) -> str:
    """The bullets before the ``versionadded`` directive, as one line of words."""
    lines = [line.strip() for line in text.splitlines()]
    start = next(index for index, line in enumerate(lines) if line.startswith('* '))
    return ' '.join(' '.join(lines[start:lines.index('.. versionadded:: 1.13.0')]).split())


class IntFlagPageTests(unittest.TestCase):

    def test_page_lists_the_docstrings_differences(self) -> None:
        """Word for word, whatever the wrapping."""
        [port] = [node for node in ast.walk(ast.parse(COMPAT.read_text(encoding='utf-8')))
                  if isinstance(node, ast.ClassDef) and node.name == 'IntFlag']
        docstring = ast.get_docstring(port)
        page = PAGE.read_text(encoding='utf-8')
        entry = page[page.index('.. class:: IntFlag'):]
        entry = entry[:entry.index('\n.. ', 1)]
        self.assertIsNotNone(docstring)
        self.assertEqual(listed(entry), listed(docstring or ''))


if __name__ == '__main__':
    unittest.main()
