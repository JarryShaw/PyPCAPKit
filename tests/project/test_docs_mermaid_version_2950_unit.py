# -*- coding: utf-8 -*-
"""Pins the Mermaid release :file:`docs/source/conf.py` renders the diagrams with (#2950).

The diagrams' labels escape an underscore that would open or close emphasis as
``\\_``, which Mermaid 11.12 renders as ``_`` and Mermaid 11.13 onwards renders as
written. ``sphinxcontrib-mermaid`` loads its own default release unless
``mermaid_version`` names one, so a plugin upgrade could otherwise put a backslash
into every such label.

"""

from __future__ import annotations

import re
import unittest

from tests.project.test_docs_ambiguous_xrefs_1775_unit import CONF
from tests.project.test_docs_intersphinx_timeout_3388_unit import assigned

#: Test tier (#1958): reads the repository's text.
__tier__ = 'LATEST'

DOCS = CONF.parent
#: The first Mermaid release that renders a label's ``\_`` as written.
LITERAL_ESCAPES = (11, 13)


def escaped_labels() -> 'list[str]':
    """Every ``path:line`` of a Mermaid directive's body under :file:`docs/source` holding ``\\_``."""
    found = []
    for path in sorted(DOCS.rglob('*.rst')):
        inside = False
        for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
            if line.strip() == '.. mermaid::':
                inside = True
            elif inside and line.strip() and not line[0].isspace():
                inside = False
            elif inside and '\\_' in line:
                found.append(f'{path.relative_to(DOCS)}:{number}')
    return found


class MermaidVersionTests(unittest.TestCase):

    def test_the_labels_escape_underscores(self) -> None:
        self.assertTrue(escaped_labels(), 'no Mermaid label escapes an underscore, so the pin guards nothing')

    def test_the_release_is_pinned_before_literal_escapes(self) -> None:
        version = assigned('mermaid_version')
        self.assertIsInstance(version, str, 'conf.py sets no mermaid_version, so the plugin picks the release')
        match = re.fullmatch(r'(\d+)\.(\d+)\.\d+', version)
        if match is None:
            self.fail(f'mermaid_version = {version!r} names no single release')
        self.assertLess((int(match[1]), int(match[2])), LITERAL_ESCAPES,
                        f'Mermaid {version} renders the backslash of every escaped label: '
                        f'{escaped_labels()[:5]}')


if __name__ == '__main__':
    unittest.main()
