# -*- coding: utf-8 -*-
"""The protocol family page's layer table links every documented protocol (#3721).

:file:`docs/source/pcapkit/protocols/index.rst` lists each layer's protocols in one
``list-table``, by layer and family, in place of a graph per layer. A documented
protocol is one :file:`test_readme_protocols_3710_unit.py` defines: registered, in a
layer package and ``autoclass``-ed on its page in that layer's toctree. The table
links each of them as a ``:class:`` role, and any other class it links is a base one
of them subclasses: a layer's base, or a second base from another layer.

"""
from __future__ import annotations

import re
import unittest

from tests.project.test_readme_protocols_3710_unit import (HAS_RUNTIME, PROTOCOLS_DOCS, documented, load,
                                                           registered)

#: Test tier (#1958): checks the docs page against the registry, a question about the tree.
__tier__ = 'LATEST'

#: The page holding the table.
PAGE = PROTOCOLS_DOCS / 'index.rst'

#: A class the table links, by its full path.
ROLE = re.compile(r':class:`~?(?P<path>pcapkit\.protocols\.[\w.]+)`')


def table(text: 'str') -> 'str':
    """The page's layer table, from its ``list-table`` directive to the next section."""
    if '\n.. list-table::\n' not in text:
        return ''
    return re.split(r'\n\S[^\n]*\n-{3,}\n', text.split('\n.. list-table::\n', 1)[1], maxsplit=1)[0]


def linked(text: 'str') -> 'set[tuple[str, str]]':
    """Each class a page's layer table links, as ``(module, class name)``."""
    return {tuple(match['path'].rsplit('.', 1)) for match in ROLE.finditer(table(text))}  # type: ignore[misc]


def faults(text: 'str', protocols: 'set[tuple[str, str]]',
           bases: 'set[tuple[str, str]]') -> 'list[str]':
    """Each documented protocol the table misses, and each class it links that is no base of one."""
    links = linked(text)
    found = [f'{module}.{name} is not in the table' for module, name in sorted(protocols - links)]
    found += [f'{module}.{name} is in the table, but is no documented protocol nor a base of one'
              for module, name in sorted(links - protocols - bases)]
    return found


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class ProtocolFamilyTableTests(unittest.TestCase):
    """The family page's layer table lists the documented protocols."""

    def test_the_table_links_every_documented_protocol(self) -> 'None':
        protocols = documented(registered())
        bases = {(base.__module__, base.__name__) for name in protocols for base in load(name).__bases__}
        self.assertTrue(protocols, 'no documented protocol was found, so this guards nothing')
        self.assertEqual(faults(PAGE.read_text(encoding='utf-8'), protocols, bases), [])

    def test_a_missing_or_stray_class_is_named(self) -> 'None':
        """A protocol left out, and a class that is neither a protocol nor a base, each fail."""
        page = ('Title\n=====\n\n.. mermaid::\n\n   click X "x.html#pcapkit.protocols.link.x.protocol.Gone"\n\n'
                'Lead-in:\n\n.. list-table::\n   :header-rows: 1\n\n'
                '   * - Layer\n     - Family\n     - Protocols\n'
                '   * - :doc:`Link <link/index>`\n     - :class:`~pcapkit.protocols.link.link.Link`\n'
                '     - :class:`~pcapkit.protocols.link.eap.protocol.EAP`,\n'
                '       :class:`~pcapkit.protocols.link.stray.protocol.Stray`\n\n'
                'Next\n----\n\n:class:`~pcapkit.protocols.link.after.protocol.After`\n')
        protocols = {('pcapkit.protocols.link.eap.protocol', 'EAP'), ('pcapkit.protocols.link.gre.protocol', 'GRE')}
        bases = {('pcapkit.protocols.link.link', 'Link')}
        self.assertEqual(faults(page, protocols, bases), [
            'pcapkit.protocols.link.gre.protocol.GRE is not in the table',
            'pcapkit.protocols.link.stray.protocol.Stray is in the table, but is no documented protocol nor '
            'a base of one',
        ])
        self.assertEqual(faults('No table here.\n', protocols, bases)[0],
                         'pcapkit.protocols.link.eap.protocol.EAP is not in the table')


if __name__ == '__main__':
    unittest.main()
