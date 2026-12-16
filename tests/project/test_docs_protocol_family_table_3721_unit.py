# -*- coding: utf-8 -*-
"""The protocol family page's layer table links every documented protocol (#3721).

:file:`docs/source/pcapkit/protocols/index.rst` lists each layer's protocols in one
``list-table``, by layer and family, in place of a graph per layer, as ruled in review
of :pr:`3730` (:issue:`3721`). A documented protocol is one
:file:`test_readme_protocols_3710_unit.py` defines: registered, in a layer package and
``autoclass``-ed on its page in that layer's toctree. The table lists each of them as
a ``:class:`` role, and any other class it lists is a base one of them subclasses, as
a layer's base is.

A layer's first row names its base and lists the protocols deriving from it directly
and in no family. Each row after it is a family, named by its base, or in plain text
when its members share none; a family base's row lists only classes deriving from it,
and a plain-text family's only classes deriving from the layer's base directly. Text
after a ``;`` in a row is a note, which lists nothing: each class it links is one a
row lists, or a base of a class in its own row from outside the table. A layer's
family rows run in order of name, case-insensitive.

"""
from __future__ import annotations

import re
import unittest
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Callable, Optional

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


def rows(text: 'str') -> 'list[tuple[str, str, str]]':
    """Each body row of the page's layer table, as the text of its layer, family and protocols cells."""
    found = []
    for row in re.split(r'(?m)^   \* -', table(text))[1:]:
        cells = [' '.join(cell.split()) for cell in re.split(r'(?m)^     - ', row)]
        found.append((cells + ['', '', ''])[:3])
    return [tuple(row) for row in found[1:]]  # type: ignore[misc]


def listed(text: 'str') -> 'set[str]':
    """The full path of each class a page's layer table lists: every link in a row but its note's."""
    return {match['path'] for row in rows(text) for cell in (*row[:2], row[2].split(';', 1)[0])
            for match in ROLE.finditer(cell)}


def linked(text: 'str') -> 'set[tuple[str, str]]':
    """Each class a page's layer table lists, as ``(module, class name)``."""
    return {tuple(path.rsplit('.', 1)) for path in listed(text)}  # type: ignore[misc]


def faults(text: 'str', protocols: 'set[tuple[str, str]]',
           bases: 'set[tuple[str, str]]') -> 'list[str]':
    """Each documented protocol the table misses, and each class it lists that is no base of one."""
    links = linked(text)
    found = [f'{module}.{name} is not in the table' for module, name in sorted(protocols - links)]
    found += [f'{module}.{name} is in the table, but is no documented protocol nor a base of one'
              for module, name in sorted(links - protocols - bases)]
    return found


def misplaced(text: 'str', resolve: 'Callable[[str], type]') -> 'list[str]':
    """Each class listed in a row it does not belong in, each class a note links that no row lists nor
    its own row derives from, and each layer whose family rows run out of order.

    ``resolve`` maps a class's full path to the class.
    """
    parsed = []  # type: list[tuple[str, Optional[str], list[str]]]
    notes = []  # type: list[tuple[str, list[str], list[str]]]
    order = {}  # type: dict[str, list[str]]
    grouped = set()  # type: set[str]
    layer = ''
    for layer_cell, family_cell, protocols_cell in rows(text):
        family = ROLE.search(family_cell)
        members_cell, _, note = protocols_cell.partition(';')
        members = [match['path'] for match in ROLE.finditer(members_cell)]
        own = members + ([family['path']] if family else [])
        if layer_cell:
            layer = family['path'] if family else family_cell
            order[layer] = []
            parsed.append((layer, None, members))
            notes.append((f'first {layer.rpartition(".")[2]}', own, [match['path'] for match in ROLE.finditer(note)]))
            continue
        name = family['path'].rpartition('.')[2] if family else family_cell
        order[layer].append(name[:-len(' Family')] if name.endswith(' Family') else name)
        parsed.append((layer, family['path'] if family else '', members))
        notes.append((name, own, [match['path'] for match in ROLE.finditer(note)]))
        grouped |= set(own)

    found = []
    for layer, family, members in parsed:
        base, short = resolve(layer), layer.rpartition('.')[2]
        for path in members:
            cls, name = resolve(path), path.rpartition('.')[2]
            if family is None and base not in cls.__bases__:
                found.append(f'{name} is in the first {short} row, but does not subclass {short} directly')
            elif family is None and path in grouped:
                found.append(f'{name} is in the first {short} row, but is in a {short} family too')
            elif family and resolve(family) not in cls.__mro__:
                found.append(f'{name} is in the {family.rpartition(".")[2]} row, but does not subclass it')
            elif family == '' and base not in cls.__bases__:
                found.append(f'{name} is in a {short} family with no base, but does not subclass {short} directly')
    table_lists = listed(text)
    for label, own, noted in notes:
        found += [f'{path.rpartition(".")[2]} is linked in the {label} row\'s note, but no row lists it'
                  for path in noted if path not in table_lists
                  and not any(resolve(path) in resolve(member).__bases__ for member in own)]
    found += [f'the {layer.rpartition(".")[2]} family rows run {names}, not in order of name'
              for layer, names in order.items() if names != sorted(names, key=str.casefold)]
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
        """A protocol left out or named only in a note, and a class that is neither a protocol nor a base,
        each fail."""
        page = ('Title\n=====\n\n.. mermaid::\n\n   click X "x.html#pcapkit.protocols.link.x.protocol.Gone"\n\n'
                'Lead-in:\n\n.. list-table::\n   :header-rows: 1\n\n'
                '   * - Layer\n     - Family\n     - Protocols\n'
                '   * - :doc:`Link <link/index>`\n     - :class:`~pcapkit.protocols.link.link.Link`\n'
                '     - :class:`~pcapkit.protocols.link.eap.protocol.EAP`,\n'
                '       :class:`~pcapkit.protocols.link.stray.protocol.Stray`; a note on\n'
                '       :class:`~pcapkit.protocols.link.gre.protocol.GRE`\n\n'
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

    def test_every_class_sits_in_its_own_row(self) -> 'None':
        text = PAGE.read_text(encoding='utf-8')
        self.assertTrue(rows(text), 'the page has no layer table, so this guards nothing')
        self.assertEqual(misplaced(text, lambda path: load(tuple(path.rsplit('.', 1)))), [])  # type: ignore[arg-type]

    def test_a_misplaced_class_or_row_is_named(self) -> 'None':
        """A class in a row it does not derive from, a family base or member in a layer's first
        row, a note linking a class no row lists nor its own row derives from, and a family row
        out of order each fail; a note's links are no members."""

        class Link: ...  # pylint: disable=multiple-statements
        class Raw: ...  # pylint: disable=multiple-statements
        class Gone(Link): ...  # pylint: disable=multiple-statements
        class EAP(Link): ...  # pylint: disable=multiple-statements
        class ARP(Link): ...  # pylint: disable=multiple-statements
        class InARP(ARP): ...  # pylint: disable=multiple-statements
        class VLAN(Link): ...  # pylint: disable=multiple-statements
        class C_Tag(VLAN): ...  # pylint: disable=multiple-statements
        class FTP(Link, Raw): ...  # pylint: disable=multiple-statements

        classes = {cls.__name__: cls for cls in (Link, Raw, Gone, EAP, ARP, InARP, VLAN, C_Tag, FTP)}

        def role(name: 'str') -> 'str':
            return f':class:`~pcapkit.protocols.link.{name.lower()}.protocol.{name}`'

        def page(*body: 'tuple[str, str, str]') -> 'str':
            lines = ['Lead-in:', '', '.. list-table::', '   :header-rows: 1', '   :merge-leading:', '',
                     '   * - Layer', '     - Family', '     - Protocols']
            for layer, family, protocols in body:
                lines += [f'   * - {layer}'.rstrip(), f'     - {family}', f'     - {protocols}']
            return '\n'.join(lines) + '\n\nNext\n----\n'

        def resolve(path: 'str') -> 'type':
            return classes[path.rpartition('.')[2]]

        self.assertEqual(misplaced(page(
            (':doc:`Link <link/index>`', role('Link'), role('EAP')),
            ('', role('ARP'), f'{role("InARP")}; a note on {role("VLAN")}'),
            ('', 'FTP Family', f'{role("FTP")}; {role("FTP")} subclasses {role("Raw")} too'),
            ('', role('VLAN'), role('C_Tag')),
        ), resolve), [])
        self.assertEqual(misplaced(page(
            (':doc:`Link <link/index>`', role('Link'), f'{role("EAP")}, {role("InARP")}, {role("VLAN")}'),
            ('', role('VLAN'), f'{role("C_Tag")}, {role("InARP")}; a note on {role("Gone")}'),
            ('', role('ARP'), f'{role("InARP")}; a note on {role("Raw")}'),
            ('', 'FTP Family', role('C_Tag')),
        ), resolve), [
            'InARP is in the first Link row, but does not subclass Link directly',
            'VLAN is in the first Link row, but is in a Link family too',
            'InARP is in the VLAN row, but does not subclass it',
            'C_Tag is in a Link family with no base, but does not subclass Link directly',
            "Gone is linked in the VLAN row's note, but no row lists it",
            "Raw is linked in the ARP row's note, but no row lists it",
            "the Link family rows run ['VLAN', 'ARP', 'FTP'], not in order of name",
        ])


if __name__ == '__main__':
    unittest.main()
