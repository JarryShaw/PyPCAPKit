# -*- coding: utf-8 -*-
"""Protocol modules ask the core for a capture cut. C.f. #4126.

The capture-cut rules of ``utilities-or-corekit.rst`` (#3890) have a protocol read
and record a cut through :mod:`pcapkit.corekit.schema.short_read`, not through the
record's ``__short_read__`` key. This scans every module under
:mod:`pcapkit.protocols` but the core ones for code naming the key, as an attribute,
a name, a keyword or a string, and fails on any use outside the entries below.
A docstring, a comment or a message naming it is prose, and passes.

This module is unit-tier: it reads source text and never imports the package.

"""
from __future__ import annotations

import ast
import unittest

from tests import _sources
from tests._tiers import ROOT

#: Test tier (#1958): reads source text, a question about the tree.
__tier__ = 'LATEST'

#: The key the core's API reads and records.
KEY = '__short_read__'

#: The package scanned.
PROTOCOLS = ROOT / 'pcapkit' / 'protocols'

#: The core modules, which make and carry the record.
CORE = ('pcapkit/protocols/data.py', 'pcapkit/protocols/protocol.py', 'pcapkit/protocols/schema.py')

#: The packages still to move, with what each waits on.
WAITING = {
    'pcapkit/protocols/application/rsvp': '#4121 and #4123',
    'pcapkit/protocols/internet/icmpv6': '#4125 and the parts of #3545 stacked on it',
    'pcapkit/protocols/internet/mh': '#4122',
}

#: The functions the API cannot serve, with the reason.
KEPT = {
    ('pcapkit/protocols/internet/ipv6_route/protocol.py', 'IPv6_Route.read'):
        "writes the info's pair for the routing data's cut, which keep_short_read writes only for a header's own",
    ('pcapkit/protocols/link/radiotap/protocol.py', 'Radiotap._pack_tlv_data'):
        "reads a caller's pair raw to refuse a malformed one, which cut_at would convert or raise on",
    ('pcapkit/protocols/link/radiotap/protocol.py', 'Radiotap._read_tlv_data'):
        "writes a TLV item's data-model pair, where record_cut records on a schema",
}


def uses(tree: 'ast.Module', source: 'str') -> 'tuple[tuple[str, int], ...]':  # pylint: disable=unused-argument
    """``(qualname, line)`` of each node of ``tree`` naming :data:`KEY` in code."""
    found = []  # type: list[tuple[str, int]]

    def visit(node: 'ast.AST', scope: 'tuple[str, ...]') -> 'None':
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            scope = (*scope, node.name)
        if (isinstance(node, ast.Attribute) and node.attr == KEY
                or isinstance(node, ast.Name) and node.id == KEY
                or isinstance(node, ast.keyword) and node.arg == KEY
                or isinstance(node, ast.Constant) and node.value == KEY):
            found.append(('.'.join(scope), getattr(node, 'lineno', 0)))
        for child in ast.iter_child_nodes(node):
            visit(child, scope)

    visit(tree, ())
    return tuple(found)


def sites() -> 'dict[tuple[str, str], list[int]]':
    """The lines naming :data:`KEY` in code, by ``(path, qualname)``, the core aside."""
    places = {}  # type: dict[tuple[str, str], list[int]]
    for path in sorted(PROTOCOLS.rglob('*.py')):
        rel = path.relative_to(ROOT).as_posix()
        if rel in CORE:
            continue
        for qualname, line in _sources.parsed(path, uses):
            places.setdefault((rel, qualname), []).append(line)
    return places


def waiting(rel: 'str') -> 'bool':
    """Whether ``rel`` lies in a package of :data:`WAITING`."""
    return any(rel.startswith(f'{package}/') for package in WAITING)


class ShortReadRecordThroughAPITests(unittest.TestCase):
    """No protocol module reads or sets :data:`KEY` outside :data:`WAITING` and :data:`KEPT`."""

    def test_no_module_names_the_key_outside_the_entries(self) -> None:
        stray = sorted(f'{rel}:{line}: {qualname}' for (rel, qualname), lines in sites().items()
                       if not waiting(rel) and (rel, qualname) not in KEPT for line in lines)
        self.assertEqual(stray, [], 'read the record with cut_at or field_cut, and record a cut with record_cut')

    def test_each_waiting_package_still_names_the_key(self) -> None:
        found = sites()
        for package in WAITING:
            with self.subTest(package=package):
                self.assertTrue(any(rel.startswith(f'{package}/') for rel, _ in found),
                                f'{package} reads the record through the API now: drop its entry')

    def test_each_kept_function_still_names_the_key(self) -> None:
        found = sites()
        for entry in KEPT:
            with self.subTest(entry=entry):
                self.assertIn(entry, found, 'the function no longer names the key: drop its entry')

    def test_the_core_modules_exist(self) -> None:
        # NOTE: A core module that moved would leave its uses unscanned or flag them all.
        for rel in CORE:
            with self.subTest(rel=rel):
                self.assertTrue((ROOT / rel).is_file())

    def test_finds_code_and_skips_prose(self) -> None:
        source = (
            '"""Read ``__short_read__``."""\n'
            'class A:\n'
            '    def f(self, d):\n'
            "        # __short_read__ in a comment\n"
            "        x = d.get('__short_read__')\n"
            '        y = self.__short_read__\n'
            "        g(__short_read__=x)\n"
            "        raise ValueError(f'{y}.__short_read__')\n"
            '    __short_read__ = None\n'
        )
        self.assertEqual(uses(ast.parse(source), source),
                         (('A.f', 5), ('A.f', 6), ('A.f', 7), ('A', 9)))


if __name__ == '__main__':
    unittest.main()
