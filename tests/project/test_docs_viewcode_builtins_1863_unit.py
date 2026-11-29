# -*- coding: utf-8 -*-
"""Pins viewcode's module index to modules that have source pages.

GitHub issue #1863: an alias to a subscripted ``Tuple``, as each ``BufferID`` is,
is the builtin :class:`tuple` on every Python the docs build on, so it reports
``__module__ == 'builtins'``. Left to itself, viewcode follows that, and its module
index links a ``builtins.html`` that is never written. ``follow_builtins_alias`` in
:file:`docs/source/conf.py` keeps viewcode on the module that binds such a name.

The aliases are read from the source, every module-level binding of a subscripted
``Tuple`` under :mod:`pcapkit`, so a new one is checked without being listed
(#3202).

The tests of the hook call it directly and replay the event through Sphinx's own
:class:`~sphinx.events.EventManager`. They need Sphinx and
the pinned ``sphinx-autodoc-typehints``, and skip without them, but run no build.

"""

from __future__ import annotations

import ast
import types
import unittest
from typing import TYPE_CHECKING

from tests import _sources
from tests._tiers import ROOT
from tests.project.test_docs_ambiguous_xrefs_1775_unit import (HAS_SPHINX, SPHINX_SKIP_REASON, connections,
                                                               load_conf)
from tests.project.test_docs_class_signature_1860_unit import emit, resolve

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): drives a hook of docs/source/conf.py, which the docs build runs
#: on one interpreter.
__tier__ = 'LATEST'

#: The event the hook answers.
EVENT = 'viewcode-follow-imported'

#: The package scanned for aliases.
PACKAGE = ROOT / 'pcapkit'

#: The name :mod:`pcapkit.utilities.compat` binds to the builtin :class:`tuple`.
TUPLE = 'Tuple'


def _tuple_aliases(tree: 'ast.Module', source: 'str') -> 'tuple[str, ...]':  # pylint: disable=unused-argument
    """Each name ``tree`` binds at module level to a subscripted :data:`TUPLE`.

    An ``extract`` for :func:`tests._sources.parsed`, which passes ``source`` too.

    """
    found = []  # type: list[str]
    for node in tree.body:
        if not isinstance(node, (ast.Assign, ast.AnnAssign)):
            continue
        value = node.value
        if not (isinstance(value, ast.Subscript) and isinstance(value.value, ast.Name)
                and value.value.id == TUPLE):
            continue
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        found.extend(target.id for target in targets if isinstance(target, ast.Name))
    return tuple(found)


def tuple_aliases() -> 'tuple[tuple[str, str], ...]':
    """``(module, name)`` of each module-level alias to a subscripted :data:`TUPLE` in :data:`PACKAGE`."""
    found = []  # type: list[tuple[str, str]]
    for path in sorted(PACKAGE.rglob('*.py')):
        # NB: parsing only the files that subscript it keeps the scan cheap.
        if f'{TUPLE}[' not in _sources.text(path):
            continue
        parts = path.relative_to(ROOT).with_suffix('').parts
        module = '.'.join(parts[:-1] if parts[-1] == '__init__' else parts)
        found.extend((module, name) for name in _sources.parsed(path, _tuple_aliases))
    return tuple(found)


#: ``(module, name)`` of every alias the hook keeps in its module, in path order.
ALIASES = tuple_aliases()


class AliasScanTests(unittest.TestCase):
    """:func:`tuple_aliases` finds what binds a subscripted ``Tuple`` at runtime, and only that."""

    @staticmethod
    def scan(source: 'str') -> 'tuple[str, ...]':
        """:func:`_tuple_aliases` of ``source``."""
        return _tuple_aliases(ast.parse(source), source)

    def test_finds_annotated_and_plain_bindings(self) -> 'None':
        source = ("A: 'TypeAlias' = Tuple[int, int]\n"
                  'B = C = Tuple[int]\n')
        self.assertEqual(self.scan(source), ('A', 'B', 'C'))

    def test_leaves_other_bindings(self) -> 'None':
        source = ('if TYPE_CHECKING:\n'
                  "    A: 'TypeAlias' = Tuple[int]\n"
                  'def f():\n'
                  '    B = Tuple[int]\n'
                  'class K:\n'
                  '    C = Tuple[int]\n'
                  "D: 'TypeAlias' = Union[int, str]\n"
                  'E = typing.Tuple[int]\n'
                  "F: 'TypeAlias'\n"
                  'G, H = Tuple[int], Tuple[str]\n')
        self.assertEqual(self.scan(source), ())

    def test_finds_the_tree_aliases(self) -> 'None':
        """The scan finds the SCTP (``BufferID``, ``MessageID``), DTLS and TLS aliases (#3202)."""
        for alias in (('pcapkit.foundation.reassembly.sctp.data', 'BufferID'),
                      ('pcapkit.foundation.reassembly.sctp.data', 'MessageID'),
                      ('pcapkit.foundation.reassembly.dtls.data', 'BufferID'),
                      ('pcapkit.foundation.reassembly.tls.data', 'BufferID')):
            with self.subTest(alias=alias):
                self.assertIn(alias, ALIASES)


@unittest.skipUnless(HAS_SPHINX, SPHINX_SKIP_REASON)
class ViewcodeBuiltinsTests(unittest.TestCase):
    """``follow_builtins_alias`` answers for an object reporting :mod:`builtins`, and nothing else."""

    conf = None  # type: Any

    @classmethod
    def setUpClass(cls) -> 'None':
        cls.conf = load_conf()

    def follow(self, modname: 'Any', attribute: 'str') -> 'Any':
        """The hook's own answer for ``attribute`` documented in ``modname``."""
        return self.conf.follow_builtins_alias(None, modname, attribute)

    def test_aliases_stay_in_their_module(self) -> 'None':
        """viewcode's own lookup would record :mod:`builtins` for each."""
        from sphinx.ext.viewcode import _get_full_modname  # pylint: disable=import-outside-toplevel
        for modname, attribute in ALIASES:
            with self.subTest(modname=modname, attribute=attribute):
                self.assertEqual(_get_full_modname(modname, attribute), 'builtins')
                self.assertEqual(self.follow(modname, attribute), modname)

    def test_other_names_are_left_to_viewcode(self) -> 'None':
        """A class defined there, a name it lacks, and an object with no module."""
        modname, attribute = ALIASES[0]
        self.assertIsNone(self.follow(modname, 'Packet'))
        self.assertIsNone(self.follow(modname, 'NoSuchName'))
        self.assertIsNone(self.follow(None, attribute))

    def test_setup_connects_it(self) -> 'None':
        """Unconnected, viewcode records :mod:`builtins` again."""
        wired = [event for event, handler, _ in connections(self.conf)
                 if handler is self.conf.follow_builtins_alias]
        self.assertEqual(wired, [EVENT])

    def test_build_follows_the_alias_to_its_module(self) -> 'None':
        """Through the event, as viewcode emits it before its own lookup."""
        modname, attribute = ALIASES[0]
        self.assertEqual(resolve(f'{modname}.{attribute}').__module__, 'builtins')
        app = types.SimpleNamespace(pdb=False)
        self.assertEqual(emit(self.conf, app, EVENT, modname, attribute), modname)


if __name__ == '__main__':
    unittest.main()
