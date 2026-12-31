# -*- coding: utf-8 -*-
"""GitHub issue #4338: a package's Mimic Mode lives in its ``mimic`` module.

The owner ruled on #4338 that Mimic Mode is defined and managed in a package's
``mimic`` module, and that its other modules keep only ``engine_verdict`` and the
calls into it. These checks read every :mod:`pcapkit` module with :mod:`ast` and
refuse, outside a ``mimic`` module:

* a read of ``MIMIC``: as an attribute, ``config.MIMIC``, through ``getattr``, or
  imported from :mod:`pcapkit.utilities.config`, as a site of its import;
* an engine :envvar:`PCAPKIT_MIMIC` names, as a string constant other than a
  docstring, or as a :class:`~pcapkit.utilities.config.MimicEngine` member,
  ``MimicEngine.SCAPY`` (#4368);
* a function named ``_mimic_*``, ``_wireshark_*``, ``_scapy_*``, ``*_length_mimic`` or
  ``*_like_scapy``;

and inside one, a ``schema`` module imported outside ``if TYPE_CHECKING:``, a
call to ``report``, as the reader reports (#4338, Q5 and Q7), and a ``*_length_mimic``
function, as an option list asks its site's verdict instead (#4356).

:data:`ALLOWLIST` holds the sites the move has yet to reach, and :data:`EXEMPT` the
modules whose engine names are not Mimic Mode's. Each is keyed by module, scope and
form with its count, so a site not listed fails, and so does one listed that is
gone: the allowlist only shrinks.

Each ``MIMIC_RULES`` also keeps the ``#:`` doc comment directly above it, which
``autodata`` renders. A public name moved into a ``mimic`` module keeps no alias at
its old module, which may import it only to use it: :data:`MOVED` lists them, and a
name its old module lists in ``__all__``, assigns, or imports and never reads fails.

This module is unit-tier and reads no capture.

"""
from __future__ import annotations

import ast
import collections
import pathlib
import textwrap
import unittest
from typing import TYPE_CHECKING

import pcapkit
from pcapkit.utilities.config import MimicEngine

if TYPE_CHECKING:
    from typing import Counter, Iterator

    #: A site, as its module's path, its scope and its form.
    Key = tuple[str, str, str]

ROOT = pathlib.Path(__file__).resolve().parents[2]

#: The engines :envvar:`PCAPKIT_MIMIC` names, as string constants and as member names.
ENGINES = frozenset(map(str, MimicEngine))
MEMBERS = frozenset(engine.name for engine in MimicEngine)

#: The forms refused outside a ``mimic`` module, and inside one.
OUTSIDE = ('MIMIC read', 'engine name', 'def')
INSIDE = ('schema import', 'report call', 'length_mimic def')

#: Sites whose engine names are not :envvar:`PCAPKIT_MIMIC`'s, with their counts:
#: the variable's own choices and reader, the verdicts of the same names, and the
#: extraction engines and third-party modules of the same names.
EXEMPT = {
    ('pcapkit/utilities/config.py', 'MimicEngine', 'engine name'): 3,
    ('pcapkit/utilities/conformance.py', 'Verdict', 'engine name'): 2,
    ('pcapkit/utilities/conformance.py', 'engine_verdict', 'MIMIC read'): 2,
    ('pcapkit/foundation/engines/dpkt.py', 'DPKT', 'engine name'): 1,
    ('pcapkit/foundation/engines/engine.py', 'ExtractorEngine', 'engine name'): 2,
    ('pcapkit/foundation/engines/scapy.py', 'Scapy', 'engine name'): 1,
    ('pcapkit/toolkit/scapy.py', 'ipv6_reassembly', 'engine name'): 1,
    ('pcapkit/toolkit/scapy.py', 'packet2chain', 'engine name'): 1,
    ('pcapkit/toolkit/scapy.py', 'packet2dict', 'engine name'): 1,
    ('pcapkit/toolkit/scapy.py', 'packet2frame', 'engine name'): 1,
}  # type: dict[Key, int]

#: Sites still outside a ``mimic`` module, or breaking one, with their counts.
ALLOWLIST = {}  # type: dict[Key, int]


def scope_of(scope: 'str', name: 'str') -> 'str':
    """The qualified name of ``name`` defined in ``scope``."""
    return name if scope == '<module>' else f'{scope}.{name}'


def type_checking(node: 'ast.AST') -> 'bool':
    """Whether ``node`` is an ``if TYPE_CHECKING:`` block."""
    if not isinstance(node, ast.If):
        return False
    test = node.test
    return isinstance(test, ast.Name) and test.id == 'TYPE_CHECKING' \
        or isinstance(test, ast.Attribute) and test.attr == 'TYPE_CHECKING'


def imports_schema(node: 'ast.AST') -> 'bool':
    """Whether ``node`` imports a ``schema`` module, as ``from .schema import X`` or ``from . import schema``."""
    if isinstance(node, ast.Import):
        return any(alias.name.rsplit('.', 1)[-1] == 'schema' for alias in node.names)
    if isinstance(node, ast.ImportFrom):
        return (node.module or '').rsplit('.', 1)[-1] == 'schema' \
            or any(alias.name == 'schema' for alias in node.names)
    return False


def reads_mimic(node: 'ast.AST') -> 'bool':
    """Whether ``node`` reads ``MIMIC``: as an attribute, through ``getattr``, or
    imported from a ``config`` module, as :mod:`pcapkit.utilities.config`."""
    if isinstance(node, ast.Attribute):
        return node.attr == 'MIMIC' and isinstance(node.ctx, ast.Load)
    if isinstance(node, ast.ImportFrom):
        return (node.module or '').rsplit('.', 1)[-1] == 'config' and any(alias.name == 'MIMIC' for alias in node.names)
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'getattr' \
        and len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and node.args[1].value == 'MIMIC'


def names_engine(node: 'ast.AST') -> 'bool':
    """Whether ``node`` is a :class:`~pcapkit.utilities.config.MimicEngine` member, as
    ``MimicEngine.SCAPY`` or ``config.MimicEngine.SCAPY`` (#4368)."""
    if not isinstance(node, ast.Attribute) or node.attr not in MEMBERS:
        return False
    owner = node.value
    return isinstance(owner, ast.Name) and owner.id == 'MimicEngine' \
        or isinstance(owner, ast.Attribute) and owner.attr == 'MimicEngine'


def findings(tree: 'ast.Module', path: 'str', *, mimic: 'bool') -> 'Counter[Key]':
    """The refused sites of a module.

    Args:
        tree: The module's tree.
        path: Its path, relative to the repository.
        mimic: Whether it is a ``mimic`` module.

    Returns:
        Each site's count, keyed by ``path``, the qualified name of the function
        or class it is in, ``'<module>'`` for none, and its form.

    """
    found = collections.Counter()  # type: Counter[Key]
    docstrings = {
        id(node.body[0].value) for node in ast.walk(tree)
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body
        and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant)
    }

    def visit(node: 'ast.AST', scope: 'str', checking: 'bool') -> 'None':
        for child in ast.iter_child_nodes(node):
            inner = scope
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                inner = scope_of(scope, child.name)
                if not mimic and not isinstance(child, ast.ClassDef) and (
                        child.name.startswith(('_mimic_', '_wireshark_', '_scapy_'))
                        or child.name.endswith(('_length_mimic', '_like_scapy'))):
                    found[path, inner, 'def'] += 1
                if mimic and not isinstance(child, ast.ClassDef) and child.name.endswith('_length_mimic'):
                    found[path, inner, 'length_mimic def'] += 1
            if mimic:
                if imports_schema(child) and not checking:
                    found[path, scope, 'schema import'] += 1
                if isinstance(child, ast.Call) and (
                        isinstance(child.func, ast.Name) and child.func.id == 'report'
                        or isinstance(child.func, ast.Attribute) and child.func.attr == 'report'):
                    found[path, scope, 'report call'] += 1
            elif reads_mimic(child):
                found[path, scope, 'MIMIC read'] += 1
            elif isinstance(child, ast.Constant) and child.value in ENGINES and id(child) not in docstrings \
                    or names_engine(child):
                found[path, scope, 'engine name'] += 1
            visit(child, inner, checking or type_checking(child))

    visit(tree, '<module>', False)
    return found


def modules() -> 'Iterator[tuple[str, ast.Module, bool]]':
    """Each module of :mod:`pcapkit`, with its tree and whether it is a ``mimic`` module."""
    for path in sorted((ROOT / 'pcapkit').rglob('*.py')):
        yield path.relative_to(ROOT).as_posix(), ast.parse(path.read_text(encoding='utf-8')), path.name == 'mimic.py'


def compare(found: 'Counter[Key]', listed: 'dict[Key, int]') -> 'list[str]':
    """How the sites found differ from those listed.

    Returns:
        Each problem: a site found beyond its listed count, which belongs in a
        ``mimic`` module, and a listed one found fewer times, whose entry is to
        shrink or go.

    """
    problems = []  # type: list[str]
    for key in sorted(set(found) | set(listed)):
        have, want = found.get(key, 0), listed.get(key, 0)
        if have > want:
            problems.append(f'{key}: {have} found, {want} listed; move it to the mimic module')
        elif have < want:
            problems.append(f'{key}: {have} found, {want} listed; shrink or drop the entry')
    return problems


class TestFixture(unittest.TestCase):
    """Each refused form is found, a stale entry fails, and the tree read is this one's."""

    SOURCE = textwrap.dedent('''
        from typing import TYPE_CHECKING
        from pcapkit.utilities import config
        from pcapkit.utilities.config import MIMIC as _M, MimicEngine
        """Not a docstring: 'scapy'."""
        ENGINES = {'wireshark': 1, 'dpkt': 2}
        class Reader:
            """dpkt"""
            def read(self):
                return config.MIMIC == 'scapy'
            def pick(self):
                return MimicEngine.DPKT, config.MimicEngine.SCAPY, MimicEngine.OTHER, Verdict.SCAPY
            def _mimic_read(self): ...
            def _wireshark_read(self): ...
            def _scapy_read(self): ...
        def _scapy_octets(): ...
        def nd_option_length_mimic(): ...
        def _unpack_like_scapy(): ...
        def peek():
            from pcapkit.utilities.config import CHECKSUM_VERIFY
            return getattr(config, 'MIMIC', None), getattr(config, 'CHECKSUM_VERIFY'), _M
    ''')
    MIMIC = textwrap.dedent('''
        from typing import TYPE_CHECKING
        from pcapkit.protocols.internet.igmpv3.schema import GroupRecord
        from pcapkit.protocols.internet.igmpv3 import schema
        if TYPE_CHECKING:
            from pcapkit.protocols.internet.igmpv3.schema import Report
        def decide(record):
            config.MIMIC, 'scapy'
            def _mimic_x(): ...
            return report('x')
        def option_length_mimic(engine, option, mismatch): ...
        class Field:
            def nd_option_length_mimic(self): ...
    ''')

    def test_forms_are_found(self) -> 'None':
        self.assertEqual(findings(ast.parse(self.SOURCE), 'p.py', mimic=False), {
            ('p.py', '<module>', 'MIMIC read'): 1,
            ('p.py', '<module>', 'engine name'): 2,
            ('p.py', 'Reader.read', 'MIMIC read'): 1,
            ('p.py', 'Reader.read', 'engine name'): 1,
            ('p.py', 'Reader.pick', 'engine name'): 2,
            ('p.py', 'Reader._mimic_read', 'def'): 1,
            ('p.py', 'Reader._wireshark_read', 'def'): 1,
            ('p.py', 'Reader._scapy_read', 'def'): 1,
            ('p.py', '_scapy_octets', 'def'): 1,
            ('p.py', '_unpack_like_scapy', 'def'): 1,
            ('p.py', 'nd_option_length_mimic', 'def'): 1,
            ('p.py', 'peek', 'MIMIC read'): 1,
        })
        self.assertEqual(findings(ast.parse(self.MIMIC), 'mimic.py', mimic=True), {
            ('mimic.py', '<module>', 'schema import'): 2,
            ('mimic.py', 'decide', 'report call'): 1,
            ('mimic.py', 'option_length_mimic', 'length_mimic def'): 1,
            ('mimic.py', 'Field.nd_option_length_mimic', 'length_mimic def'): 1,
        })

    def test_new_and_stale_sites_fail(self) -> 'None':
        found = collections.Counter({('p.py', 'f', 'def'): 2, ('p.py', 'g', 'def'): 1})
        self.assertEqual(compare(found, {('p.py', 'f', 'def'): 2, ('p.py', 'g', 'def'): 1}), [])
        self.assertEqual(compare(found, {('p.py', 'f', 'def'): 1, ('p.py', 'h', 'def'): 1}), [
            "('p.py', 'f', 'def'): 2 found, 1 listed; move it to the mimic module",
            "('p.py', 'g', 'def'): 1 found, 0 listed; move it to the mimic module",
            "('p.py', 'h', 'def'): 0 found, 1 listed; shrink or drop the entry",
        ])

    def test_reads_this_tree(self) -> 'None':
        self.assertEqual(pathlib.Path(pcapkit.__file__).resolve().parent, ROOT / 'pcapkit')
        self.assertTrue(any(mimic for _, _, mimic in modules()))
        self.assertFalse(set(EXEMPT) & set(ALLOWLIST))
        self.assertTrue(all(form in OUTSIDE + INSIDE for _, _, form in (*EXEMPT, *ALLOWLIST)))


#: Public names moved into a ``mimic`` module, by the module they moved from.
MOVED = {
    'pcapkit/protocols/application/dhcpv6/const.py': ('DHCPV6_MIMIC_ACCEPT', 'DHCPV6_MIMIC_FLAG'),
    'pcapkit/protocols/application/mqttv311/const.py': ('MQTTV311_MIMIC_ACCEPT',),
    'pcapkit/protocols/application/mqttv5/const.py': ('MQTTV5_MIMIC_ACCEPT',),
    'pcapkit/protocols/application/ntp/const.py': (
        'NTP_WIRESHARK_MAC_MIN', 'NTP_WIRESHARK_CONTROL_ALIGN', 'NTP_WIRESHARK_AUTH_OPCODES', 'NTP_SCAPY_DIGESTS',
        'NTP_SCAPY_MAC', 'NTP_MIMIC_ACCEPT'),
    'pcapkit/protocols/application/radius/const.py': ('RADIUS_WIRESHARK_MINIMUM', 'RADIUS_WIRESHARK_CODES'),
    'pcapkit/protocols/application/snmp/const.py': ('SNMP_MIMIC', 'SNMP_MIMIC_INT64', 'SNMP_WIRESHARK_INT64'),
    'pcapkit/protocols/application/snmpv1/const.py': ('SNMPV1_MIMIC', 'SNMPV1_MIMIC_INT64', 'SNMPV1_WIRESHARK_INT64'),
    'pcapkit/protocols/application/snmpv3/const.py': ('SNMPV3_MIMIC',),
    'pcapkit/protocols/internet/hip/schema.py': ('parameter_length_mimic',),
    'pcapkit/protocols/internet/icmpv6/schema.py': ('nd_option_length_mimic',),
    'pcapkit/protocols/internet/ipv4/schema.py': ('option_length_mimic',),
    'pcapkit/protocols/internet/ipv6_ext/schema.py': ('option_length_mimic',),
    'pcapkit/protocols/internet/ipv6_route/schema.py': ('ipv6_route_scapy_tail',),
    'pcapkit/protocols/internet/mh/schema.py': ('option_length_mimic', 'ani_suboption_length_mimic'),
    'pcapkit/protocols/misc/pcapng/schema.py': ('area_length_mimic',),
    'pcapkit/protocols/transport/sctp/schema.py': (
        'chunk_length_mimic', 'parameter_length_mimic', 'heartbeat_parameter_length_mimic', 'cause_length_mimic'),
    'pcapkit/protocols/transport/tcp/schema.py': ('option_length_mimic',),
}


def aliases(tree: 'ast.Module', names: 'tuple[str, ...]') -> 'list[str]':
    """Each of ``names`` the module keeps as an alias, with how it binds it."""
    found = []
    read = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)}
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            found.extend(f'{alias.asname or alias.name} imported, never read' for alias in node.names
                         if (alias.asname or alias.name) in names and (alias.asname or alias.name) not in read)
        targets = node.targets if isinstance(node, ast.Assign) else (
            [node.target] if isinstance(node, ast.AnnAssign) else [])
        for target in targets:
            if (isinstance(target, ast.Name) and target.id == '__all__'
                    and isinstance(node.value, (ast.List, ast.Tuple))):
                found.extend(f'{elt.value} in __all__' for elt in node.value.elts
                             if isinstance(elt, ast.Constant) and elt.value in names)
            elif isinstance(target, ast.Name) and target.id in names:
                found.append(f'{target.id} assigned')
    return found


class TestNoAlias(unittest.TestCase):
    """A public name moved into a ``mimic`` module keeps no alias at its old module."""

    def test_forms_are_found(self) -> 'None':
        tree = ast.parse(textwrap.dedent('''\
            from m.mimic import a, b, c
            import m.mimic as d
            e = d.e
            f: 'object' = d.f
            __all__ = ['g']
            hook = c
        '''))
        self.assertEqual(sorted(aliases(tree, ('a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'))), [
            'a imported, never read', 'b imported, never read', 'e assigned', 'f assigned', 'g in __all__',
        ])

    def test_no_alias(self) -> 'None':
        found = {path: aliases(ast.parse((ROOT / path).read_text(encoding='utf-8')), names)
                 for path, names in MOVED.items()}
        self.assertEqual({path: hits for path, hits in found.items() if hits}, {})


class TestPlacement(unittest.TestCase):
    """Every refused site is exempt or allowlisted, and every entry still holds."""

    def test_placement(self) -> 'None':
        found = collections.Counter()  # type: Counter[Key]
        for path, tree, mimic in modules():
            found.update(findings(tree, path, mimic=mimic))
        self.maxDiff = None
        self.assertEqual(compare(found, {**EXEMPT, **ALLOWLIST}), [])


class TestRulesDocumented(unittest.TestCase):
    """Each ``MIMIC_RULES`` has its ``#:`` doc comment on the line above."""

    def test_rules_documented(self) -> 'None':
        bare = []
        for path in sorted((ROOT / 'pcapkit').rglob('mimic.py')):
            lines = path.read_text(encoding='utf-8').splitlines()
            bare.extend(str(path.relative_to(ROOT)) for index, line in enumerate(lines)
                        if line.startswith('MIMIC_RULES') and not lines[index - 1].startswith('#:'))
        self.assertEqual(bare, [])
