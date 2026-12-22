# -*- coding: utf-8 -*-
"""``CHECKSUM_VERIFY``'s documentation names every protocol that reads the checksum flags.

GitHub issue #3945 found the ``#:`` documentation of
:data:`pcapkit.utilities.config.CHECKSUM_VERIFY` leaving out L2F, which declares its
checksum as ``__checksum__``. :data:`~pcapkit.utilities.config.CHECKSUM_COMPUTE`
covers the protocols that list names, so it is the one list both flags document.
This module finds, with :mod:`ast`, every package under :file:`pcapkit/protocols/`
whose modules read either flag, declare a ``__checksum__``, or build a
:class:`~pcapkit.corekit.checksum.spec.Checksum` for a structure inside the message,
as ICMP does for its extension, under whatever name they import the class or its
module by, and fails where ``NAMES`` gives one no name, where an entry names no such
package, where the documentation leaves out a name, and where it names a package
that is no such one.

This module is unit-tier and reads no capture.

"""
from __future__ import annotations

import ast
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]

#: Where the protocols live.
PROTOCOLS = ROOT / 'pcapkit' / 'protocols'

#: The flags, as ``config.<name>``.
FLAGS = frozenset({'CHECKSUM_VERIFY', 'CHECKSUM_COMPUTE'})

#: The class a declaration is built from, by its module's dotted name and its package's.
CHECKSUM = frozenset({'pcapkit.corekit.checksum.spec.Checksum', 'pcapkit.corekit.checksum.Checksum'})

#: The name the documentation gives each package reading the flags; a family shares its base's.
NAMES = {
    'application/cdp': 'CDP',
    'application/ospf': 'OSPF',
    'application/ospfv1': 'OSPF',
    'application/ospfv2': 'OSPF',
    'application/ospfv3': 'OSPF',
    'application/rsvp': 'RSVP',
    'internet/hip': 'HIP',
    'internet/hopopt': 'HOPOPT',
    'internet/icmp': 'ICMP',
    'internet/icmpv4': 'ICMP',
    'internet/icmpv6': 'ICMPv6',
    'internet/igmp': 'IGMP',
    'internet/ipv4': 'IPv4',
    'internet/ipv6_opts': 'IPv6-Opts',
    'internet/mh': 'MH',
    'internet/shim6': 'Shim6',
    'link/gre': 'GRE',
    'link/l2f': 'L2F',
    'transport/dccp': 'DCCP',
    'transport/sctp': 'SCTP',
    'transport/tcp': 'TCP',
    'transport/udp': 'UDP',
}

#: Packages reading the flags for the layer they carry, with no checksum of their own.
CARRIERS = {
    'internet/ipv6': "verifies and computes its upper layer's, over its pseudo-header",
}


def _declares(node: ast.AST) -> bool:
    """Whether ``node`` is a class binding ``__checksum__`` in its body."""
    if not isinstance(node, ast.ClassDef):
        return False
    for item in node.body:
        targets = item.targets if isinstance(item, ast.Assign) else [getattr(item, 'target', None)]
        if any(isinstance(target, ast.Name) and target.id == '__checksum__' for target in targets):
            return True
    return False


def _bindings(tree: ast.AST) -> dict[str, str]:
    """The dotted name each name a module imports stands for."""
    bound = {}  # type: dict[str, str]
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module is not None and not node.level:
            bound.update((alias.asname or alias.name, f'{node.module}.{alias.name}') for alias in node.names)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                # NOTE: ``import a.b`` binds ``a``, and ``import a.b as c`` binds ``c`` to ``a.b``.
                name = alias.asname or alias.name.split('.')[0]
                bound[name] = alias.name if alias.asname else name
    return bound


def _dotted(node: ast.AST, bound: dict[str, str]) -> str | None:
    """The dotted name ``node`` reads, its first part resolved through ``bound``."""
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value, bound)
        return None if base is None else f'{base}.{node.attr}'
    if isinstance(node, ast.Name):
        return bound.get(node.id, node.id)
    return None


def _reads(tree: ast.AST) -> bool:
    """Whether a module reads a flag, declares a ``__checksum__``, or builds a
    :data:`CHECKSUM` under whatever name it imports the class or its module by."""
    bound = _bindings(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr in FLAGS \
                and isinstance(node.value, ast.Name) and node.value.id == 'config':
            return True
        if isinstance(node, ast.Call) and _dotted(node.func, bound) in CHECKSUM or _declares(node):
            return True
    return False


def readers() -> set[str]:
    """Every package under :data:`PROTOCOLS` with a module :func:`_reads` finds reading the flags."""
    return {path.parent.relative_to(PROTOCOLS).as_posix() for path in sorted(PROTOCOLS.rglob('*.py'))
            if _reads(ast.parse(path.read_text(encoding='utf-8')))}


def documentation() -> str:
    """The ``#:`` documentation of ``CHECKSUM_VERIFY``, as one line."""
    lines = (ROOT / 'pcapkit' / 'utilities' / 'config.py').read_text(encoding='utf-8').splitlines()
    end = next(index for index, line in enumerate(lines) if line.startswith('CHECKSUM_VERIFY ='))
    start = end
    while lines[start - 1].startswith('#:'):
        start -= 1
    return ' '.join(line[2:].strip() for line in lines[start:end])


class ChecksumFlagNamesTests(unittest.TestCase):
    """The flags' documentation names the protocols the tree shows reading them."""

    def test_the_walk_finds_the_readers(self) -> None:
        self.assertLessEqual({'link/l2f', 'transport/tcp', 'internet/ipv6'}, readers())

    def test_the_walk_finds_a_checksum_by_any_name(self) -> None:
        # NOTE: The class under an alias, as an attribute of its module, and of its package.
        for source in ('from pcapkit.corekit.checksum.spec import Checksum as C\nSPEC = C("checksum")\n',
                       'from pcapkit.corekit.checksum import spec\nSPEC = spec.Checksum("checksum")\n',
                       'import pcapkit.corekit.checksum\nSPEC = pcapkit.corekit.checksum.Checksum("checksum")\n'):
            with self.subTest(source=source):
                self.assertTrue(_reads(ast.parse(source)))
        # NOTE: Another class of the name, as TCP imports one, builds no declaration.
        self.assertFalse(_reads(ast.parse('from pcapkit.const.tcp.checksum import Checksum\n'
                                          'VALUE = Checksum(0)\n')))

    def test_every_reader_has_a_name(self) -> None:
        self.assertEqual(sorted(readers() - NAMES.keys() - CARRIERS.keys()), [],
                         'these packages read a checksum flag or declare __checksum__; give each '
                         'the name CHECKSUM_VERIFY documents it by in NAMES, or say in CARRIERS '
                         'why it has no checksum of its own')

    def test_every_entry_is_a_reader(self) -> None:
        self.assertEqual(sorted((NAMES.keys() | CARRIERS.keys()) - readers()), [])

    def test_the_documentation_names_each(self) -> None:
        text = documentation()
        missing = sorted({name for name in NAMES.values()
                          if not re.search(rf'(?<![\w-]){re.escape(name)}(?![\w-])', text)})
        self.assertEqual(missing, [], f'CHECKSUM_VERIFY in pcapkit/utilities/config.py does not '
                                      f'name these protocols, which read the checksum flags: {text!r}')

    def test_every_package_documented_is_a_reader(self) -> None:
        # NOTE: A word of the documentation naming a package, as SCTP would, names a reader;
        # a package's name is its directory's, without case or separators.
        packages = {re.sub('_', '', path.parent.name): path.parent.relative_to(PROTOCOLS).as_posix()
                    for path in PROTOCOLS.glob('*/*/__init__.py')}
        words = {re.sub('-', '', word).lower() for word in re.findall(r'(?<![\w-])[A-Z][\w-]*', documentation())}
        self.assertEqual(sorted({packages[word] for word in words & packages.keys()} - readers()), [],
                         'CHECKSUM_VERIFY in pcapkit/utilities/config.py names these packages, which read '
                         'neither checksum flag')


if __name__ == '__main__':
    unittest.main()
