# -*- coding: utf-8 -*-
"""A protocol class named for a version of another protocol class subclasses it (#3624).

Members of a protocol family share a base by name, as IPv4 and IPv6 share ``IP``
(``Grouping by Name`` in
``docs/source/contributing/conventions/protocol-family-grouping.rst``). Ruled on
#3601: a protocol class named ``<X>v<N>``, ``<X>ng`` or ``<X><N>``, where a
protocol class ``<X>`` exists, subclasses ``<X>``. ``POP3`` passes, as no ``POP``
class exists.

"""
from __future__ import annotations

import importlib
import importlib.util
import pkgutil
import re
import unittest

#: Test tier (#1958): checks how the protocol classes are named and parented, a
#: question about the tree.
__tier__ = 'LATEST'

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)

#: Suffixes naming a version of a protocol: ``v`` and a number, ``ng``, or a number.
SUFFIXES = (r'v\d+', r'ng', r'\d+')


def protocol_classes() -> 'dict[str, list[type]]':
    """Return the protocol classes each ``protocol`` module under :mod:`pcapkit.protocols` defines, by name."""
    import pcapkit.protocols  # pylint: disable=import-outside-toplevel
    from pcapkit.protocols.protocol import ProtocolBase  # pylint: disable=import-outside-toplevel

    def refuse(name: 'str') -> 'None':
        raise ImportError(f'cannot walk {name}')

    classes = {}  # type: dict[str, list[type]]
    for info in pkgutil.walk_packages(pcapkit.protocols.__path__, 'pcapkit.protocols.', onerror=refuse):
        if info.name.rpartition('.')[2] != 'protocol':
            continue
        module = importlib.import_module(info.name)
        for name, value in vars(module).items():
            if isinstance(value, type) and issubclass(value, ProtocolBase) and value.__module__ == module.__name__:
                classes.setdefault(name, []).append(value)
    return classes


def family_pairs(classes: 'dict[str, list[type]]') -> 'set[tuple[str, str]]':
    """Return each ``(member, family)`` pair of names the suffixes give, where both are classes."""
    pairs = set()  # type: set[tuple[str, str]]
    for name in classes:
        for suffix in SUFFIXES:
            match = re.fullmatch(rf'(.+?){suffix}', name)
            if match is not None and match.group(1) in classes:
                pairs.add((name, match.group(1)))
    return pairs


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class ProtocolFamilyNameTests(unittest.TestCase):
    """Each versioned protocol class subclasses the protocol class its name gives."""

    classes: 'dict[str, list[type]]'
    pairs: 'set[tuple[str, str]]'

    @classmethod
    def setUpClass(cls) -> 'None':
        cls.classes = protocol_classes()
        cls.pairs = family_pairs(cls.classes)

    def test_the_walk_reaches_every_layer(self) -> 'None':
        # a pair from each layer the families span, so the check below cannot pass on nothing
        for pair in (('LinuxSLL2', 'LinuxSLL'), ('IPv4', 'IP'), ('IGMPv3', 'IGMP'), ('HTTPv2', 'HTTP'),
                     ('OSPFv3', 'OSPF'), ('DHCPv6', 'DHCP')):
            with self.subTest(pair=pair):
                self.assertIn(pair, self.pairs)

    def test_a_versioned_name_subclasses_its_family(self) -> 'None':
        outside = sorted(f'{member} does not subclass {family}' for member, family in self.pairs
                         if not all(any(issubclass(klass, base) for base in self.classes[family])
                                    for klass in self.classes[member]))
        self.assertEqual(outside, [])

    def test_a_name_with_no_family_class_is_not_checked(self) -> 'None':
        self.assertIn('POP3', self.classes)
        self.assertNotIn('POP', self.classes)
        self.assertFalse(any(member == 'POP3' for member, _ in self.pairs))


if __name__ == '__main__':
    unittest.main()
