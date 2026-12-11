# -*- coding: utf-8 -*-
"""GitHub issue #1364: re-registering a stored module descriptor keeps it.

Without the fix, ``ProtocolBase.register`` and the ``Internet``, ``Link``,
``Transport``, ``SCTP`` (keyed by PPID), ``Frame`` and ``PCAPNG`` overrides
resolve a :class:`~pcapkit.corekit.module.ModuleDescriptor` argument to its
class before comparing it with the stored entry, so handing back the stored
descriptor itself warns of an overwrite and replaces the deferred entry with
the class. The registrars compare first: the stored entry, or a descriptor
equal to it, is a silent no-op that keeps the stored object, while a different
entry still warns. ``Extractor.register_dumper`` is pinned alongside; #1376
keeps its shipped descriptors.

Every registry is process-wide, so each case runs under
:func:`unittest.mock.patch.dict`. Classes are imported inside each test, after
:func:`~tests._support.reimport_once_per_class`.

"""

import importlib
import unittest
import warnings
from unittest import mock

from tests._support import reimport_once_per_class

#: ``(module, class)`` for each registrar, picked so its ``__proto__`` ships
#: module descriptors. IPv4 and Ethernet reach the ``Internet`` and ``Link``
#: overrides; there is no class whose populated ``__proto__`` reaches
#: ``ProtocolBase.register`` itself, so that one is exercised on a scratch
#: subclass in its own test.
SITES = (
    ('pcapkit.protocols.internet.ipv4.protocol', 'IPv4'),
    ('pcapkit.protocols.link.ethernet.protocol', 'Ethernet'),
    ('pcapkit.protocols.transport.tcp.protocol', 'TCP'),
    ('pcapkit.protocols.transport.udp.protocol', 'UDP'),
    ('pcapkit.protocols.transport.sctp.protocol', 'SCTP'),
    ('pcapkit.protocols.misc.pcap.frame.protocol', 'Frame'),
    ('pcapkit.protocols.misc.pcapng.protocol', 'PCAPNG'),
)


class TestRegistryStoredDescriptor(unittest.TestCase):
    """Pin when a protocol registrar warns about a stored descriptor."""

    def setUp(self) -> None:
        # Reads the shipped descriptor in Extractor.__output__['json'], which any class that
        # dumps on a shared import has already swapped for its dumper class.
        reimport_once_per_class(self, restore=True)

    def _count(self, call, *args) -> int:  # type: ignore[no-untyped-def]
        """Run ``call(*args)`` and return how many registry warnings it raised."""
        from pcapkit.utilities.warnings import RegistryWarning

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            call(*args)
        return sum(issubclass(item.category, RegistryWarning) for item in caught)

    def _each_site(self, check):  # type: ignore[no-untyped-def]
        """Run ``check(register, registry)`` for every site, each in its own ``subTest``."""
        from pcapkit.corekit.module import ModuleDescriptor

        for module, name in SITES:
            cls = getattr(importlib.import_module(module), name)
            registry = cls.__proto__
            self.assertTrue(any(isinstance(value, ModuleDescriptor) for value in registry.values()), name)
            with self.subTest(site=name), mock.patch.dict(registry):
                check(cls.register, registry)

    def test_reregistering_the_stored_descriptor_is_silent(self) -> None:
        from pcapkit.corekit.module import ModuleDescriptor

        def check(register, registry):  # type: ignore[no-untyped-def]
            for code, value in list(registry.items()):
                if not isinstance(value, ModuleDescriptor):
                    continue
                self.assertEqual(self._count(register, code, value), 0, code)
                self.assertIs(registry[code], value)
                # An equal descriptor built afresh is the same entry, and the
                # stored object is kept.
                self.assertEqual(self._count(register, code, ModuleDescriptor(*value)), 0, code)
                self.assertIs(registry[code], value)
        self._each_site(check)

    def test_reregistering_the_stored_class_is_silent(self) -> None:
        def check(register, registry):  # type: ignore[no-untyped-def]
            code, value = next(iter(registry.items()))
            klass = value.klass
            self.assertEqual(self._count(register, code, klass), 1)
            self.assertIs(registry[code], klass)
            self.assertEqual(self._count(register, code, klass), 0)
            self.assertIs(registry[code], klass)
        self._each_site(check)

    def test_a_different_entry_still_warns(self) -> None:
        from pcapkit.corekit.module import ModuleDescriptor
        from pcapkit.protocols.misc.raw.protocol import Raw

        def check(register, registry):  # type: ignore[no-untyped-def]
            code = next(iter(registry))
            other = ModuleDescriptor('pcapkit.protocols.misc.raw.protocol', 'Raw')
            self.assertEqual(self._count(register, code, other), 1)
            self.assertIs(registry[code], Raw)
        self._each_site(check)

    def test_an_invalid_entry_equal_to_a_descriptor_still_raises(self) -> None:
        from pcapkit.utilities.exceptions import RegistryError

        def check(register, registry):  # type: ignore[no-untyped-def]
            code, value = next(iter(registry.items()))
            with self.assertRaisesRegex(RegistryError, r'^protocol must be a class, not '):
                register(code, tuple(value))
            self.assertIs(registry[code], value)
        self._each_site(check)

    def test_protocol_base_register_keeps_the_stored_descriptor(self) -> None:
        from pcapkit.corekit.module import ModuleDescriptor
        from pcapkit.protocols.misc.raw.protocol import Raw

        descriptor = ModuleDescriptor('pcapkit.protocols.misc.raw.protocol', 'Raw')
        scratch = type('W1364Raw', (Raw,), {'__proto__': {1: descriptor}})
        self.assertEqual(self._count(scratch.register, 1, descriptor), 0)
        self.assertIs(scratch.__proto__[1], descriptor)
        self.assertEqual(self._count(scratch.register, 1, ModuleDescriptor(*descriptor)), 0)
        self.assertIs(scratch.__proto__[1], descriptor)
        other = ModuleDescriptor('pcapkit.protocols.misc.no_payload.protocol', 'NoPayload')
        self.assertEqual(self._count(scratch.register, 1, other), 1)
        self.assertIs(scratch.__proto__[1], other.klass)

    def test_register_dumper_keeps_the_stored_descriptor(self) -> None:
        from pcapkit.corekit.module import ModuleDescriptor
        from pcapkit.foundation.extraction import Extractor

        with mock.patch.dict(Extractor.__output__):
            entry = Extractor.__output__['json']
            self.assertIsInstance(entry[0], ModuleDescriptor)
            self.assertEqual(self._count(Extractor.register_dumper, 'json', *entry), 0)
            self.assertIs(Extractor.__output__['json'][0], entry[0])


if __name__ == '__main__':
    unittest.main()
