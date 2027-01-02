# -*- coding: utf-8 -*-
"""GitHub issue #4502: ``register`` on a flag registry answers the same after ``get``.

A flag registry's ``_missing_`` caches each composite pseudo-member it builds in
``_value2member_map_``, the table
:meth:`~pcapkit.corekit.enum.EnumRegistry.register` tested for a duplicate. So
without the fix, ``CloseReason.get(0x60000)`` made ``register(0x60000, ...)``
fail as "already registered ... as None", and ``Flags.get(0x3)`` made
``register(0x3, ...)`` fail as "already registered ... as 'SYN|FIN'", although a
fresh interpreter mints both. A registered member is in ``_member_map_`` under
some name, and a composite is not unless ``aenum.extend_enum`` aliased a name to
it, on :mod:`enum` and :mod:`aenum` alike, so that is what the fix tests instead.
:meth:`~pcapkit.corekit.enum.EnumRegistry.register_alias` shares the test, and
made the name an alias of the composite where a fresh interpreter refuses it.
A mint also drops each other cached composite holding its bits, which was named
without the new member, as ``CloseReason.get(0x201)`` before
``register(0x200, ...)``.

"""

from __future__ import annotations

import enum
import importlib
import re
import unittest
from typing import TYPE_CHECKING

import aenum

from tests._support import isolate_modules, purge_modules

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): exercises enum machinery, whose flag composites differ by
#: interpreter: stdlib names one ``'A|B'`` from Python 3.11 and :obj:`None`
#: before it, where :mod:`aenum` names it ``'A|B'`` on each.
__tier__ = 'ALL'

__all__ = ['RegisterAfterGetTests', 'RegisterAliasAfterGetTests', 'RegisteredMemberTests']

#: ``(module, class, value, name)``: a value each registry's ``_missing_`` builds a
#: composite for and no member carries. ``0x60000`` is outside every bit
#: :class:`~pcapkit.const.l2f.close_reason.CloseReason` names, so its composite has
#: no name; ``0x3`` is ``SYN|FIN`` on :class:`~pcapkit.const.tcp.flags.Flags`.
CASES = (
    ('pcapkit.const.l2f.close_reason', 'CloseReason', 0x60000, 'probe_4502'),
    ('pcapkit.const.tcp.flags', 'Flags', 0x3, 'synfin_4502'),
)

#: The modules of the registries the tests grow. Their classes hold all the state
#: a ``get`` or a ``register`` writes, and :func:`~tests._support.purge_modules`
#: takes only a name and its submodules, which these have none of, so a purge of
#: these re-imports two modules. Purging the whole package re-imported all of it
#: for each test, mint and subtest, and the generations left behind exhausted
#: GraalPy's heap (#4514).
REGISTRIES = tuple(module for module, *_ in CASES)


def _load(module: 'str', name: 'str') -> 'Any':
    """Import ``module`` afresh and return its registry ``name``."""
    return getattr(importlib.import_module(module), name)


def _isolate_registries(test: 'unittest.TestCase') -> None:
    """Purge :data:`REGISTRIES` for ``test``, and put back the modules it found.

    Each is imported first, so what goes back is the module the rest of
    :mod:`pcapkit` took its class from, and a class ``test`` grows is reachable
    from ``test`` alone, under :mod:`unittest` as well as :program:`pytest`.
    A purge left in place split each later module of a plain-unittest run
    between the import it loaded with and a fresh one (#4514).

    """
    for module in REGISTRIES:
        importlib.import_module(module)
    isolate_modules(test, REGISTRIES)


def _mint(module: 'str', name: 'str', value: 'int', member: 'str',
          lookup_first: 'bool') -> 'tuple[Any, ...]':
    """Register ``value`` as ``member`` on a fresh registry, optionally after ``get``.

    Returns what a caller can observe of the result, so a fresh call and one
    after ``get`` compare equal exactly when they give the same answer.

    """
    purge_modules(REGISTRIES)
    registry = _load(module, name)
    if lookup_first:
        registry.get(value)
    minted = registry.register(value, member)
    return (minted.name, int(minted), registry.get(value) is minted,
            registry.__members__.get(member) is minted, member in registry._member_names_)


class RegisterAfterGetTests(unittest.TestCase):
    """``register`` mints what ``get`` only composed, and still refuses a member."""

    def setUp(self) -> None:
        # Per test, not per class (``reimport_once_per_class``): each test grows the
        # registries, and a ``get`` in one caches the composite the next one reads.
        _isolate_registries(self)

    def test_register_after_get_matches_a_fresh_register(self) -> None:
        for module, name, value, member in CASES:
            with self.subTest(registry=name, value=hex(value)):
                fresh = _mint(module, name, value, member, lookup_first=False)
                after_get = _mint(module, name, value, member, lookup_first=True)
                self.assertEqual(after_get, fresh)
                self.assertEqual(fresh[:4], (member, value, True, True))

    def test_get_returns_the_minted_member_not_the_composite(self) -> None:
        for module, name, value, member in CASES:
            with self.subTest(registry=name, value=hex(value)):
                registry = _load(module, name)
                composite = registry.get(value)
                self.assertNotIn(composite.name, registry.__members__)
                minted = registry.register(value, member)
                self.assertIsNot(minted, composite)
                self.assertIs(registry.get(value), minted)
                self.assertIs(registry(value), minted)
                self.assertIs(registry[member], minted)

    def test_a_registered_value_is_still_refused(self) -> None:
        from pcapkit.const.l2f.close_reason import CloseReason
        from pcapkit.const.tcp.flags import Flags

        for registry, value, existing in ((CloseReason, 0x1, 'Authentication_failed'),
                                          (Flags, 0x1, 'FIN')):
            with self.subTest(registry=registry.__name__, value=value):
                registry.get(value)
                with self.assertRaisesRegex(ValueError, f'as {existing!r}; use'):
                    registry.register(value, 'refused_4502')
                self.assertNotIn('refused_4502', registry.__members__)

    def test_a_minted_composite_value_is_refused_by_its_name(self) -> None:
        for module, name, value, member in CASES:
            with self.subTest(registry=name, value=hex(value)):
                registry = _load(module, name)
                registry.get(value)
                registry.register(value, member)
                with self.assertRaisesRegex(ValueError, f'as {member!r}; use'):
                    registry.register(value, 'again_4502')

    def test_a_failed_mint_keeps_the_composite(self) -> None:
        from pcapkit.const.tcp.flags import Flags

        composite = Flags.get(0x9)
        with self.assertRaisesRegex(ValueError, "'FIN' already in use"):
            Flags.register(0x9, 'FIN')
        self.assertIs(Flags._value2member_map_[0x9], composite)
        self.assertIs(Flags.get(0x9), composite)

    def test_a_mint_renames_the_composites_holding_its_bits(self) -> None:
        # ``CloseReason`` alone: ``tcp.Flags`` names every bit its range allows.
        from pcapkit.const.l2f.close_reason import CloseReason

        first = CloseReason.get(0x1)
        stale = CloseReason.get(0x201)
        self.assertNotIn('X_4502', str(stale.name).split('|'))
        CloseReason.register(0x200, 'X_4502')
        self.assertIn('X_4502', str(CloseReason.get(0x201).name).split('|'))
        # A registered member is not a composite, so it stays.
        self.assertIs(CloseReason.get(0x1), first)


class RegisterAliasAfterGetTests(unittest.TestCase):
    """``register_alias`` refuses what ``get`` only composed, as a fresh one does."""

    def setUp(self) -> None:
        # Per test, not per class: as :class:`RegisterAfterGetTests`.
        _isolate_registries(self)

    def test_register_alias_refuses_a_composite(self) -> None:
        for module, name, value, _ in CASES:
            for lookup_first in (False, True):
                with self.subTest(registry=name, value=hex(value), lookup_first=lookup_first):
                    purge_modules(REGISTRIES)
                    registry = _load(module, name)
                    if lookup_first:
                        registry.get(value)
                    with self.assertRaisesRegex(ValueError, 'is not a registered'):
                        registry.register_alias(value, 'alias_4502')
                    self.assertNotIn('alias_4502', registry.__members__)

    def test_register_alias_still_aliases_a_member(self) -> None:
        from pcapkit.const.tcp.flags import Flags

        Flags.get(0x1)
        self.assertIs(Flags.register_alias(0x1, 'fin_4502'), Flags.FIN)

    def test_register_refuses_a_composite_extend_enum_named(self) -> None:
        from pcapkit.const.tcp.flags import Flags

        composite = Flags.get(0x3)
        aenum.extend_enum(Flags, 'synfin_4502', 0x3)
        self.assertIs(Flags.__members__['synfin_4502'], composite)
        with self.assertRaisesRegex(ValueError, re.escape("on Flags as 'SYN|FIN'; use")):
            Flags.register(0x3, 'other_4502')
        self.assertNotIn('other_4502', Flags.__members__)

    def test_register_alias_aliases_a_composite_extend_enum_named(self) -> None:
        from pcapkit.const.tcp.flags import Flags

        composite = Flags.get(0x3)
        aenum.extend_enum(Flags, 'synfin_4502', 0x3)
        self.assertIs(Flags.register_alias(0x3, 'alias_4502'), composite)
        self.assertIs(Flags.__members__['alias_4502'], composite)


class RegisteredMemberTests(unittest.TestCase):
    """The membership test, on a local flag registry over each enum library."""

    def test_only_members_reachable_by_name_count(self) -> None:
        from pcapkit.corekit.enum import EnumRegistry, _registered_member

        for base in (enum.IntFlag, aenum.IntFlag):
            class Local(EnumRegistry, base):  # type: ignore[valid-type,misc]
                A = 1
                B = 2
                AB = 3
                D = 8

            with self.subTest(base=base.__module__):
                composite = Local(5)
                self.assertIs(Local._value2member_map_[5], composite)
                self.assertIsNone(_registered_member(Local, 5))
                self.assertIs(_registered_member(Local, 1), Local.A)
                # A multi-bit member is left out of ``_member_names_`` from 3.11.
                self.assertIs(_registered_member(Local, 3), Local.AB)
                self.assertIsNone(_registered_member(Local, 4))
                # ``extend_enum`` aliases a name to the cached composite from 3.11.
                Local(9)
                aenum.extend_enum(Local, 'AD', 9)
                self.assertIs(_registered_member(Local, 9), Local._member_map_['AD'])

    def test_register_mints_over_a_composite_on_each_library(self) -> None:
        from pcapkit.corekit.enum import EnumRegistry

        for base in (enum.IntFlag, aenum.IntFlag):
            class Local(EnumRegistry, base):  # type: ignore[valid-type,misc]
                A = 1
                B = 2
                AB = 3

            with self.subTest(base=base.__module__):
                composite = Local(5)
                minted = Local.register(5, 'AC')
                self.assertIsNot(minted, composite)
                self.assertIs(Local(5), minted)
                with self.assertRaisesRegex(ValueError, "as 'AB'; use"):
                    Local.register(3, 'other')

    def test_a_mint_renames_composites_on_each_library(self) -> None:
        from pcapkit.corekit.enum import EnumRegistry

        for base in (enum.IntFlag, aenum.IntFlag):
            class Local(EnumRegistry, base):  # type: ignore[valid-type,misc]
                A = 1
                B = 2
                AB = 3
                D = 8

            with self.subTest(base=base.__module__):
                Local(0x201)
                apart = Local(0x9)
                Local.register(0x200, 'X')
                # ``repr`` rather than ``name``: a stdlib composite has no name before 3.11.
                self.assertIn('X', repr(Local(0x201)))
                self.assertIs(Local._value2member_map_[0x9], apart)
                self.assertIs(Local._value2member_map_[0x3], Local.AB)


if __name__ == '__main__':
    unittest.main()
