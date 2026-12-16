# -*- coding: utf-8 -*-
"""Every class that declares a dispatch code is reachable under it.

GitHub issue #548 asks for this: asserting that every ``TransType`` member with an
implementing class is reachable through dispatch catches the next missing registration,
not just one.

:file:`test_dispatch_registry_unit.py` checks that the class each existing ``__proto__``
entry names can parse a packet, which cannot see a class nobody registered, such as
#436's :class:`~pcapkit.protocols.application.ospf.protocol.OSPF`. This module starts from
the class side: every :class:`~pcapkit.protocols.protocol.ProtocolBase` descendant whose
:meth:`~pcapkit.protocols.protocol.Protocol.index_member` returns an enum member *claims*
to be reachable under that code, and the claim is checked.

The registry a code belongs in is read off the enum type's own ``__proto_dest__``, the
declaration that backs ``code=`` (#570, #2392), so the audit and the registration
mechanism cannot drift apart: an enum type that declares one is audited here too.

A member is the class's own LinkType, EtherType, TransType or AppType member,
bar Netlink's ARPHRD type (#2627), whether or not anything dispatches it there,
so a claim nothing reaches is an entry in :data:`UNBOUND` giving the reason,
checked in both directions. AppType declares no ``__proto_dest__``, so a port
makes no claim.

Unit tier: nothing is parsed and no capture is read.


"""
from __future__ import annotations

import gc
import importlib.util
import pkgutil
import unittest
from typing import TYPE_CHECKING, NamedTuple

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a sweep over every indexed class, under its code.
__tier__ = 'LATEST'

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)

#: Claims nothing reaches, as ``(protocol, destination, found)``: why. Binding
#: one changes parsed output, and deletes its entry in the same change (#2649).
UNBOUND = {}  # type: dict[tuple[str, str, Any], str]


class Gap(NamedTuple):
    """One class that declares a code it cannot be reached under."""

    #: Fully qualified name of the class making the claim.
    protocol: 'str'
    #: ``__name__`` of the class owning the registry it should appear in.
    destination: 'str'
    #: The member its ``index_member()`` returned.
    code: 'Any'
    #: What the registry actually holds under that code, or :data:`None`.
    found: 'Any'


def _resolve(entry: 'Any') -> 'tuple[Any, Any]':
    """The ``(module, name)`` a registry entry names.

    An entry is either a
    :class:`~pcapkit.corekit.module.ModuleDescriptor` -- the lazy form the
    built-in tables use -- or an already-imported class.

    """
    module = getattr(entry, 'module', None)
    if module is not None:
        return module, getattr(entry, 'name', None)
    return getattr(entry, '__module__', None), getattr(entry, '__name__', None)


def _inherits_index(cls: 'type', module: 'Any', name: 'Any') -> 'bool':
    """Whether ``cls`` inherits its ``index_member()`` from the class ``module.name``."""
    if module is None or name is None:
        return False
    target = getattr(importlib.import_module(module), name, None)
    if not isinstance(target, type) or not issubclass(cls, target):
        return False
    return getattr(cls.index_member, '__func__', None) is getattr(target.index_member, '__func__', None)


def _descendants(cls: 'type') -> 'Any':
    """Every subclass of ``cls``, transitively."""
    for sub in cls.__subclasses__():
        yield sub
        yield from _descendants(sub)


def audit() -> 'tuple[list[Gap], int]':
    """Walk every indexed protocol class and report the ones nothing reaches.

    Returns:
        The gaps found, and how many reachable claims were verified -- the
        second number is what stops a silently-empty walk from passing as a
        clean audit.

    """
    import pcapkit.protocols as protopkg
    from pcapkit.protocols.protocol import ProtocolBase

    # Import every protocol module, or ``__subclasses__`` sees only whatever
    # this process happened to touch first.
    for info in pkgutil.walk_packages(protopkg.__path__, prefix='pcapkit.protocols.'):
        importlib.import_module(info.name)

    gaps = []  # type: list[Gap]
    checked = 0

    for cls in sorted(set(_descendants(ProtocolBase)),
                      key=lambda item: (item.__module__, item.__name__)):
        try:
            code = cls.index_member()  # type: ignore[call-arg]
        except Exception:  # pylint: disable=broad-except
            continue  # declares no code, so claims no reachability
        if code is None:
            continue  # an abstract base, reached by nothing

        descriptors = getattr(type(code), '__proto_dest__', None)
        if not descriptors:
            continue  # no registry is keyed by this enum type

        for destination in (descriptor.klass for descriptor in descriptors):
            entry = destination.__proto__.get(code)
            module, name = _resolve(entry) if entry is not None else (None, None)

            # Two spellings both count as reachable, for reasons that are
            # properties of the tables rather than of this audit:
            #
            # * the same *name*, because a built-in entry may name the package
            #   re-export rather than the defining module -- ``Frame.__proto__``
            #   holds ``pcapkit.protocols.link:Ethernet``, not
            #   ``pcapkit.protocols.link.ethernet.protocol:Ethernet``;
            # * a class this one inherits its ``index_member()`` from, because a
            #   member sharing its family base's index is parsed by the base and
            #   reported through its alias -- ``InARP`` by ``ARP``, ``DRARP`` by
            #   ``RARP`` (#2529).
            if name == cls.__name__ or _inherits_index(cls, module, name):
                checked += 1
                continue

            gaps.append(Gap(f'{cls.__module__}.{cls.__name__}',
                            destination.__name__, code, name))

    return gaps, checked


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class DispatchReachabilityTests(unittest.TestCase):
    """No protocol class declares a code that nothing dispatches."""

    def test_every_indexed_class_is_reachable_under_the_code_it_declares(self) -> None:
        """The invariant itself, over every class rather than a hand-picked few."""
        gaps, checked = audit()

        unrecorded = [gap for gap in gaps
                      if (gap.protocol, gap.destination, gap.found) not in UNBOUND]
        self.assertEqual(unrecorded, [], 'protocol classes declare codes nothing dispatches: '
                                         + '; '.join(f'{gap.protocol} says {gap.code!r} but '
                                                     f'{gap.destination}.__proto__ holds '
                                                     f'{gap.found!r}' for gap in unrecorded))

        # A walk that found nothing to check would also report no gaps, so pin
        # the measured claim count as a floor: each indexed class once per
        # destination its code's ``__proto_dest__`` names -- ``Frame`` and
        # ``PCAPNG`` for a ``LinkType`` code, ``Internet`` for a ``TransType``
        # one, ``Link`` for an ``EtherType`` one, ``LinuxSLL`` for Netlink's
        # ``ARPHRD`` one -- less the ``UNBOUND`` entries, with ``InARP`` and
        # ``DRARP`` reaching their family bases' entries.
        self.assertGreaterEqual(checked, 41)

    def test_unbound_entries_are_gaps_the_audit_finds(self) -> None:
        """The other direction: an entry whose claim is reached, or whose class,
        destination or holder moved, fails until it is deleted or rewritten.
        """
        gaps, _ = audit()

        found = {(gap.protocol, gap.destination, gap.found) for gap in gaps}
        self.assertEqual(sorted(set(UNBOUND) - found, key=repr), [])

    def test_the_audit_detects_a_code_that_nothing_dispatches(self) -> None:
        """The guard has teeth: inject a gap and confirm the audit reports it.

        Without this, a bug that made :func:`audit` return early -- an import
        that silently failed, an ``except`` that swallowed too much -- would
        leave a permanently green test asserting nothing at all.

        """
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.internet import Internet
        from pcapkit.protocols.link.link import Link

        # A class claiming a code nothing binds is exactly the shape this audit exists
        # to catch; the code is read off the table, so no later binding takes it.
        code = next(member for member in TransType if member not in Internet.__proto__)

        class Unreachable(Link):  # pylint: disable=abstract-method
            """Declares a code nothing binds, and is registered nowhere."""

            @classmethod
            def index_member(cls) -> 'Any':
                return code

        try:
            gaps, _ = audit()
            names = [gap.protocol for gap in gaps]
            self.assertTrue(any(name.endswith('Unreachable') for name in names),
                            f'audit missed the injected gap; reported {names}')
        finally:
            # ``__subclasses__`` holds a weak reference, but a class is a
            # reference cycle of its own, so it is only collected once nothing
            # in this frame names it *and* the cycle collector has run. Until
            # then the next audit on the shared import still sees it
            # (GitHub issue #1065).
            del Unreachable
            gc.collect()

    def test_transtype_l2tp_reaches_l2tpv3(self) -> None:
        """115 is reached, by the class that claims it (#2976).

        Issue #548 read the empty slot as an oversight. :rfc:`3931` §4.1.1 is
        what fills it: *"L2TPv3 over IP (both versions) utilizes the
        IANA-assigned IP protocol ID 115."* So 115 names the v3-over-IP header,
        which :class:`~pcapkit.protocols.link.l2tpv3.protocol.L2TPv3` implements
        and claims, and the audit checks that claim as any other.
        :class:`~pcapkit.protocols.link.l2tpv2.protocol.L2TPv2` and the family base
        claim UDP port 1701 instead (#2627), which makes no claim here.

        """
        from pcapkit.const.reg.apptype import UDP
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.internet import Internet
        from pcapkit.protocols.link.l2tp.protocol import L2TP
        from pcapkit.protocols.link.l2tpv2.protocol import L2TPv2
        from pcapkit.protocols.link.l2tpv3.protocol import L2TPv3

        self.assertEqual(_resolve(Internet.__proto__[TransType.L2TP]),
                         ('pcapkit.protocols.link.l2tpv3.protocol', 'L2TPv3'))
        self.assertIs(L2TPv3.index_member(), TransType.L2TP)
        self.assertEqual(L2TP.__index__(), int(UDP.l2tp))
        self.assertEqual(L2TPv2.__index__(), int(UDP.l2tp))

        gaps, _ = audit()
        self.assertNotIn(TransType.L2TP, [gap.code for gap in gaps])


if __name__ == '__main__':
    unittest.main()
