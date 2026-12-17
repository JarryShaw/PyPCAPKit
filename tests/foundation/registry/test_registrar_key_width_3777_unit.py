# -*- coding: utf-8 -*-
"""A registrar refuses a bare ``int`` its field cannot hold (GitHub issue #3777).

``_check_code`` checked a key's type alone, so ``register_udp(70000, Raw)`` and
``register_udp(-1, Raw)`` landed in ``UDP.__proto__``, where no 16-bit port can
match them. Each class owning a ``__proto__`` keyed by a bare ``int`` declares the
width of the field the key is read from as ``__proto_bits__``, and ``_check_code``
refuses a key outside it before any registry is written.

* :class:`RegistrarWidthTests` -- each wrapper registrar refuses one past the top
  and ``-1``, leaving every registry as it was (#2268), names the registry and its
  range, and takes ``0`` and the top; one no enum names refuses any key but a bare
  ``int`` too, ``2.0`` included (#2511).
* :class:`ProtocolCodeWidthTests` -- ``register_protocol_code``, the ``code=``
  path, does the same. For a registry no enum names it refuses only a key no
  frame can carry, one equal to no ``int`` in the field, and registers any other
  as given, as ruled in review of #3785 (#3777); it leaves one whose owner
  declares neither unchecked.
* :class:`WidthDeclarationTests` -- the declarations, against the fields' RFCs.

"""
from __future__ import annotations

import enum
import functools
import importlib
import importlib.util
import re
import socket
import unittest
import warnings
from decimal import Decimal
from fractions import Fraction
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Callable

#: Test tier (#1958): a pure-Python guard sweep over the registrars.
__tier__ = 'LATEST'

HAS_RUNTIME = all(importlib.util.find_spec(name) is not None
                  for name in ('tbtrim', 'aenum', 'chardet', 'dictdumper'))

TCP = 'pcapkit.protocols.transport.tcp.protocol:TCP'
UDP = 'pcapkit.protocols.transport.udp.protocol:UDP'
DCCP = 'pcapkit.protocols.transport.dccp.protocol:DCCP'
SCTP = 'pcapkit.protocols.transport.sctp.protocol:SCTP'
IPX = 'pcapkit.protocols.internet.ipx.protocol:IPX'
MPLS = 'pcapkit.protocols.link.mpls.protocol:MPLS'
LOOPBACK = 'pcapkit.protocols.link.loopback.protocol:Loopback'
FRAD = 'pcapkit.protocols.link.frad.protocol:FRAD'
NETLINK = 'pcapkit.protocols.link.netlink.protocol:Netlink'

#: Each owner of a ``__proto__`` keyed by a bare ``int``: the width in bits of the
#: field the key is read from, and the enum whose members it takes as well, if any.
OWNERS = {
    TCP: (16, 'AppType'),                     # RFC 9293 s3.1, Source and Destination Port
    UDP: (16, 'AppType'),                     # RFC 768, Source and Destination Port
    DCCP: (16, 'AppType'),                    # RFC 4340 s5.1, Source and Destination Ports
    SCTP: (32, 'PayloadProtocolIdentifier'),  # RFC 9260 s3.3.1, Payload Protocol Identifier
    IPX: (8, 'Packet'),                       # the one-octet Packet Type at offset 5
    MPLS: (20, 'Label'),                      # RFC 3032 s2.1, Label (#3788)
    LOOPBACK: (32, None),                     # LINKTYPE_NULL's 4-octet address family
    FRAD: (8, None),                          # RFC 2427 s3, the one-octet NLPID
    NETLINK: (16, None),                      # RFC 3549 s2.3.2, Type
}

#: Each wrapper registrar taking a bare ``int``, the owners it writes, the first
#: being the one a refusal names, and the keywords it needs.
REGISTRARS = (
    ('register_tcp', (TCP,), {}),
    ('register_udp', (UDP,), {}),
    ('register_dccp', (DCCP,), {}),
    ('register_apptype', (TCP, UDP), {'transport': ['tcp', 'udp']}),
    ('register_sctp', (SCTP,), {}),
    ('register_ipx', (IPX,), {}),
    ('register_mpls', (MPLS,), {}),
    ('register_loopback', (LOOPBACK,), {}),
    ('register_frad', (FRAD,), {}),
    ('register_netlink', (NETLINK,), {}),
)

#: Each owner of a ``__proto__`` no enum names, so keyed by a number alone.
KINDLESS = tuple(owner for owner, (_, kind) in OWNERS.items() if kind is None)


class Past(enum.IntEnum):
    """An :class:`int` enum member one past each width here."""

    OCTET = 1 << 8
    SHORT = 1 << 16
    WORD = 1 << 32


class Plain(enum.Enum):
    """An enum member that is not an :class:`int`, though its value is one."""

    TWO = 2


class Index:
    """An object linked to ``2`` by :meth:`~object.__index__` alone."""

    def __index__(self) -> 'int':
        return 2

    def __repr__(self) -> 'str':
        return 'Index()'


def resolve(path: 'str') -> 'type':
    module, _, name = path.partition(':')
    return getattr(importlib.import_module(module), name)


def shown(code: 'object') -> 'str':
    """How a refusal names ``code``, escaped for a pattern."""
    if isinstance(code, enum.Enum):
        return re.escape(f'a member of {type(code).__name__}: {code!r}')
    return re.escape(repr(code))


def refusal(owner: 'str', code: 'object') -> 'str':
    """The message ``code`` is refused with at ``owner``'s registry, as a full-match
    pattern."""
    bits, kind = OWNERS[owner]
    top = (1 << bits) - 1
    alt = '' if kind is None else f' or a member of {kind}'
    name = resolve(owner).__name__
    return rf'^{name}: code must be an int from 0 to {top}{alt}, not {shown(code)}$'


def tables() -> 'dict[tuple[str, str], dict]':
    """Every registry the registrars here write: each owner's class-level maps,
    ``ProtocolBase``'s own, the by-name registry and the name leases."""
    from pcapkit.foundation.registry.protocols import protocol as reg_protocol
    from pcapkit.protocols.protocol import ProtocolBase

    found = {('ProtocolBase', '__proto__'): vars(ProtocolBase)['__proto__'],
             ('ProtocolBase', '__registry__'): ProtocolBase.__registry__,
             ('registrars', '_CODE_LEASES'): reg_protocol._CODE_LEASES,
             ('registrars', '_NAME_LEASES'): reg_protocol._NAME_LEASES}
    for path in OWNERS:
        for attr, value in vars(resolve(path)).items():
            if isinstance(value, dict):
                found[(path, attr)] = value
    return found


def snapshot(table: 'dict') -> 'dict':
    # NOTE: ``_NAME_LEASES`` holds a list per name, which a registration appends to in place.
    return {key: list(value) if isinstance(value, list) else value for key, value in table.items()}


class WidthTestCase(unittest.TestCase):
    """Puts every registry back as it was after each test."""

    def setUp(self) -> 'None':
        registries = tables()
        before = {key: snapshot(table) for key, table in registries.items()}

        def restore() -> 'None':
            for key, table in registries.items():
                table.clear()
                table.update(before[key])

        self.addCleanup(restore)

    def _assert_refused(self, call: 'Callable[[], object]', pattern: 'str') -> 'None':
        """``call`` raises :exc:`RegistryError` matching ``pattern``, and writes nothing."""
        from pcapkit.utilities.exceptions import RegistryError

        registries = tables()
        before = {key: snapshot(table) for key, table in registries.items()}
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            with self.assertRaisesRegex(RegistryError, pattern):
                call()
        for key, table in registries.items():
            self.assertEqual(snapshot(table), before[key], f'{key} changed')


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class RegistrarWidthTests(WidthTestCase):

    def test_a_key_past_the_field_is_refused_and_writes_nothing(self) -> 'None':
        """One past the top and ``-1``, and the issue's ``70000`` for a 16-bit field."""
        from pcapkit.foundation.registry import protocols as registrars
        from pcapkit.protocols.misc.raw.protocol import Raw

        for name, owners, extra in REGISTRARS:
            bits, _ = OWNERS[owners[0]]
            for code in (1 << bits, -1) + ((70000,) if bits == 16 else ()):
                with self.subTest(registrar=name, code=code):
                    call = functools.partial(getattr(registrars, name), code, Raw, **extra)
                    self._assert_refused(call, refusal(owners[0], code))

    def test_zero_and_the_top_are_accepted(self) -> 'None':
        from pcapkit.foundation.registry import protocols as registrars
        from pcapkit.protocols.misc.raw.protocol import Raw

        for name, owners, extra in REGISTRARS:
            bits, _ = OWNERS[owners[0]]
            for code in (0, (1 << bits) - 1):
                with self.subTest(registrar=name, code=code):
                    with warnings.catch_warnings():
                        warnings.simplefilter('ignore')
                        getattr(registrars, name)(code, Raw, **extra)
                    for owner in owners:
                        self.assertIs(vars(resolve(owner))['__proto__'][code], Raw)

    def test_a_registry_no_enum_names_refuses_any_key_but_a_bare_int(self) -> 'None':
        """Its registrar takes a bare ``int`` alone (#2511), whatever ``code=`` takes."""
        from pcapkit.foundation.registry import protocols as registrars
        from pcapkit.protocols.misc.raw.protocol import Raw

        for name, owners, _ in REGISTRARS:
            if owners[0] not in KINDLESS:
                continue
            owner = resolve(owners[0]).__name__
            for code in (True, socket.AF_INET, 2.0, Decimal(2), Fraction(4, 2), complex(2)):
                with self.subTest(registrar=name, code=code):
                    self._assert_refused(functools.partial(getattr(registrars, name), code, Raw),
                                         rf'^{owner}: code must be an int, not {shown(code)}$')


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class ProtocolCodeWidthTests(WidthTestCase):
    """The ``code=`` path: as the owner's registrar where an enum names the registry."""

    def test_a_key_past_the_field_is_refused_and_writes_nothing(self) -> 'None':
        from pcapkit.foundation.registry.protocols import register_protocol_code
        from pcapkit.protocols.misc.raw.protocol import Raw

        for owner, (bits, _) in OWNERS.items():
            destination = resolve(owner)
            for code in (1 << bits, -1):
                with self.subTest(destination=destination.__name__, code=code):
                    self._assert_refused(
                        lambda dest=destination, key=code: register_protocol_code(Raw, {dest: key}),
                        refusal(owner, code))

    def test_zero_and_the_top_are_accepted(self) -> 'None':
        from pcapkit.foundation.registry.protocols import register_protocol_code
        from pcapkit.protocols.misc.raw.protocol import Raw

        for owner, (bits, _) in OWNERS.items():
            destination = resolve(owner)
            for code in (0, (1 << bits) - 1):
                with self.subTest(destination=destination.__name__, code=code):
                    with warnings.catch_warnings():
                        warnings.simplefilter('ignore')
                        register_protocol_code(Raw, {destination: code})
                    self.assertIs(vars(destination)['__proto__'][code], Raw)

    def test_a_bad_later_key_leaves_the_earlier_ones_unregistered(self) -> 'None':
        """Every target is checked before any is registered (#2268)."""
        from pcapkit.foundation.registry.protocols import register_protocol_code
        from pcapkit.protocols.misc.raw.protocol import Raw

        udp, tcp = resolve(UDP), resolve(TCP)
        self._assert_refused(lambda: register_protocol_code(Raw, [{udp: 0xFFFF}, {tcp: 0x10000}]),
                             refusal(TCP, 0x10000))

    def test_a_registry_no_enum_names_registers_a_key_an_int_in_it_equals(self) -> 'None':
        """Registered as given, and found by the ``int`` it equals, though its registrar
        refuses each one, as ruled in review of #3785 (#3777)."""
        from pcapkit.foundation.registry.protocols import register_protocol_code
        from pcapkit.protocols.misc.raw.protocol import Raw

        for owner in KINDLESS:
            destination = resolve(owner)
            table = vars(destination)['__proto__']
            top = (1 << OWNERS[owner][0]) - 1
            cases = ((True, 1), (socket.AF_INET, 2), (2.0, 2), (Decimal(2), 2), (Fraction(4, 2), 2),
                     (complex(2), 2), (float(top), top))
            for code, value in cases:
                with self.subTest(destination=destination.__name__, code=code):
                    # NOTE: a dict keeps the key it holds for an equal one, so drop that first.
                    for stored in [key for key in table if key == value]:
                        del table[stored]
                    with warnings.catch_warnings():
                        warnings.simplefilter('ignore')
                        register_protocol_code(Raw, {destination: code})
                    self.assertIs(table[value], Raw)
                    found = [key for key in table if key == value]
                    self.assertEqual(len(found), 1)
                    self.assertIs(found[0], code)

    def test_a_registry_no_enum_names_refuses_a_key_no_frame_carries(self) -> 'None':
        """One equal to no ``int`` in the field, an ``int`` enum member outside it
        included, naming the registry and its range."""
        from pcapkit.foundation.registry.protocols import register_protocol_code
        from pcapkit.protocols.misc.raw.protocol import Raw

        for owner in KINDLESS:
            destination = resolve(owner)
            bits, _ = OWNERS[owner]
            cases = ('2', 2.5, Plain.TWO, Index(), float('nan'), float('inf'), complex(2, 1), [2],
                     -1, 1 << bits, float(1 << bits), Past(1 << bits))
            for code in cases:
                with self.subTest(destination=destination.__name__, code=code):
                    self._assert_refused(
                        lambda dest=destination, key=code: register_protocol_code(Raw, {dest: key}),
                        refusal(owner, code))

    def test_an_owner_declaring_neither_is_not_checked(self) -> 'None':
        """``ProtocolBase``'s map, which ``Raw`` shares, declares no pairing and no
        width, so its key passes and the call is refused at the later one alone."""
        from pcapkit.foundation.registry.protocols import register_protocol_code
        from pcapkit.protocols.misc.raw.protocol import Raw

        tcp = resolve(TCP)
        self._assert_refused(lambda: register_protocol_code(Raw, [{Raw: 1 << 40}, {tcp: 0x10000}]),
                             refusal(TCP, 0x10000))


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class WidthDeclarationTests(unittest.TestCase):

    def test_each_owner_declares_its_field_s_width(self) -> 'None':
        """Read from the class's own :func:`vars`, as ``_check_code`` reads it."""
        for owner, (bits, _) in OWNERS.items():
            with self.subTest(owner=owner):
                self.assertEqual(vars(resolve(owner)).get('__proto_bits__'), bits)

    def test_only_these_classes_declare_a_width(self) -> 'None':
        """A width dropped from one of them, or declared by another class, fails here."""
        import pkgutil

        import pcapkit.protocols as package
        from pcapkit.protocols.protocol import ProtocolBase

        # NOTE: the protocol packages import each protocol on first use (#2730).
        for info in pkgutil.walk_packages(package.__path__, 'pcapkit.protocols.'):
            if 'NotImplemented' not in info.name:
                importlib.import_module(info.name)
        found, pending = set(), [ProtocolBase]  # type: set[type], list[type]
        while pending:
            klass = pending.pop()
            if '__proto_bits__' in vars(klass):
                found.add(klass)
            pending.extend(klass.__subclasses__())
        self.assertEqual(found, set(map(resolve, OWNERS)))

    def test_an_owner_declaring_no_width_is_checked_by_type_alone(self) -> 'None':
        """``MH.__multicast__`` is keyed by a bare ``int`` too, but its classmethod
        refuses any its options' RFCs define no format for, so ``MH`` declares none."""
        from pcapkit.foundation.registry.protocols.protocol import _check_code
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.utilities.exceptions import RegistryError

        self.assertNotIn('__proto_bits__', vars(MH))
        _check_code(1 << 40, None, MH)
        with self.assertRaisesRegex(RegistryError, r'^MH: code must be an int, not True$'):
            _check_code(True, None, MH)


if __name__ == '__main__':
    unittest.main()
