# -*- coding: utf-8 -*-
"""GitHub issue #3816: ``register_protocol_code`` writes nothing when a destination has no registry.

A destination with no ``register`` to write it with, such as ``object`` or another
class that is not a protocol, is refused with
:exc:`~pcapkit.utilities.exceptions.RegistryError` naming it, where looking ``register``
up raised :exc:`AttributeError` (#3817), and every registry is left as it was (#2268,
#3826). The key checks run first, so a key they refuse still raises ahead of such a
destination.

* :class:`UnwritableDestinationTests` -- a mapping, a list of mappings and a list
  holding inferred enum members, each with the destination first, in the middle and
  last, and the ``code`` class keyword.
* :class:`CheckOrderTests` -- a refused key still raises first, and the targets paired
  with the destination above register without it.

"""
from __future__ import annotations

import functools
import importlib.util
import unittest
import warnings
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any, Callable

#: Test tier (#1958): pure-Python registry bookkeeping, the same on every interpreter.
__tier__ = 'LATEST'

HAS_RUNTIME = all(importlib.util.find_spec(name) is not None
                  for name in ('tbtrim', 'aenum', 'chardet', 'dictdumper'))


class NoRegistry:
    """A class with no ``__proto__`` map and no ``register``."""


class MapOnly:
    """A class with a ``__proto__`` map but no ``register`` to write it with."""

    __proto__ = {}  # type: dict[Any, Any]


#: Destinations that cannot be written: the issue's ``object``, a class and an instance
#: with no registry, and a class whose map has no ``register``.
UNWRITABLE = (object, NoRegistry, NoRegistry(), MapOnly)


def destinations() -> 'tuple[type, ...]':
    """``UDP``, ``TCP``, ``Frame``, ``PCAPNG`` and ``Internet``, the registries written here."""
    from pcapkit.protocols.internet.internet import Internet
    from pcapkit.protocols.misc.pcap.frame.protocol import Frame
    from pcapkit.protocols.misc.pcapng.protocol import PCAPNG
    from pcapkit.protocols.transport.tcp.protocol import TCP
    from pcapkit.protocols.transport.udp.protocol import UDP

    return UDP, TCP, Frame, PCAPNG, Internet


def tables() -> 'dict[tuple[str, str], dict]':
    """Every registry a call here could write: each loaded protocol class's own
    ``__proto__``, the by-name registry and the name leases."""
    from pcapkit.foundation.registry.protocols import protocol as reg_protocol
    from pcapkit.protocols.protocol import ProtocolBase

    destinations()
    found = {('ProtocolBase', '__registry__'): ProtocolBase.__registry__,
             ('registrars', '_CODE_LEASES'): reg_protocol._CODE_LEASES,
             ('registrars', '_NAME_LEASES'): reg_protocol._NAME_LEASES}
    pending = [ProtocolBase]  # type: list[type]
    while pending:
        klass = pending.pop()
        table = vars(klass).get('__proto__')
        if isinstance(table, dict):
            found[(f'{klass.__module__}.{klass.__qualname__}', '__proto__')] = table
        pending.extend(klass.__subclasses__())
    return found


def snapshot(table: 'dict') -> 'dict':
    # NOTE: ``_NAME_LEASES`` holds a list per name, which a registration appends to in place.
    return {key: list(value) if isinstance(value, list) else value for key, value in table.items()}


def restore(registries: 'dict[tuple[str, str], dict]', before: 'dict[tuple[str, str], dict]') -> 'None':
    for key, table in registries.items():
        table.clear()
        table.update(before[key])


def define(code: 'Any') -> 'None':
    """Define a ``Raw`` subclass with ``code`` as its class keyword."""
    from pcapkit.protocols.misc.raw.protocol import Raw

    class Unwritable(Raw, code=code):  # pylint: disable=unused-variable
        pass


class RegistryTestCase(unittest.TestCase):
    """Puts every registry back as it was after each test."""

    def setUp(self) -> 'None':
        registries = tables()
        self.addCleanup(restore, registries, {key: snapshot(table) for key, table in registries.items()})

    def _assert_unchanged(self, call: 'Callable[[], object]', error: 'type[Exception]') -> 'Exception':
        """``call`` raises ``error`` and writes nothing; returns what it raised."""
        registries = tables()
        before = {key: snapshot(table) for key, table in registries.items()}
        # NOTE: restored at once, so a write one case leaks cannot pass the next unchanged.
        try:
            with warnings.catch_warnings():
                warnings.simplefilter('ignore')
                with self.assertRaises(error) as raised:
                    call()
            for key, table in registries.items():
                self.assertEqual(snapshot(table), before[key], f'{key} changed')
        finally:
            restore(registries, before)
        return raised.exception

    def _assert_unwritten(self, call: 'Callable[[], object]', destination: 'object') -> 'None':
        """``call`` refuses ``destination``, by its name or else its ``repr``, and writes nothing."""
        from pcapkit.utilities.exceptions import RegistryError

        name = destination.__name__ if isinstance(destination, type) else repr(destination)
        raised = self._assert_unchanged(call, RegistryError)
        self.assertEqual(str(raised), f'{name}: destination has no register to write 2 with')


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class UnwritableDestinationTests(RegistryTestCase):

    def _assert_each_position(self, targets: 'list[Any]',
                              build: 'Callable[[list[Any]], Any]') -> 'None':
        """``targets`` with ``{destination: 2}`` inserted at each position, as ``build`` makes it."""
        from pcapkit.foundation.registry.protocols import register_protocol_code
        from pcapkit.protocols.misc.raw.protocol import Raw

        for destination in UNWRITABLE:
            for position in range(len(targets) + 1):
                items = list(targets)
                items.insert(position, {destination: 2})
                code = build(items)
                with self.subTest(destination=destination, position=position):
                    self._assert_unwritten(functools.partial(register_protocol_code, Raw, code), destination)

    def test_a_mapping(self) -> 'None':
        udp, tcp, *_ = destinations()
        self._assert_each_position([{udp: 1}, {tcp: 1}],
                                   lambda items: {key: value for item in items for key, value in item.items()})

    def test_a_list_of_mappings(self) -> 'None':
        udp, tcp, *_ = destinations()
        self._assert_each_position([{udp: 1}, {tcp: 1}], list)

    def test_a_list_holding_inferred_enum_members(self) -> 'None':
        """``LinkType`` infers ``Frame`` and ``PCAPNG`` both, and ``TransType`` infers ``Internet``."""
        from pcapkit.const.reg.linktype import LinkType
        from pcapkit.const.reg.transtype import TransType

        self._assert_each_position([LinkType.USER0, TransType.UDPLite], list)

    def test_the_class_keyword(self) -> 'None':
        """The class is named in the by-name registry only once its ``code`` is accepted (#2763)."""
        udp, *_ = destinations()
        for code in ({udp: 1, object: 2}, [{udp: 1}, {object: 2}]):
            with self.subTest(code=code):
                self._assert_unwritten(functools.partial(define, code), object)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class CheckOrderTests(RegistryTestCase):

    def test_a_refused_key_raises_ahead_of_it(self) -> 'None':
        """The key checks run first, so wherever each is, the call raises ``RegistryError``."""
        from pcapkit.foundation.registry.protocols import register_protocol_code
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities.exceptions import RegistryError

        udp, *_ = destinations()
        for code in ([{object: 2}, {udp: 1 << 16}], [{udp: 1 << 16}, {object: 2}], {MapOnly: 2, udp: -1}):
            with self.subTest(code=code):
                raised = self._assert_unchanged(functools.partial(register_protocol_code, Raw, code),
                                                RegistryError)
                self.assertRegex(str(raised), r'^UDP: code must be an int from 0 to 65535 ')

    def test_without_it_every_target_is_registered(self) -> 'None':
        """The targets paired with it above register on their own, so it alone keeps them out."""
        from pcapkit.const.reg.linktype import LinkType
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.foundation.registry.protocols import register_protocol_code
        from pcapkit.protocols.misc.raw.protocol import Raw

        udp, tcp, frame, pcapng, internet = destinations()
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            register_protocol_code(Raw, [{udp: 1, tcp: 1}, LinkType.USER0, TransType.UDPLite])
        for owner, key in ((udp, 1), (tcp, 1), (frame, LinkType.USER0), (pcapng, LinkType.USER0),
                           (internet, TransType.UDPLite)):
            with self.subTest(owner=owner.__name__, key=key):
                self.assertIs(vars(owner)['__proto__'].get(key), Raw)


if __name__ == '__main__':
    unittest.main()
