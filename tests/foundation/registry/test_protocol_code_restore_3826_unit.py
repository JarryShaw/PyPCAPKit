# -*- coding: utf-8 -*-
"""GitHub issue #3826: ``register_protocol_code`` restores every registry it wrote when a register call raises.

Every target is checked before any is registered (#2268), but a ``register`` call can
still raise once the targets ahead of it are written: a
:exc:`~pcapkit.utilities.warnings.RegistryWarning` raised as an error, as for a key
displacing a registered protocol under ``warnings.simplefilter('error')``, or an error
of a destination's own ``register``. The call then puts every entry it wrote back as it
was and re-raises; what a custom ``register`` writes elsewhere stays.

* :class:`WarningAsErrorTests` -- the displacing key after a mapping, the same key
  twice and inferred enum members, and through the ``code`` class keyword.
* :class:`RaisingRegisterTests` -- the raising destination after a new key, inferred
  enum members, a displaced entry and an LLC entry with its paired flag, one that
  writes its own entry before it raises, and one given an unhashable key.
* :class:`RaiseOrderTests` -- each call raises what its first failing target raises,
  even with a destination that has no ``register`` after it.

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


class Boom:
    """A destination whose ``register`` raises, writing nothing."""

    @classmethod
    def register(cls, key: 'Any', protocol: 'Any') -> 'None':
        raise RuntimeError('boom')


class Keeper:
    """A destination whose ``register`` writes its entry and a record of the call, then raises."""

    __proto__ = {}  # type: dict[Any, Any]
    calls = []  # type: list[Any]

    @classmethod
    def register(cls, key: 'Any', protocol: 'Any') -> 'None':
        cls.__proto__[key] = protocol
        cls.calls.append(key)
        raise RuntimeError('kept')


def destinations() -> 'tuple[type, ...]':
    """``UDP``, ``TCP`` and ``LLC``, and the ``Frame``, ``PCAPNG`` and ``Internet`` that
    ``LinkType`` and ``TransType`` infer."""
    from pcapkit.protocols.internet.internet import Internet
    from pcapkit.protocols.link.llc.protocol import LLC
    from pcapkit.protocols.misc.pcap.frame.protocol import Frame
    from pcapkit.protocols.misc.pcapng.protocol import PCAPNG
    from pcapkit.protocols.transport.tcp.protocol import TCP
    from pcapkit.protocols.transport.udp.protocol import UDP

    return UDP, TCP, LLC, Frame, PCAPNG, Internet


def tables() -> 'dict[tuple[str, str], dict]':
    """Every map a call here could write: each loaded protocol class's own ``__proto__``
    and ``__paired__``, :class:`Keeper`'s, the by-name registry and the name leases."""
    from pcapkit.foundation.registry.protocols import protocol as reg_protocol
    from pcapkit.protocols.protocol import ProtocolBase

    destinations()
    found = {('ProtocolBase', '__registry__'): ProtocolBase.__registry__,
             ('registrars', '_CODE_LEASES'): reg_protocol._CODE_LEASES,
             ('registrars', '_NAME_LEASES'): reg_protocol._NAME_LEASES,
             ('Keeper', '__proto__'): Keeper.__proto__}
    pending = [ProtocolBase]  # type: list[type]
    while pending:
        klass = pending.pop()
        for name in ('__proto__', '__paired__'):
            table = vars(klass).get(name)
            if isinstance(table, dict):
                found[(f'{klass.__module__}.{klass.__qualname__}', name)] = table
        pending.extend(klass.__subclasses__())
    return found


def snapshot(table: 'dict') -> 'dict':
    # NOTE: ``_NAME_LEASES`` holds a list per name, which a registration appends to in place.
    return {key: list(value) if isinstance(value, list) else value for key, value in table.items()}


def restore(registries: 'dict[tuple[str, str], dict]', before: 'dict[tuple[str, str], dict]') -> 'None':
    for key, table in registries.items():
        table.clear()
        table.update(before[key])


def register(code: 'Any') -> 'Callable[[], None]':
    """``register_protocol_code`` for ``Raw`` at ``code``, as a call to make."""
    from pcapkit.foundation.registry.protocols import register_protocol_code
    from pcapkit.protocols.misc.raw.protocol import Raw

    return functools.partial(register_protocol_code, Raw, code)


def define(code: 'Any') -> 'None':
    """Define a ``Raw`` subclass with ``code`` as its class keyword."""
    from pcapkit.protocols.misc.raw.protocol import Raw

    class Restored(Raw, code=code):  # pylint: disable=unused-variable
        pass


class RegistryTestCase(unittest.TestCase):
    """Puts every map back as it was after each test."""

    def setUp(self) -> 'None':
        registries = tables()
        self.addCleanup(restore, registries, {key: snapshot(table) for key, table in registries.items()})
        self.addCleanup(Keeper.calls.clear)

    def _assert_restored(self, call: 'Callable[[], object]', error: 'type[BaseException]',
                         action: 'str' = 'error') -> 'BaseException':
        """``call`` raises ``error`` under ``warnings.simplefilter(action)``, and every map is as it was."""
        registries = tables()
        before = {key: snapshot(table) for key, table in registries.items()}
        # NOTE: restored at once, so a write one case leaks cannot pass the next unchanged.
        try:
            with warnings.catch_warnings():
                warnings.simplefilter(action)
                with self.assertRaises(error) as raised:
                    call()
            for key, table in registries.items():
                self.assertEqual(snapshot(table), before[key], f'{key} changed')
        finally:
            restore(registries, before)
        return raised.exception


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class WarningAsErrorTests(RegistryTestCase):
    """UDP port 53 holds DNS, and Internet's ``TransType.TCP`` TCP, so registering over either warns."""

    def test_after_the_targets_written(self) -> 'None':
        from pcapkit.const.reg.linktype import LinkType
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.utilities.warnings import RegistryWarning

        udp, tcp, *_ = destinations()
        cases = {
            'a mapping': {tcp: 1, udp: 53},
            'the same key twice': [{udp: 1}, {udp: 1}, {udp: 53}],
            'inferred enum members': [LinkType.USER0, TransType.TCP],
        }
        for name, code in cases.items():
            with self.subTest(name):
                raised = self._assert_restored(register(code), RegistryWarning)
                self.assertIn(' already registered, overwriting ', str(raised))

    def test_the_class_keyword(self) -> 'None':
        """The class is not named in the by-name registry either (#2763)."""
        from pcapkit.utilities.warnings import RegistryWarning

        udp, tcp, *_ = destinations()
        self._assert_restored(functools.partial(define, {tcp: 1, udp: 53}), RegistryWarning)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class RaisingRegisterTests(RegistryTestCase):

    def test_after_the_targets_written(self) -> 'None':
        """Under ``'ignore'``, so a displaced entry and an LLC entry are written first."""
        from pcapkit.const.llc.lsap import LSAP
        from pcapkit.const.reg.linktype import LinkType

        udp, tcp, llc, *_ = destinations()
        dns = vars(udp)['__proto__'][53]
        cases = {
            'a new key': {udp: 1, Boom: 2},
            'inferred enum members': [LinkType.USER0, {tcp: 1}, {Boom: 2}],
            'a displaced entry': {udp: 53, Boom: 2},
            'an LLC entry and its paired flag': {llc: LSAP.SNAP, Boom: 2},
        }
        for name, code in cases.items():
            with self.subTest(name):
                raised = self._assert_restored(register(code), RuntimeError, 'ignore')
                self.assertEqual(str(raised), 'boom')
        self.assertIs(vars(udp)['__proto__'][53], dns)

    def test_its_own_entry(self) -> 'None':
        """Its entry is put back; the record of the call, a side effect of its own, stays."""
        udp, *_ = destinations()
        self._assert_restored(register({udp: 1, Keeper: 2}), RuntimeError)
        self.assertEqual(Keeper.calls, [2])

    def test_an_unhashable_key(self) -> 'None':
        """No map holds one, and ``Transport``'s ``register`` refuses it before any key check."""
        from pcapkit.protocols.transport.transport import Transport
        from pcapkit.utilities.exceptions import UnsupportedCall

        udp, *_ = destinations()
        raised = self._assert_restored(register([{udp: 1}, {Transport: [1]}]), UnsupportedCall)
        self.assertEqual(str(raised), 'Transport is an abstract class')


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class RaiseOrderTests(RegistryTestCase):

    def test_the_first_failing_target_raises(self) -> 'None':
        """``object`` has no ``register``, and comes after the target that raises first."""
        from pcapkit.foundation.registry.protocols import register_protocol_code
        from pcapkit.utilities.exceptions import RegistryError
        from pcapkit.utilities.warnings import RegistryWarning

        udp, *_ = destinations()
        cases = (
            (functools.partial(register_protocol_code, int, {udp: 1, object: 2}), RegistryError),
            (register([{udp: 53}, {object: 2}]), RegistryWarning),
            (register([{Boom: 2}, {object: 2}]), RuntimeError),
        )
        for call, error in cases:
            with self.subTest(error=error.__name__):
                self._assert_restored(call, error)


if __name__ == '__main__':
    unittest.main()
