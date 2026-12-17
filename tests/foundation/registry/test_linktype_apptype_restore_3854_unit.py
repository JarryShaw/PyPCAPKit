# -*- coding: utf-8 -*-
"""GitHub issue #3854: ``register_linktype`` and ``register_apptype`` restore what they wrote when a register call raises.

Each writes two ``__proto__`` maps -- Frame's and PCAP-NG's, or TCP's and UDP's -- and then
names the class in ``ProtocolBase.__registry__``, which can release the lease a code held
and register the class it displaced back. When a later step raises, a
:exc:`~pcapkit.utilities.warnings.RegistryWarning` raised as an error included, the call
leaves both maps, the by-name registry, the name and code leases and each lease's
``displaced`` and ``codes`` as they were, and the error propagates.

* :class:`SecondMapTests` -- the second map displacing an entry or raising an interrupt,
  and a transport naming no registry after one that does.
* :class:`NamingTests` -- the class's name displacing a built-in once both maps are
  written, alone or after a lease, or the older of two on one name, is released, and a
  released lease registering the class it displaced back.

"""
from __future__ import annotations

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


def tables() -> 'dict[str, dict]':
    """Every map a call here can write: the four ``__proto__`` maps, the by-name registry
    and the lease tables."""
    from pcapkit.foundation.registry.protocols import protocol as reg_protocol
    from pcapkit.protocols.misc.pcap.frame.protocol import Frame
    from pcapkit.protocols.misc.pcapng.protocol import PCAPNG
    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.transport.tcp.protocol import TCP
    from pcapkit.protocols.transport.udp.protocol import UDP

    return {'Frame': Frame.__proto__, 'PCAPNG': PCAPNG.__proto__, 'TCP': TCP.__proto__,
            'UDP': UDP.__proto__, 'names': ProtocolBase.__registry__,
            'name leases': reg_protocol._NAME_LEASES,  # pylint: disable=protected-access
            'code leases': reg_protocol._CODE_LEASES}  # pylint: disable=protected-access


def snapshot() -> 'dict[str, dict]':
    """Each table's entries, and each lease's ``displaced`` and ``codes``."""
    found = {key: {item: list(value) if isinstance(value, list) else value
                   for item, value in table.items()} for key, table in tables().items()}
    leases = {lease for stack in found['name leases'].values() for lease in stack}
    leases.update(found['code leases'].values())
    found['leases'] = {lease: (lease.displaced, frozenset(lease.codes)) for lease in leases}
    return found


def restore(before: 'dict[str, dict]') -> 'None':
    for key, table in tables().items():
        table.clear()
        table.update({item: list(value) if isinstance(value, list) else value
                      for item, value in before[key].items()})
    for lease, (displaced, codes) in before['leases'].items():
        lease.displaced, lease.codes = displaced, set(codes)


def changes(before: 'dict[str, dict]', after: 'dict[str, dict]') -> 'dict[str, list[str]]':
    """The keys of each table whose entry differs between two snapshots."""
    found = {}
    for key, entries in before.items():
        changed = sorted(repr(item) for item in entries.keys() | after[key].keys()
                         if item not in entries or item not in after[key] or entries[item] != after[key][item])
        if changed:
            found[key] = changed
    return found


def custom(name: 'str') -> 'Any':
    """A ``Link`` subclass named ``name``, left abstract so that defining it names it nowhere."""
    from pcapkit.protocols.link.link import Link

    return type(name, (Link,), {'__module__': __name__})


def quietly(call: 'Callable[..., object]', *args: 'Any', **kwargs: 'Any') -> 'None':
    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        call(*args, **kwargs)


def free_linktype() -> 'Any':
    """A link type neither Frame nor PCAP-NG holds."""
    from pcapkit.const.reg.linktype import LinkType
    from pcapkit.protocols.misc.pcap.frame.protocol import Frame
    from pcapkit.protocols.misc.pcapng.protocol import PCAPNG

    return next(code for code in LinkType if code not in Frame.__proto__ and code not in PCAPNG.__proto__)


def ports() -> 'tuple[int, int, int]':
    """A port TCP and UDP both hold, one only UDP holds, and one neither holds."""
    from pcapkit.protocols.transport.tcp.protocol import TCP
    from pcapkit.protocols.transport.udp.protocol import UDP

    both = min(port for port in UDP.__proto__ if port in TCP.__proto__)
    udp = min(port for port in UDP.__proto__ if port not in TCP.__proto__)
    free = max(port for port in range(1 << 16) if port not in TCP.__proto__ and port not in UDP.__proto__)
    return both, udp, free


class RestoreTestCase(unittest.TestCase):
    """Puts every table back as it was after each test."""

    def setUp(self) -> 'None':
        self.addCleanup(restore, snapshot())

    def assert_restored(self, error: 'type[BaseException]', call: 'Callable[..., object]',
                        *args: 'Any', **kwargs: 'Any') -> 'BaseException':
        """``call(*args, **kwargs)`` raises ``error`` under ``simplefilter('error')``, and every table
        and lease is as it was."""
        before = snapshot()
        # NOTE: restored at once, so a write one case leaks cannot reach the next.
        try:
            with warnings.catch_warnings():
                warnings.simplefilter('error')
                with self.assertRaises((Exception, error)) as raised:
                    call(*args, **kwargs)
            self.assertIsInstance(raised.exception, error)
            self.assertEqual(changes(before, snapshot()), {})
        finally:
            restore(before)
        return raised.exception


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class SecondMapTests(RestoreTestCase):

    def test_pcapng_displacing_an_entry(self) -> 'None':
        """The issue's reproduction: PCAP-NG holds a class at a code Frame does not."""
        from pcapkit.foundation.registry import register_linktype, register_pcapng
        from pcapkit.utilities.warnings import RegistryWarning

        code, held = free_linktype(), custom('Held')
        quietly(register_pcapng, code, held)
        raised = self.assert_restored(RegistryWarning, register_linktype, code, custom('Taken'))
        self.assertIn(f'overwriting {held!r}', str(raised))

    def test_udp_displacing_an_entry(self) -> 'None':
        """The issue's reproduction: UDP holds a port TCP does not, as 67 holds DHCP."""
        from pcapkit.foundation.registry import register_apptype
        from pcapkit.utilities.warnings import RegistryWarning

        _, udp, _ = ports()
        raised = self.assert_restored(RegistryWarning, register_apptype, udp, custom('Taken'),
                                      transport=['tcp', 'udp'])
        self.assertIn(f'port {udp} already registered', str(raised))

    def test_an_interrupt_from_the_second_map(self) -> 'None':
        """PCAP-NG's ``register`` raising a ``BaseException`` that is no ``Exception``."""
        from unittest import mock

        from pcapkit.foundation.registry import register_linktype
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG

        class Interrupt(KeyboardInterrupt):
            pass

        interrupt = Interrupt()
        with mock.patch.object(PCAPNG, 'register', side_effect=interrupt):
            raised = self.assert_restored(Interrupt, register_linktype, free_linktype(), custom('Taken'))
        self.assertIs(raised, interrupt)

    def test_a_transport_naming_no_registry(self) -> 'None':
        """Every transport is checked before TCP's map is written, even at a port it holds."""
        from pcapkit.const.reg.apptype import TransportProtocol
        from pcapkit.foundation.registry import register_apptype
        from pcapkit.utilities.exceptions import RegistryError

        both, _, free = ports()
        cases = {
            'a name': (free, ['tcp', 'sctp']),
            'a member': (free, ['tcp', TransportProtocol.dccp]),
            'at a port TCP holds': (both, ['tcp', 'sctp']),
        }
        for name, (port, transport) in cases.items():
            with self.subTest(name):
                raised = self.assert_restored(RegistryError, register_apptype, port, custom('Taken'),
                                              transport=transport)
                self.assertTrue(str(raised).startswith('unknown transport protocol: '), raised)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class NamingTests(RestoreTestCase):

    def test_a_name_displacing_a_built_in(self) -> 'None':
        """Both maps are written before the name, which the built-in ``UDP`` holds, warns."""
        from pcapkit.foundation.registry import register_apptype, register_linktype
        from pcapkit.utilities.warnings import RegistryWarning

        *_, free = ports()
        cases = {
            'register_linktype': lambda protocol: register_linktype(free_linktype(), protocol),
            'register_apptype': lambda protocol: register_apptype(free, protocol, transport=['tcp', 'udp']),
        }
        for name, call in cases.items():
            with self.subTest(name):
                raised = self.assert_restored(RegistryWarning, call, custom('UDP'))
                self.assertTrue(str(raised).startswith('protocol UDP already registered'), raised)

    def test_a_lease_released_before_the_name_raises(self) -> 'None':
        """The maps, written directly, hold the class while their codes hold another's lease."""
        from pcapkit.foundation.registry import register_linktype
        from pcapkit.protocols.misc.pcap.frame.protocol import Frame
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG
        from pcapkit.utilities.warnings import RegistryWarning

        code, protocol = free_linktype(), custom('UDP')
        quietly(register_linktype, code, custom('Leased'))
        quietly(Frame.register, code, protocol)
        quietly(PCAPNG.register, code, protocol)
        raised = self.assert_restored(RegistryWarning, register_linktype, code, protocol)
        self.assertTrue(str(raised).startswith('protocol UDP already registered'), raised)

    def test_a_buried_lease_released_before_the_name_raises(self) -> 'None':
        """Releasing the older of two leases on one name hands its ``displaced`` to the newer."""
        from pcapkit.foundation.registry import register_apptype
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.warnings import RegistryWarning

        one, two = [port for port in range(1 << 16) if port not in TCP.__proto__][-2:]
        quietly(register_apptype, one, custom('Twin'), transport='tcp')
        quietly(register_apptype, two, custom('Twin'), transport='tcp')
        protocol = custom('UDP')
        quietly(TCP.register, one, protocol)
        raised = self.assert_restored(RegistryWarning, register_apptype, one, protocol, transport='tcp')
        self.assertTrue(str(raised).startswith('protocol UDP already registered'), raised)

    def test_a_released_lease_registering_its_class_back(self) -> 'None':
        """Releasing a custom ``IPv4``'s lease registers the built-in back, which displaces it."""
        from pcapkit.foundation.registry import register_linktype
        from pcapkit.protocols.misc.pcap.frame.protocol import Frame
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG
        from pcapkit.utilities.warnings import RegistryWarning

        code, protocol = free_linktype(), custom('Other')
        quietly(register_linktype, code, custom('IPv4'))
        quietly(Frame.register, code, protocol)
        quietly(PCAPNG.register, code, protocol)
        raised = self.assert_restored(RegistryWarning, register_linktype, code, protocol)
        self.assertTrue(str(raised).startswith('protocol IPV4 already registered'), raised)


if __name__ == '__main__':
    unittest.main()
