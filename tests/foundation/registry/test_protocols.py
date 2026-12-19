from __future__ import annotations

import importlib.util
import inspect
import unittest
import warnings
from unittest import mock

#: Test tier (#1958): exercises metaclass, ABC or enum machinery, which differs by
#: interpreter.
__tier__ = 'ALL'

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)

#: Public ``register_*`` helpers that take a schema class. Listed so the signature
#: contract test cannot pass vacuously should discovery ever stop finding them; the
#: test loops over whatever it discovers, so a newly added sibling is covered
#: without this tuple having to be updated.
SCHEMA_REGISTRARS = (
    'register_hip_parameter',
    'register_hopopt_option',
    'register_http_frame',
    'register_icmp_card_option',
    'register_icmp_cxtp_message',
    'register_icmp_fmipv4_option',
    'register_icmp_object',
    'register_ipv4_option',
    'register_ipv6_opts_option',
    'register_ipv6_route_routing',
    'register_ipv6_route_srh_tlv',
    'register_mh_extension',
    'register_mh_message',
    'register_mh_option',
    'register_pcapng_block',
    'register_pcapng_option',
    'register_pcapng_record',
    'register_pcapng_secrets',
    'register_ppp_control',
    'register_radiotap_field',
    'register_sctp_cause',
    'register_sctp_chunk',
    'register_sctp_parameter',
    'register_tcp_mp_option',
    'register_tcp_option',
)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class ProtocolRegistryTests(unittest.TestCase):
    def _unit_protocol(self):
        from pcapkit.protocols.protocol import ProtocolBase

        class UnitProtocol(ProtocolBase):
            pass

        return UnitProtocol

    def _guard_registry(self, registry, key) -> None:
        """Restore ``key`` in ``registry`` on teardown, absence included.

        Every registry in this package is process-global and order-dependent, so
        a test that writes into one has to put back exactly what it found. A
        plain read-and-restore is not enough: a key that was *absent* has no
        value to restore, and writing one back leaves a stray entry that the
        next test in the process inherits -- the class of defect #674 was opened
        for. Hence the sentinel and the ``pop``.

        """
        missing = object()
        previous = registry.get(key, missing)

        def restore() -> None:
            if previous is missing:
                registry.pop(key, None)
            else:
                registry[key] = previous

        self.addCleanup(restore)

    @staticmethod
    def _registry_warnings(caught, category) -> 'list[str]':
        """The messages of the captured warnings that are of ``category``.

        Filtering by category matters: the parse and import paths raise other
        warning types, and a bare count of everything captured would make an
        assertion about "no warning" pass or fail for unrelated reasons.

        """
        return [str(item.message) for item in caught
                if issubclass(item.category, category)]

    def test_register_protocol_warns_when_a_colliding_name_overwrites(self) -> None:
        """Two dispatchable classes named ``HTTP`` share a key.

        The registry is keyed on ``protocol.__name__.upper()``, so
        :class:`pcapkit.protocols.application.http.protocol.HTTP` and a user class of the
        same name both land on ``'HTTP'``, and registering one replaces whichever
        was there. Guards against the replacement being silent (#675) -- no
        exception, no warning -- so that a later bare-name lookup returns a
        different class than it did before, with nothing connecting the symptom
        to the registration that caused it. No two shipped HTTP classes share a
        name since #2529, so the second class is built here.

        """
        from pcapkit.foundation.registry import protocols as registry
        from pcapkit.protocols.application.http import protocol as http
        from pcapkit.protocols.application.application import Application
        from pcapkit.protocols.protocol import ProtocolBase
        from pcapkit.utilities.warnings import RegistryWarning

        protocol_registry = ProtocolBase.__registry__
        self._guard_registry(protocol_registry, 'HTTP')

        # An abstract class, so defining it names nothing.
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            custom = type('HTTP', (Application,), {'__module__': __name__})

        # The premise the defect rests on: two *different* classes, one key.
        colliding = (http.HTTP, custom)
        self.assertEqual(len(set(colliding)), 2)
        self.assertEqual({cls.__name__.upper() for cls in colliding}, {'HTTP'})

        protocol_registry['HTTP'] = http.HTTP

        # Both directions, so the test is not pinned to one registration order.
        for incumbent, replacement in ((http.HTTP, custom), (custom, http.HTTP)):
            with self.subTest(replacing=incumbent.__module__):
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    registry.register_protocol(replacement)

                # The overwrite still happens. The warning reports the
                # collision, it does not resolve it -- resolving it is #514's
                # business.
                self.assertIs(ProtocolBase.get_protocol('HTTP'), replacement)

                messages = self._registry_warnings(caught, RegistryWarning)
                self.assertEqual(len(messages), 1)

                # Naming both classes is the point of the message: 'HTTP already
                # registered' on its own does not say *which* HTTP was lost, and
                # the module is the only thing that distinguishes the two.
                self.assertIn(repr(incumbent), messages[0])
                self.assertIn(repr(replacement), messages[0])
                self.assertLess(messages[0].index(repr(incumbent)),
                                messages[0].index(repr(replacement)))

    def test_a_protocol_subclass_shadowing_a_builtin_name_warns(self) -> None:
        """The collision is reachable without calling the registrar at all.

        :meth:`ProtocolBase.__init_subclass__
        <pcapkit.protocols.protocol.ProtocolBase.__init_subclass__>` names every
        concrete subclass, so merely *defining* one under a name a built-in
        already holds meets the built-in's entry. That is the sharpest form of
        #675: there is no call to any registry function anywhere in the user's
        code. The entry is kept and the clash reported, naming both, so a
        bare-name lookup keeps its meaning and the moment is still marked
        (#2763); only the registrar replaces it.

        """
        from pcapkit.protocols.protocol import Protocol, ProtocolBase
        from pcapkit.utilities.warnings import RegistryWarning

        protocol_registry = ProtocolBase.__registry__
        incumbent = protocol_registry['HTTP']
        builtin = ProtocolBase.get_protocol('HTTP')
        self._guard_registry(protocol_registry, 'HTTP')

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')

            class HTTP(Protocol):
                """A user protocol that happens to be named like the built-in."""

                name = 'User HTTP'
                length = 0

                def read(self, length=None, **kwargs):  # type: ignore[no-untyped-def]
                    return None

                def make(self, **kwargs):  # type: ignore[no-untyped-def]
                    return None

                @classmethod
                def index_member(cls):  # type: ignore[no-untyped-def]
                    return None

        self.assertIs(protocol_registry['HTTP'], incumbent)
        self.assertIs(ProtocolBase.get_protocol('HTTP'), builtin)
        self.assertIsNot(builtin, HTTP)

        messages = self._registry_warnings(caught, RegistryWarning)
        self.assertEqual(len(messages), 1)
        self.assertIn(repr(incumbent), messages[0])
        self.assertIn(repr(HTTP), messages[0])
        self.assertLess(messages[0].index(repr(incumbent)), messages[0].index(repr(HTTP)))

    def test_register_protocol_stays_quiet_when_nothing_is_displaced(self) -> None:
        """A fresh key and an identical re-registration are both silent.

        The code-keyed siblings share this identity guard too (#718) -- see
        ``test_sibling_registries_stay_quiet_on_an_identical_re_registration`` in
        this file. Here the key is *derived* from the class rather than supplied by
        the caller, and this function is the funnel every wrapper registrar ends in,
        so registering one class under two codes -- supported, and exactly what
        :func:`~pcapkit.foundation.registry.protocols.register_tcp` followed by
        :func:`~pcapkit.foundation.registry.protocols.register_udp` does -- reaches it
        twice with the same class and nothing displaced. A presence-only guard would
        warn there, and a caller who filters
        :exc:`~pcapkit.utilities.warnings.RegistryWarning` to silence that noise stops
        seeing the ``HTTP`` collision the warning exists for.

        """
        from pcapkit.foundation.registry import protocols as registry
        from pcapkit.protocols.protocol import ProtocolBase
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.protocols.transport.udp.protocol import UDP
        from pcapkit.utilities.warnings import RegistryWarning

        protocol_registry = ProtocolBase.__registry__
        UnitProtocol = self._unit_protocol()
        self._guard_registry(protocol_registry, 'UNITPROTOCOL')

        for label in ('fresh-key', 'identical-repeat'):
            with self.subTest(case=label):
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    registry.register_protocol(UnitProtocol)

                self.assertIs(protocol_registry['UNITPROTOCOL'], UnitProtocol)
                self.assertEqual(self._registry_warnings(caught, RegistryWarning), [])

        # ... and the real call shape, through two wrapper registrars. Each ends
        # in ``register_protocol(module)``, so this reaches the guard twice with
        # the same class.
        tcp_registry = TCP.__dict__['__proto__']
        udp_registry = UDP.__dict__['__proto__']
        tcp_port, udp_port = 65500, 65501

        # Asserted rather than assumed: an already-occupied port would make the
        # *sibling* registry warn, and the count below could not tell the two
        # sources of warning apart.
        self.assertNotIn(tcp_port, tcp_registry)
        self.assertNotIn(udp_port, udp_registry)
        self._guard_registry(tcp_registry, tcp_port)
        self._guard_registry(udp_registry, udp_port)

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            registry.register_tcp(tcp_port, UnitProtocol)
            registry.register_udp(udp_port, UnitProtocol)

        self.assertIs(tcp_registry[tcp_port], UnitProtocol)
        self.assertIs(udp_registry[udp_port], UnitProtocol)
        self.assertEqual(self._registry_warnings(caught, RegistryWarning), [])

    def test_sibling_registries_stay_quiet_on_an_identical_re_registration(self) -> None:
        """GitHub issue #718: the siblings share ``register_protocol``'s guard.

        A repeat registration naming the exact same class stays silent, exactly
        as :func:`~pcapkit.foundation.registry.protocols.register_protocol`
        does. Guards against the code-keyed registries warning on presence
        alone, even when the incumbent and the replacement are the same object.
        That the key is caller-supplied rather than derived from the value does
        not justify the warning: a caller replaying a registration is not a
        mistake merely because the key happens to be explicit.

        """
        from pcapkit.const.reg.ethertype import EtherType
        from pcapkit.const.reg.linktype import LinkType
        from pcapkit.protocols.link.link import Link
        from pcapkit.protocols.misc.pcap.frame.protocol import Frame
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.warnings import RegistryWarning

        cases = (
            ('link-ethertype', Link, EtherType.Internet_Protocol_version_4),
            ('pcap-frame-linktype', Frame, LinkType.ETHERNET),
            ('tcp-port', TCP, 80),
        )
        for label, owner, code in cases:
            with self.subTest(registry=label):
                sibling = owner.__dict__['__proto__']
                self._guard_registry(sibling, code)

                # Seed the incumbent, then register the very same class again.
                # Nothing changes value, so the identity guard must stay quiet.
                sibling[code] = Raw
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    owner.register(code, Raw)

                self.assertIs(sibling[code], Raw)
                self.assertEqual(self._registry_warnings(caught, RegistryWarning), [])

    def test_sibling_registries_name_what_they_displaced(self) -> None:
        """Every code-keyed registrar says *what* it overwrote, not just that it did.

        Independent of the identity guard the test above pins (#718): a
        genuine overwrite -- two different classes -- warns and names both.
        Guards against a message reading ``'protocol {code} already
        registered, overwriting'`` and stopping there, so a caller learns that
        something has been displaced and never which class it was. That is the
        same diagnostic gap #675 closed for
        :func:`~pcapkit.foundation.registry.protocols.register_protocol`, and
        it is the part of #681 that does generalise.

        Every code-keyed registrar is covered, including those that reach
        :meth:`Transport.register
        <pcapkit.protocols.transport.transport.Transport.register>` through
        :class:`~pcapkit.protocols.transport.tcp.protocol.TCP` and
        :class:`~pcapkit.protocols.transport.udp.protocol.UDP` rather than overriding it,
        and :meth:`ProtocolBase.register
        <pcapkit.protocols.protocol.ProtocolBase.register>` itself, which the
        others shadow.

        """
        from pcapkit.const.reg.ethertype import EtherType
        from pcapkit.const.reg.linktype import LinkType
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.const.sctp.payload_protocol_identifier import PayloadProtocolIdentifier
        from pcapkit.protocols.link.link import Link
        from pcapkit.protocols.internet.internet import Internet
        from pcapkit.protocols.misc.no_payload.protocol import NoPayload
        from pcapkit.protocols.misc.pcap.frame.protocol import Frame
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.protocols.protocol import ProtocolBase
        from pcapkit.protocols.transport.sctp.protocol import SCTP
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.protocols.transport.udp.protocol import UDP
        from pcapkit.utilities.warnings import RegistryWarning

        UnitProtocol = self._unit_protocol()

        # The premise: two different classes, both acceptable to every gate.
        self.assertIsNot(Raw, NoPayload)

        cases = (
            ('protocol-base', UnitProtocol, ProtocolBase.__dict__['__proto__'], 1),
            ('link-ethertype', Link, Link.__dict__['__proto__'],
             EtherType.Internet_Protocol_version_4),
            ('internet-transtype', Internet, Internet.__dict__['__proto__'],
             TransType.TCP),
            ('pcap-frame-linktype', Frame, Frame.__dict__['__proto__'],
             LinkType.ETHERNET),
            ('pcapng-linktype', PCAPNG, PCAPNG.__dict__['__proto__'],
             LinkType.ETHERNET),
            ('tcp-port', TCP, TCP.__dict__['__proto__'], 80),
            ('udp-port', UDP, UDP.__dict__['__proto__'], 53),
            ('sctp-ppid', SCTP, SCTP.__dict__['__proto__'],
             PayloadProtocolIdentifier.WebRTC_DCEP),
        )
        for label, owner, registry, code in cases:
            with self.subTest(registry=label):
                self._guard_registry(registry, code)

                # Seed a known incumbent, so the assertion is about this test's
                # own value rather than whatever the built-in table happens to
                # hold -- several of these codes ship pre-seeded with an
                # unresolved ``ModuleDescriptor``, whose ``repr`` is not the
                # class's.
                registry[code] = Raw

                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    owner.register(code, NoPayload)

                self.assertIs(registry[code], NoPayload)

                messages = self._registry_warnings(caught, RegistryWarning)
                self.assertEqual(len(messages), 1)
                self.assertIn(repr(Raw), messages[0])
                self.assertIn(repr(NoPayload), messages[0])
                self.assertLess(messages[0].index(repr(Raw)),
                                messages[0].index(repr(NoPayload)))

    def test_register_protocol_disambiguates_classes_sharing_a_repr(self) -> None:
        """#710: two distinct classes whose ``repr()`` coincide still read as two.

        :meth:`_unit_protocol` is itself a factory: each call executes the same
        ``class UnitProtocol(ProtocolBase): pass`` statement afresh, so two calls
        return two distinct class *objects* that share ``__module__`` and
        ``__qualname__`` -- and therefore an identical default ``repr()``. That
        is exactly the shape #710 reported in the wild, where
        :func:`tests.protocols.test_construction_keyword_check_unit._protocol_class`
        built a closure-local ``DummyProtocol`` on every call, and every call
        after the first warned.

        Without the fix the message is the same string for both operands --
        ``overwriting <class '...UnitProtocol'> with <class '...UnitProtocol'>``
        -- which is technically true and tells a reader nothing, because the
        registry *did* overwrite one object with a different one, but nothing
        in the message shows that. The identity guard this pins is #681's; this
        test is about the text the guard emits, not about whether it fires.

        """
        from pcapkit.foundation.registry import protocols as registry
        from pcapkit.protocols.protocol import ProtocolBase
        from pcapkit.utilities.warnings import RegistryWarning

        protocol_registry = ProtocolBase.__registry__
        first = self._unit_protocol()
        second = self._unit_protocol()

        # The premise the defect rests on: two distinct objects, identical repr.
        self.assertIsNot(first, second)
        self.assertEqual(repr(first), repr(second))

        self._guard_registry(protocol_registry, 'UNITPROTOCOL')
        protocol_registry['UNITPROTOCOL'] = first

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            registry.register_protocol(second)

        # The guard's firing condition: the overwrite happens and is
        # reported exactly once.
        self.assertIs(protocol_registry['UNITPROTOCOL'], second)
        messages = self._registry_warnings(caught, RegistryWarning)
        self.assertEqual(len(messages), 1)

        # The message is not the bare pair of reprs...
        self.assertNotIn(f'overwriting {first!r} with {second!r}', messages[0])

        # ...replaced by something that tells the two objects apart. id() is
        # the fallback used because module+qualname are exactly what the
        # coinciding repr() already carries, so appending them would not help.
        first_marker, second_marker = f'id={id(first):#x}', f'id={id(second):#x}'
        self.assertNotEqual(first_marker, second_marker)
        self.assertIn(first_marker, messages[0])
        self.assertIn(second_marker, messages[0])
        self.assertLess(messages[0].index(first_marker), messages[0].index(second_marker))

    def test_register_protocol_validates_and_updates_registry(self) -> None:
        from pcapkit.foundation.registry import protocols as registry
        from pcapkit.protocols.protocol import ProtocolBase
        from pcapkit.utilities.exceptions import RegistryError

        protocol_registry = ProtocolBase.__registry__
        UnitProtocol = self._unit_protocol()
        self._guard_registry(protocol_registry, 'UNITPROTOCOL')
        registry.register_protocol(UnitProtocol)
        self.assertIs(protocol_registry['UNITPROTOCOL'], UnitProtocol)

        with self.assertRaises(RegistryError):
            registry.register_protocol(object)  # type: ignore[arg-type]

    def test_register_protocol_rejects_a_non_class_with_registry_error(self) -> None:
        """GitHub issue #1021: a non-class raises ``RegistryError``, not ``TypeError``.

        ``ProtocolBase``'s metaclass is ``ABCMeta``-derived, so the bare
        ``issubclass`` guard delegated to ``abc`` and the ``TypeError`` leaked
        out of there before the ``raise`` was reached.
        """
        from pcapkit.corekit.module import ModuleDescriptor
        from pcapkit.foundation.registry import protocols as registry
        from pcapkit.utilities.exceptions import RegistryError

        for label, value, expected in (
            ('instance', object(), 'must be a class'),
            ('string', 'not-a-class', 'must be a class'),
            ('none', None, 'must be a class'),
            ('descriptor argument (not unwrapped here)',
             ModuleDescriptor('pcapkit.protocols.misc.raw.protocol', 'Raw'), 'must be a class'),
            ('wrong class', object, 'Protocol subclass'),
        ):
            with self.subTest(value=label):
                with self.assertRaises(RegistryError) as caught:
                    registry.register_protocol(value)  # type: ignore[arg-type]
                self.assertIn(expected, str(caught.exception))

    def test_top_level_link_internet_and_transport_protocol_wrappers(self) -> None:
        # Members live in the per-transport registries GitHub issue #732 split
        # AppType into; the base class itself holds none. 3com-amp3 is registered
        # on both TCP and UDP, and the TCP copy is used, arbitrarily; its .proto
        # names TCP alone (#806), which the notes below rely on.
        from pcapkit.const.reg.apptype import TCP as AppType_TCP
        from pcapkit.const.reg.apptype import UDP as AppType_UDP
        from pcapkit.const.ipx.packet import Packet as IPXPacket
        from pcapkit.const.linux.arphrd import ARPHRD
        from pcapkit.const.reg.apptype import TransportProtocol
        from pcapkit.const.reg.ethertype import EtherType
        from pcapkit.const.reg.linktype import LinkType
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.foundation.registry import protocols as registry
        from pcapkit.corekit.module import ModuleDescriptor
        from pcapkit.foundation.registry.protocols import internet as reg_internet
        from pcapkit.foundation.registry.protocols import link as reg_link
        from pcapkit.foundation.registry.protocols import misc as reg_misc
        from pcapkit.foundation.registry.protocols import protocol as reg_protocol
        from pcapkit.foundation.registry.protocols import transport as reg_transport
        from pcapkit.protocols.protocol import ProtocolBase
        from pcapkit.utilities.exceptions import RegistryError

        protocol_registry = ProtocolBase.__registry__
        UnitProtocol = self._unit_protocol()
        self._guard_registry(protocol_registry, 'UNITPROTOCOL')
        raw_module = ModuleDescriptor('pcapkit.protocols.misc.raw.protocol', 'Raw')

        class_routes = [
            (registry.register_linktype, LinkType.ETHERNET,
             [(reg_misc.Frame, 'register'), (reg_misc.PCAPNG, 'register')]),
            (registry.register_pcap, LinkType.ETHERNET, [(reg_misc.Frame, 'register')]),
            (registry.register_pcapng, LinkType.ETHERNET, [(reg_misc.PCAPNG, 'register')]),
            (registry.register_ethertype, EtherType.Internet_Protocol_version_4,
             [(reg_link.Link, 'register')]),
            (registry.register_loopback, 2, [(reg_link.Loopback, 'register')]),
            (registry.register_arphrd, ARPHRD.FRAD, [(reg_link.LinuxSLL, 'register')]),
            (registry.register_frad, 0xCC, [(reg_link.FRAD, 'register')]),
            (registry.register_netlink, 16, [(reg_link.Netlink, 'register')]),
            (registry.register_mpls, 16, [(reg_link.MPLS, 'register')]),
            (registry.register_radiotap, LinkType.IEEE802_11, [(reg_link.Radiotap, 'register')]),
            (registry.register_transtype, TransType.TCP, [(reg_internet.Internet, 'register')]),
            (registry.register_ipx, IPXPacket.NCP, [(reg_internet.IPX, 'register')]),
            (registry.register_t2, 161, [(reg_transport.T2, 'register')]),
        ]
        for func, code, targets in class_routes:
            with self.subTest(func=f'{func.__name__}-class'):
                patches = [mock.patch.object(target, method) for target, method in targets]
                active = [patch.start() for patch in patches]
                self.addCleanup(lambda patches=patches: [patch.stop() for patch in patches])
                with mock.patch.object(reg_protocol, 'register_protocol') as register_protocol:
                    func(code, UnitProtocol)
                for register in active:
                    register.assert_called()
                    self.assertIs(register.call_args.args[1], UnitProtocol)
                register_protocol.assert_called_once_with(UnitProtocol)
                for patch in patches:
                    patch.stop()

            with self.subTest(func=f'{func.__name__}-descriptor'):
                patches = [mock.patch.object(target, method) for target, method in targets]
                active = [patch.start() for patch in patches]
                self.addCleanup(lambda patches=patches: [patch.stop() for patch in patches])
                with mock.patch.object(reg_protocol, 'register_protocol') as register_protocol:
                    func(code, raw_module)
                for register in active:
                    self.assertIs(register.call_args.args[1], raw_module)
                self.assertEqual(register_protocol.call_args.args[0].__name__, 'Raw')
                for patch in patches:
                    patch.stop()

        # NOTE: with no explicit transport a member registers under its own ``proto``,
        # one transport rather than the whole IANA set (#806), so a TCP one reaches TCP.
        with mock.patch.object(reg_transport.TCP, 'register') as tcp_register:
            with mock.patch.object(reg_transport.UDP, 'register') as udp_register:
                with mock.patch.object(reg_protocol, 'register_protocol') as register_protocol:
                    registry.register_apptype(AppType_TCP.TCP_3com_amp3, UnitProtocol)
        tcp_register.assert_called_once()
        udp_register.assert_not_called()
        register_protocol.assert_called_once_with(UnitProtocol)

        with mock.patch.object(reg_transport.TCP, 'register') as tcp_register:
            with mock.patch.object(reg_transport.UDP, 'register') as udp_register:
                with mock.patch.object(reg_protocol, 'register_protocol') as register_protocol:
                    registry.register_apptype(AppType_TCP.TCP_3com_amp3, UnitProtocol,
                                              transport=TransportProtocol.udp)
        tcp_register.assert_not_called()
        udp_register.assert_called_once()
        register_protocol.assert_called_once_with(UnitProtocol)

        # NOTE: a list naming both transport protocols is the only way to reach both,
        # since no member's ``proto`` is a composite.
        with mock.patch.object(reg_transport.TCP, 'register') as tcp_register:
            with mock.patch.object(reg_transport.UDP, 'register') as udp_register:
                with mock.patch.object(reg_protocol, 'register_protocol') as register_protocol:
                    registry.register_apptype(AppType_TCP.TCP_3com_amp3, UnitProtocol,
                                              transport=[TransportProtocol.tcp, TransportProtocol.udp])
        tcp_register.assert_called_once()
        udp_register.assert_called_once()
        register_protocol.assert_called_once_with(UnitProtocol)

        # NOTE: a descriptor takes the transport by keyword as a class does (#2838).
        with mock.patch.object(reg_transport.TCP, 'register') as tcp_register:
            with mock.patch.object(reg_transport.UDP, 'register') as udp_register:
                with mock.patch.object(reg_protocol, 'register_protocol') as register_protocol:
                    registry.register_apptype(65000, raw_module, transport=TransportProtocol.tcp)
        tcp_register.assert_called_once()
        udp_register.assert_not_called()
        self.assertEqual(register_protocol.call_args.args[0].__name__, 'Raw')

        with self.assertRaises(RegistryError):
            registry.register_apptype(65001, UnitProtocol, transport=TransportProtocol.dccp)

        # NOTE: a bare port number has no ``proto`` to fall back on, so omitting
        # the transport protocol is an error rather than a guess.
        with self.assertRaises(RegistryError):
            registry.register_apptype(65004, UnitProtocol)

        # NOTE: a composite is refused: each item names one transport, and without
        # an ``IntFlag`` base (#808) ``tcp | udp`` is a bare ``int``.
        with self.assertRaises(RegistryError):
            registry.register_apptype(65005, UnitProtocol,
                                      transport=TransportProtocol.tcp | TransportProtocol.udp)

        # NOTE: a ``str`` transport is coerced to the member of that name (ruled on
        # #815), reaching the same registry the member would.
        with mock.patch.object(reg_transport.TCP, 'register') as tcp_register:
            with mock.patch.object(reg_transport.UDP, 'register') as udp_register:
                with mock.patch.object(reg_protocol, 'register_protocol') as register_protocol:
                    registry.register_apptype(65006, UnitProtocol, transport='udp')
        tcp_register.assert_not_called()
        udp_register.assert_called_once()
        register_protocol.assert_called_once_with(UnitProtocol)

        # NOTE: several ``str`` transports in one list reach both registries,
        # exactly like naming both members would.
        with mock.patch.object(reg_transport.TCP, 'register') as tcp_register:
            with mock.patch.object(reg_transport.UDP, 'register') as udp_register:
                with mock.patch.object(reg_protocol, 'register_protocol') as register_protocol:
                    registry.register_apptype(65007, UnitProtocol, transport=('tcp', 'udp'))
        tcp_register.assert_called_once()
        udp_register.assert_called_once()
        register_protocol.assert_called_once_with(UnitProtocol)

        # NOTE: a ``str`` and a member mix freely in the same call.
        with mock.patch.object(reg_transport.TCP, 'register') as tcp_register:
            with mock.patch.object(reg_transport.UDP, 'register') as udp_register:
                with mock.patch.object(reg_protocol, 'register_protocol') as register_protocol:
                    registry.register_apptype(65008, UnitProtocol, transport=['tcp', TransportProtocol.udp])
        tcp_register.assert_called_once()
        udp_register.assert_called_once()
        register_protocol.assert_called_once_with(UnitProtocol)

        # NOTE: a name that matches no member raises, exactly as an unknown
        # member does above -- never a silent skip, never a minted default.
        with self.assertRaises(RegistryError):
            registry.register_apptype(65009, UnitProtocol, transport='bogus')

        # NOTE: refused like the composite member above; on an ``IntFlag`` base (#808)
        # aenum's getitem would parse ``'tcp|udp'`` into a composite and accept it.
        with self.assertRaises(RegistryError):
            registry.register_apptype(65010, UnitProtocol, transport='tcp|udp')

        # NOTE: resolution is case-insensitive -- maintainer ruling on #815 --
        # so ``'TCP'`` and ``'Tcp'`` reach the same registry ``'tcp'`` does.
        with mock.patch.object(reg_transport.TCP, 'register') as tcp_register:
            with mock.patch.object(reg_transport.UDP, 'register') as udp_register:
                with mock.patch.object(reg_protocol, 'register_protocol') as register_protocol:
                    registry.register_apptype(65013, UnitProtocol, transport='TCP')
        tcp_register.assert_called_once()
        udp_register.assert_not_called()
        register_protocol.assert_called_once_with(UnitProtocol)

        with mock.patch.object(reg_transport.TCP, 'register') as tcp_register:
            with mock.patch.object(reg_transport.UDP, 'register') as udp_register:
                with mock.patch.object(reg_protocol, 'register_protocol') as register_protocol:
                    registry.register_apptype(65014, UnitProtocol, transport='Tcp')
        tcp_register.assert_called_once()
        udp_register.assert_not_called()
        register_protocol.assert_called_once_with(UnitProtocol)

        # NOTE: a mixed-case string mixes freely with a member, exactly as the
        # all-lowercase string does above.
        with mock.patch.object(reg_transport.TCP, 'register') as tcp_register:
            with mock.patch.object(reg_transport.UDP, 'register') as udp_register:
                with mock.patch.object(reg_protocol, 'register_protocol') as register_protocol:
                    registry.register_apptype(65015, UnitProtocol, transport=['TCP', TransportProtocol.udp])
        tcp_register.assert_called_once()
        udp_register.assert_called_once()
        register_protocol.assert_called_once_with(UnitProtocol)

        # NOTE: case-insensitivity loosens neither refusal: ``'TCP|UDP'`` and ``'BOGUS'``
        # lowercase to no member name.
        with self.assertRaises(RegistryError):
            registry.register_apptype(65016, UnitProtocol, transport='TCP|UDP')
        with self.assertRaises(RegistryError):
            registry.register_apptype(65017, UnitProtocol, transport='BOGUS')

        # NOTE: a ``str`` and its member reach the registry identically, so the
        # resulting state cannot tell which form was passed.
        with mock.patch.object(reg_transport.TCP, 'register') as tcp_register_str:
            with mock.patch.object(reg_protocol, 'register_protocol'):
                registry.register_apptype(65011, UnitProtocol, transport='tcp')
        with mock.patch.object(reg_transport.TCP, 'register') as tcp_register_member:
            with mock.patch.object(reg_protocol, 'register_protocol'):
                registry.register_apptype(65011, UnitProtocol, transport=TransportProtocol.tcp)
        self.assertEqual(tcp_register_str.call_args, tcp_register_member.call_args)

        # NOTE: neither a ``str`` nor a member raises before the registry loop, since
        # ``1`` (or ``True``) would resolve to TCP and leave a half-written registry.
        for bad_transport in (1, True, [None], [TransportProtocol.tcp, 1], {'tcp'}):
            with self.subTest(transport=bad_transport):
                with mock.patch.object(reg_transport.TCP, 'register') as tcp_register:
                    with mock.patch.object(reg_transport.UDP, 'register') as udp_register:
                        with mock.patch.object(reg_protocol, 'register_protocol') as register_protocol:
                            with self.assertRaises(RegistryError):
                                registry.register_apptype(65012, UnitProtocol, transport=bad_transport)  # type: ignore[arg-type]
                tcp_register.assert_not_called()
                udp_register.assert_not_called()
                register_protocol.assert_not_called()

        # NOTE: real registries show a silent drop that mocks would hide.
        self._guard_registry(reg_transport.TCP.__proto__, 65200)
        self._guard_registry(reg_transport.UDP.__proto__, 65200)
        with mock.patch.object(reg_protocol, 'register_protocol'):
            registry.register_apptype(65200, UnitProtocol, transport=TransportProtocol.udp)
        self.assertNotIn(65200, reg_transport.TCP.__proto__)
        self.assertIs(reg_transport.UDP.__proto__[65200], UnitProtocol)

        # NOTE: a list of members registers under each, ``udp`` then ``tcp``.
        self._guard_registry(reg_transport.TCP.__proto__, 65201)
        self._guard_registry(reg_transport.UDP.__proto__, 65201)
        with mock.patch.object(reg_protocol, 'register_protocol'):
            registry.register_apptype(65201, UnitProtocol, transport=[TransportProtocol.udp, TransportProtocol.tcp])
        self.assertIs(reg_transport.TCP.__proto__[65201], UnitProtocol)
        self.assertIs(reg_transport.UDP.__proto__[65201], UnitProtocol)

        # NOTE: a ``str`` transport reaches the registry a member does, through ``str`` coercion.
        self._guard_registry(reg_transport.TCP.__proto__, 65202)
        self._guard_registry(reg_transport.UDP.__proto__, 65202)
        with mock.patch.object(reg_protocol, 'register_protocol'):
            registry.register_apptype(65202, UnitProtocol, transport='udp')
        self.assertNotIn(65202, reg_transport.TCP.__proto__)
        self.assertIs(reg_transport.UDP.__proto__[65202], UnitProtocol)

        # NOTE: with no transport, the port's ``AppType`` member gives one.
        self._guard_registry(reg_transport.TCP.__proto__, AppType_TCP.TCP_3exmp.port)
        self._guard_registry(reg_transport.UDP.__proto__, AppType_TCP.TCP_3exmp.port)
        with mock.patch.object(reg_protocol, 'register_protocol'):
            registry.register_apptype(AppType_TCP.TCP_3exmp, raw_module)
        self.assertEqual(reg_transport.TCP.__proto__[AppType_TCP.TCP_3exmp.port].__name__, 'Raw')

        self._guard_registry(reg_transport.TCP.__proto__, 65203)
        self._guard_registry(reg_transport.UDP.__proto__, 65203)
        with mock.patch.object(reg_protocol, 'register_protocol'):
            registry.register_apptype(65203, raw_module, transport=TransportProtocol.udp)
        self.assertNotIn(65203, reg_transport.TCP.__proto__)
        self.assertEqual(reg_transport.UDP.__proto__[65203].__name__, 'Raw')

        # NOTE: a third positional is refused outright (#2838), never read as a
        # class name or a transport, and nothing is written.
        with mock.patch.object(reg_protocol, 'register_protocol'):
            with self.assertRaises(TypeError):
                registry.register_apptype(65204, raw_module, 'tcp')  # type: ignore[misc]
        self.assertNotIn(65204, reg_transport.TCP.__proto__)
        self.assertNotIn(65204, reg_transport.UDP.__proto__)

        with mock.patch.object(reg_transport.TCP, 'register') as tcp_register:
            with mock.patch.object(reg_protocol, 'register_protocol') as register_protocol:
                registry.register_tcp(AppType_TCP.TCP_3exmp, UnitProtocol)
        tcp_register.assert_called_once_with(AppType_TCP.TCP_3exmp.port, UnitProtocol)
        register_protocol.assert_called_once_with(UnitProtocol)

        with mock.patch.object(reg_transport.TCP, 'register') as tcp_register:
            with mock.patch.object(reg_protocol, 'register_protocol') as register_protocol:
                registry.register_tcp(65002, raw_module)
        self.assertIs(tcp_register.call_args.args[1], raw_module)
        self.assertEqual(register_protocol.call_args.args[0].__name__, 'Raw')

        with mock.patch.object(reg_transport.UDP, 'register') as udp_register:
            with mock.patch.object(reg_protocol, 'register_protocol') as register_protocol:
                registry.register_udp(AppType_UDP.UDP_2ping, UnitProtocol)
        udp_register.assert_called_once_with(AppType_UDP.UDP_2ping.port, UnitProtocol)
        register_protocol.assert_called_once_with(UnitProtocol)

        with mock.patch.object(reg_transport.UDP, 'register') as udp_register:
            with mock.patch.object(reg_protocol, 'register_protocol') as register_protocol:
                registry.register_udp(65003, raw_module)
        self.assertIs(udp_register.call_args.args[1], raw_module)
        self.assertEqual(register_protocol.call_args.args[0].__name__, 'Raw')

    def test_register_apptype_refuses_a_module_name_string(self) -> None:
        """#2838: a module name is not an entry; a descriptor names the class.

        Through 1.6 ``register_apptype(code, module_name)`` built a descriptor
        from a ``class_`` that defaulted to :data:`NULL`, which is how GitHub
        issues #832 and #833 arose. A :class:`str` is now refused with
        :exc:`RegistryError` before anything is written.

        """
        from pcapkit.const.reg.apptype import TCP as AppType_TCP
        from pcapkit.foundation.registry import protocols as registry
        from pcapkit.foundation.registry.protocols import protocol as reg_protocol
        from pcapkit.foundation.registry.protocols import transport as reg_transport
        from pcapkit.utilities.exceptions import RegistryError

        raw_module_name = 'pcapkit.protocols.misc.raw.protocol'
        port = AppType_TCP.TCP_3exmp.port

        self._guard_registry(reg_transport.TCP.__proto__, port)
        before = dict(reg_transport.TCP.__proto__)
        with mock.patch.object(reg_protocol, 'register_protocol') as register_protocol:
            for call in (lambda: registry.register_apptype(AppType_TCP.TCP_3exmp, raw_module_name),
                         lambda: registry.register_tcp(port, raw_module_name)):
                with self.assertRaisesRegex(RegistryError, 'must be a class'):
                    call()  # type: ignore[arg-type]
        register_protocol.assert_not_called()
        self.assertEqual(reg_transport.TCP.__proto__, before)

    def test_register_apptype_descriptor_with_a_null_string_name_is_a_class_name(self) -> None:
        """GitHub issue #833: ``'(null)'`` in a descriptor is data, not the sentinel.

        Passed in a :class:`~pcapkit.corekit.module.ModuleDescriptor`, it must
        be resolved as an ordinary (missing) class name, the same way any
        other wrong class name is, and the failure must name the module and
        the literal ``'(null)'`` that was looked up.

        """
        from pcapkit.const.reg.apptype import TransportProtocol
        from pcapkit.corekit.module import ModuleDescriptor
        from pcapkit.foundation.registry import protocols as registry
        from pcapkit.foundation.registry.protocols import protocol as reg_protocol
        from pcapkit.foundation.registry.protocols import transport as reg_transport
        from pcapkit.utilities.exceptions import ProtocolError

        raw_module_name = 'pcapkit.protocols.misc.raw.protocol'
        port = 65213

        self._guard_registry(reg_transport.TCP.__proto__, port)
        with mock.patch.object(reg_protocol, 'register_protocol'):
            with self.assertRaises(ProtocolError) as caught:
                registry.register_apptype(port, ModuleDescriptor(raw_module_name, '(null)'),
                                          transport=TransportProtocol.tcp)
        self.assertIn(raw_module_name, str(caught.exception))
        self.assertIn("'(null)'", str(caught.exception))

    def test_register_apptype_transport_is_keyword_only_and_closed(self) -> None:
        """#2838: ``transport`` is keyword-only, and ``class_`` is no keyword at all.

        Its :data:`None` default means "the member's own ``proto``", so a bare
        port with none names nothing, while the string ``'(null)'`` is an
        ordinary, unrecognised transport name.

        """
        from pcapkit.corekit.sentinels import NULL
        from pcapkit.foundation.registry import protocols as registry
        from pcapkit.utilities.exceptions import RegistryError

        UnitProtocol = self._unit_protocol()

        with self.assertRaises(TypeError):
            registry.register_apptype(65210, UnitProtocol, class_=NULL)  # type: ignore[call-arg]

        with self.assertRaises(RegistryError) as caught_absent:
            registry.register_apptype(65210, UnitProtocol, transport=None)
        self.assertIn('no transport protocol given', str(caught_absent.exception))

        with self.assertRaises(RegistryError) as caught_present:
            registry.register_apptype(65211, UnitProtocol, transport='(null)')
        self.assertIn("unknown transport protocol: '(null)'", str(caught_present.exception))

    def test_register_tcp_bad_class_name_raises_protocolerror(self) -> None:
        """GitHub issue #832: the fix is family-wide, not one function.

        :func:`register_tcp` resolves a descriptor's class as
        :func:`register_apptype` does, so it must fail a bad class name the
        same way.

        """
        from pcapkit.corekit.module import ModuleDescriptor
        from pcapkit.foundation.registry import protocols as registry
        from pcapkit.foundation.registry.protocols import protocol as reg_protocol
        from pcapkit.foundation.registry.protocols import transport as reg_transport
        from pcapkit.utilities.exceptions import ProtocolError

        raw_module_name = 'pcapkit.protocols.misc.raw.protocol'
        port = 65212

        self._guard_registry(reg_transport.TCP.__proto__, port)
        with mock.patch.object(reg_protocol, 'register_protocol'):
            with self.assertRaises(ProtocolError) as caught:
                registry.register_tcp(port, ModuleDescriptor(raw_module_name, 'NotAClass'))
        message = str(caught.exception)
        self.assertIn(raw_module_name, message)
        self.assertIn("'NotAClass'", message)

    def test_option_like_registry_wrappers_validate_methods_and_register_schema(self) -> None:
        from pcapkit.const.hip.parameter import Parameter
        from pcapkit.const.http.frame import Frame as HTTPFrame
        from pcapkit.const.icmp.card_option_type import CARDOptionType
        from pcapkit.const.icmp.cxtp_message_type import CXTPMessageType
        from pcapkit.const.icmp.extension_class import ExtensionClass
        from pcapkit.const.icmp.fmipv4_option_type import FMIPv4OptionType
        from pcapkit.const.ipv4.option_number import OptionNumber
        from pcapkit.const.ipv6.option import Option as IPv6Option
        from pcapkit.const.ipv6.routing import Routing
        from pcapkit.const.ipv6.srh_tlv import SRHTLV
        from pcapkit.const.mh.cga_extension import CGAExtension
        from pcapkit.const.mh.option import Option as MHOption
        from pcapkit.const.mh.packet import Packet as MHPacket
        from pcapkit.const.pcapng.block_type import BlockType
        from pcapkit.const.pcapng.option_type import OptionType
        from pcapkit.const.pcapng.record_type import RecordType
        from pcapkit.const.pcapng.secrets_type import SecretsType
        from pcapkit.const.sctp.cause_code import CauseCode
        from pcapkit.const.sctp.chunk import Chunk
        from pcapkit.const.sctp.parameter import Parameter as SCTPParameter
        from pcapkit.const.radiotap.field_type import FieldType
        from pcapkit.const.tcp.mp_tcp_option import MPTCPOption
        from pcapkit.const.tcp.option import Option as TCPOption
        from pcapkit.foundation.registry import protocols as registry
        from pcapkit.foundation.registry.protocols import application as reg_application
        from pcapkit.foundation.registry.protocols import internet as reg_internet
        from pcapkit.foundation.registry.protocols import link as reg_link
        from pcapkit.foundation.registry.protocols import misc as reg_misc
        from pcapkit.foundation.registry.protocols import transport as reg_transport
        from pcapkit.utilities.exceptions import RegistryError

        cases = [
            (registry.register_ipv4_option, reg_internet.IPv4, '_read_opt_unit',
             reg_internet.Schema_IPv4_Option, 'register_option', OptionNumber.NOP),
            (registry.register_hip_parameter, reg_internet.HIP, '_read_param_unit',
             reg_internet.Schema_HIP_Parameter, 'register_parameter', Parameter.HIP_TRANSFORM),
            (registry.register_hopopt_option, reg_internet.HOPOPT, '_read_opt_unit',
             reg_internet.Schema_HOPOPT_Option, 'register_option', IPv6Option.Pad1),
            (registry.register_ipv6_opts_option, reg_internet.IPv6_Opts, '_read_opt_unit',
             reg_internet.Schema_IPv6_Opts_Option, 'register_option', IPv6Option.Pad1),
            (registry.register_ipv6_route_routing, reg_internet.IPv6_Route, '_read_data_type_unit',
             reg_internet.Schema_IPv6_Route_RoutingType, 'register_routing', Routing.Source_Route),
            (registry.register_ipv6_route_srh_tlv, reg_internet.IPv6_Route, '_read_srh_tlv_unit',
             reg_internet.Schema_IPv6_Route_TLV, 'register_srh_tlv', SRHTLV.HMAC_TLV),
            (registry.register_mh_message, reg_internet.MH, '_read_msg_unit',
             reg_internet.Schema_MH_Packet, 'register_message', MHPacket.Binding_Refresh_Request),
            (registry.register_mh_option, reg_internet.MH, '_read_opt_unit',
             reg_internet.Schema_MH_Option, 'register_option', MHOption.Pad1),
            (registry.register_mh_extension, reg_internet.MH, '_read_ext_unit',
             reg_internet.Schema_MH_CGAExtension, 'register_extension', CGAExtension.Multi_Prefix),
            (registry.register_icmp_object, reg_internet.ICMP, '_read_obj_unit',
             reg_internet.Schema_ICMP_ExtensionObject, 'register_object', ExtensionClass.MPLS_Label_Stack_Class),
            (registry.register_icmp_card_option, reg_internet.ICMP, '_read_card_unit',
             reg_internet.Schema_ICMP_CARDOption, 'register_card_option', CARDOptionType.CARD_Request_option),
            (registry.register_icmp_cxtp_message, reg_internet.ICMP, '_read_cxtp_unit',
             reg_internet.Schema_ICMP_CXTPMessage, 'register_cxtp_message', CXTPMessageType.CTAR),
            (registry.register_icmp_fmipv4_option, reg_internet.ICMP, '_read_fmipv4_unit',
             reg_internet.Schema_ICMP_FMIPv4Option, 'register_fmipv4_option',
             FMIPv4OptionType.Link_Layer_Address_Option_Format),
            (registry.register_tcp_option, reg_transport.TCP, '_read_mode_unit',
             reg_transport.Schema_TCP_Option, 'register_option', TCPOption.No_Operation),
            (registry.register_tcp_mp_option, reg_transport.TCP, '_read_mptcp_unit',
             reg_transport.Schema_TCP_MPTCP, 'register_mp_option', MPTCPOption.MP_CAPABLE),
            (registry.register_sctp_chunk, reg_transport.SCTP, '_read_chunk_unit',
             reg_transport.Schema_SCTP_Chunk, 'register_chunk', Chunk.Payload_Data),
            (registry.register_sctp_parameter, reg_transport.SCTP, '_read_param_unit',
             reg_transport.Schema_SCTP_Parameter, 'register_parameter', SCTPParameter.Heartbeat_Info),
            (registry.register_sctp_cause, reg_transport.SCTP, '_read_cause_unit',
             reg_transport.Schema_SCTP_ErrorCause, 'register_cause', CauseCode.Stale_Cookie),
            (registry.register_http_frame, reg_application.HTTPv2, '_read_http_unit',
             reg_application.Schema_HTTP_FrameType, 'register_frame', HTTPFrame.DATA),
            (registry.register_pcapng_block, reg_misc.PCAPNG, '_read_block_unit',
             reg_misc.Schema_PCAPNG_BlockType, 'register_block', BlockType.Section_Header_Block),
            (registry.register_pcapng_option, reg_misc.PCAPNG, '_read_option_unit',
             reg_misc.Schema_PCAPNG_Option, 'register_option', OptionType.opt_endofopt),
            (registry.register_pcapng_record, reg_misc.PCAPNG, '_read_record_unit',
             reg_misc.Schema_PCAPNG_NameResolutionRecord, 'register_record',
             RecordType.nrb_record_ipv4),
            (registry.register_pcapng_secrets, reg_misc.PCAPNG, '_read_secrets_unit',
             reg_misc.Schema_PCAPNG_DSBSecrets, 'register_secrets', SecretsType.TLS_Key_Log),
            (registry.register_radiotap_field, reg_link.Radiotap, '_read_field_unit',
             reg_link.Schema_Radiotap_Field, 'register_field', FieldType.TSFT),
        ]

        schema = object
        for func, owner, attr, schema_owner, register_name, code in cases:
            with self.subTest(func=f'{func.__name__}-invalid'):
                with self.assertRaises(RegistryError):
                    func(code, 'missing')  # type: ignore[arg-type]

            setattr(owner, attr, lambda *args, **kwargs: None)
            try:
                with self.subTest(func=f'{func.__name__}-valid'):
                    with mock.patch.object(owner, register_name) as register:
                        with mock.patch.object(schema_owner, 'register') as schema_register:
                            func(code, 'unit', schema=schema)  # type: ignore[arg-type]
                    register.assert_called_once_with(code, 'unit')
                    schema_register.assert_called_once_with(code, schema)

                with self.subTest(func=f'{func.__name__}-callable'):
                    parser = (lambda *args, **kwargs: None, lambda *args, **kwargs: None)
                    with mock.patch.object(owner, register_name) as register:
                        func(code, parser)  # type: ignore[arg-type]
                    register.assert_called_once_with(code, parser)
            finally:
                delattr(owner, attr)

    def test_schema_registrars_share_one_signature_contract(self) -> None:
        """Every schema-taking ``register_*`` helper exposes the same call shape.

        ``code`` and ``meth`` are positional, ``schema`` is keyword-only. See #516,
        where :func:`~pcapkit.foundation.registry.protocols.register_mh_extension`
        was missing the ``*`` that its siblings carry and so accepted ``schema``
        positionally.

        """
        from pcapkit.foundation.registry import protocols as registry
        from pcapkit.utilities.exceptions import BaseError

        siblings = {}
        for name in registry.__all__:
            if not name.startswith('register_'):
                continue
            signature = inspect.signature(getattr(registry, name))
            if 'schema' in signature.parameters:
                siblings[name] = signature

        for name in SCHEMA_REGISTRARS:
            self.assertIn(name, siblings)

        sentinel = object()
        for name, signature in sorted(siblings.items()):
            with self.subTest(func=name):
                parameters = signature.parameters

                schema = parameters['schema']
                self.assertIs(schema.kind, inspect.Parameter.KEYWORD_ONLY)
                self.assertIsNone(schema.default)

                for positional in ('code', 'meth'):
                    parameter = parameters[positional]
                    self.assertIn(parameter.kind, (inspect.Parameter.POSITIONAL_ONLY,
                                                   inspect.Parameter.POSITIONAL_OR_KEYWORD))
                    self.assertIs(parameter.default, inspect.Parameter.empty)

                # Binding is the contract stated behaviourally: ``code`` and ``meth``
                # take positionally, ``schema`` only by keyword. Nothing is called,
                # so this stays free of registry side effects.
                signature.bind(sentinel, sentinel)
                signature.bind(sentinel, sentinel, schema=sentinel)
                with self.assertRaises(TypeError):
                    signature.bind(sentinel, sentinel, sentinel)

                # The assertions above describe :mod:`inspect`'s model of the
                # signature; this one is the function itself refusing the
                # positional form. A keyword-only parameter is rejected while
                # the interpreter binds arguments, before the body runs, so no
                # registry state is touched even though this is a real call.
                with self.assertRaises(TypeError) as caught:
                    getattr(registry, name)(sentinel, sentinel, sentinel)

                # ``RegistryError`` derives from ``TypeError``, so a bare
                # ``assertRaises(TypeError)`` would also be satisfied by a body
                # that accepted a third positional and then rejected its value
                # -- exactly the #516 behaviour this test exists to forbid.
                # Pin the interpreter's arity error, not a library one.
                self.assertNotIsInstance(caught.exception, BaseError)
                self.assertRegex(str(caught.exception), 'positional argument')


if __name__ == '__main__':
    unittest.main()
