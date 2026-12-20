# -*- coding: utf-8 -*-
"""Every protocol class's ``alias`` is readable before a read, and its own (#3719).

The owner ruled on #3717 that ``alias`` is a protocol's display name, the acronym
or short name its RFC, IEEE, IANA or vendor document uses. :data:`EXPECTED` pins
the name each class the ruling settled reads before a packet is read; a parsed
layer keeps its per-packet value, as ``InARP`` or ``TLS 1.2``. ``in`` and ``[]``
on a frame match a layer's alias, as :class:`~pcapkit.corekit.protochain.ProtoChain`
does.

This module is unit-tier and reads no capture.

"""
from __future__ import annotations

import collections
import importlib
import importlib.util
import pkgutil
import struct
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a sweep over every protocol class.
__tier__ = 'LATEST'

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)

#: ``module.Class`` path: the alias it reads before a read, with its source.
EXPECTED = {
    # versioned members
    'pcapkit.protocols.internet.icmpv4.protocol.ICMPv4': 'ICMPv4',              # RFC 4884 sec. 1
    'pcapkit.protocols.internet.igmpv1.protocol.IGMPv1': 'IGMPv1',              # RFC 2236 sec. 2.1
    'pcapkit.protocols.application.dhcpv4.protocol.DHCPv4': 'DHCPv4',           # RFC 8415 sec. 4.2
    'pcapkit.protocols.application.snmpv1.protocol.SNMPv1': 'SNMPv1',           # RFC 3411 sec. 2.14
    'pcapkit.protocols.application.sslv3.protocol.SSLv3': 'SSLv3',              # RFC 7568
    'pcapkit.protocols.application.bgpv1.protocol.BGPv1': 'BGP-1',              # the family's numbering
    'pcapkit.protocols.application.bgpv2.protocol.BGPv2': 'BGP-2',              # RFC 1267 app. 3
    'pcapkit.protocols.application.bgpv3.protocol.BGPv3': 'BGP-3',              # RFC 1267 app. 3
    # renamed
    'pcapkit.protocols.application.mqttv311.protocol.MQTTv311': 'MQTT v3.1.1',  # MQTT 5.0 sec. 1.8.1
    'pcapkit.protocols.application.mqttv5.protocol.MQTTv5': 'MQTT v5.0',        # MQTT 5.0 sec. 1.8.2
    'pcapkit.protocols.application.ftp_data.protocol.FTP_DATA': 'FTP-DATA',     # IANA, TCP port 20
    'pcapkit.protocols.application.ntp_control.protocol.NTPControl': 'NTP Control Message',  # RFC 9327 sec. 2
    'pcapkit.protocols.link.linux_sll1.protocol.LinuxSLL1': 'LINUX_SLL',        # libpcap, link type 113
    'pcapkit.protocols.link.c_tag.protocol.C_Tag': 'C-Tag',                     # IANA, EtherType 0x8100
    'pcapkit.protocols.link.s_tag.protocol.S_Tag': 'S-Tag',                     # IANA, EtherType 0x88A8
    # per-packet, named before a read
    'pcapkit.protocols.link.arp.protocol.ARP': 'ARP',
    'pcapkit.protocols.link.inarp.protocol.InARP': 'InARP',
    'pcapkit.protocols.application.rarp.protocol.RARP': 'RARP',
    'pcapkit.protocols.application.drarp.protocol.DRARP': 'DRARP',
    'pcapkit.protocols.internet.hip.protocol.HIP': 'HIP',
    'pcapkit.protocols.application.http.protocol.HTTP': 'HTTP',
    'pcapkit.protocols.application.httpv1.protocol.HTTPv1': 'HTTP/1.x',         # RFC 9112 sec. 2.3
    'pcapkit.protocols.application.ospf.protocol.OSPF': 'OSPF',
    'pcapkit.protocols.application.ospfv1.protocol.OSPFv1': 'OSPFv1',
    'pcapkit.protocols.application.ospfv2.protocol.OSPFv2': 'OSPFv2',
    'pcapkit.protocols.application.ospfv3.protocol.OSPFv3': 'OSPFv3',
    'pcapkit.protocols.internet.igmp.protocol.IGMP': 'IGMP',                    # RFC 3376
    'pcapkit.protocols.application.ntp_message.protocol.NTPMessage': 'NTP',
    'pcapkit.protocols.application.stpv0.protocol.STPv0': 'STP',
    # unchanged
    'pcapkit.protocols.link.frad.protocol.FRAD': 'FRAD',
    'pcapkit.protocols.link.ieee802_11.protocol.IEEE802_11': '802.11',
    'pcapkit.protocols.link.linux_sll2.protocol.LinuxSLL2': 'LINUX_SLL2',
    'pcapkit.protocols.application.taliv1.protocol.TALIv1': 'TALIv1',
    'pcapkit.protocols.application.taliv2.protocol.TALIv2': 'TALIv2',
    'pcapkit.protocols.internet.ipv6_ext.protocol.IPv6_Ext': 'IPv6-Ext',
    'pcapkit.protocols.internet.ipv6_frag.protocol.IPv6_Frag': 'IPv6-Frag',
    'pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts': 'IPv6-Opts',
    'pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route': 'IPv6-Route',
}

#: Classes sharing an alias. Each base always builds a member in ``__new__``, so no
#: layer reads the base's.
SHARED = (frozenset({'STP', 'STPv0'}), frozenset({'NTP', 'NTPMessage'}))

#: An InARP-Request (operation 8) over Ethernet and IPv4, RFC 2390.
INARP_REQUEST = bytes.fromhex('000108000604' '0008' '001122334455' '0a000001'
                              '66778899aabb' '00000000')

#: A TLS 1.2 application_data record of one octet.
TLS12_RECORD = bytes.fromhex('17' '0303' '0001' '00')


def _ethernet(ethertype: 'int', payload: 'bytes') -> 'bytes':
    """An Ethernet II frame carrying ``payload`` at ``ethertype``."""
    return bytes.fromhex('ffffffffffff' '001122334455') + struct.pack('!H', ethertype) + payload


def _load(path: 'str') -> 'Any':
    """The object a dotted ``module.Name`` path names."""
    module, _, name = path.rpartition('.')
    return getattr(importlib.import_module(module), name)


def _protocols() -> 'list[type]':
    """Every :class:`~pcapkit.protocols.protocol.ProtocolBase` descendant pcapkit ships, sorted."""
    import pcapkit.protocols as protopkg
    from pcapkit.protocols.protocol import ProtocolBase

    for info in pkgutil.walk_packages(protopkg.__path__, prefix='pcapkit.protocols.'):
        importlib.import_module(info.name)

    found = set()  # type: set[type]
    stack = [ProtocolBase]  # type: list[type]
    while stack:
        for sub in stack.pop().__subclasses__():
            if sub not in found:
                found.add(sub)
                stack.append(sub)
    return sorted((cls for cls in found if cls.__module__.startswith('pcapkit.')),
                  key=lambda cls: (cls.__module__, cls.__qualname__))


def _unread(cls: 'type') -> 'Any':
    """An instance of ``cls`` no packet was read into, bypassing a dispatching ``__new__``.

    An abstract family base is instantiated with its abstract methods cleared, as
    its getters run on a member that inherits them.

    """
    with mock.patch.object(cls, '__abstractmethods__', frozenset()):
        return object.__new__(cls)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class ProtocolAliasTests(unittest.TestCase):
    """Every class's alias is readable before a read and its own."""

    def setUp(self) -> None:
        # Walks every ProtocolBase subclass, so a test protocol another class built is
        # not among them.
        reimport_once_per_class(self, restore=True)

    def _aliases(self) -> 'dict[type, str]':
        aliases = {}  # type: dict[type, str]
        for cls in _protocols():
            with self.subTest(protocol=f'{cls.__module__}.{cls.__qualname__}'):
                alias = _unread(cls).alias
                self.assertIsInstance(alias, str)
                self.assertTrue(alias)
                aliases[cls] = alias
        return aliases

    def test_every_class_reads_an_alias_before_a_read(self) -> None:
        self.assertTrue(self._aliases())

    def test_no_two_classes_share_an_alias(self) -> None:
        groups = collections.defaultdict(set)  # type: dict[str, set[str]]
        for cls, alias in self._aliases().items():
            groups[alias.upper()].add(cls.__name__)
        shared = {frozenset(names) for names in groups.values() if len(names) > 1}
        self.assertEqual(shared, set(SHARED))

    def test_each_settled_class_reads_its_documented_name(self) -> None:
        for path, alias in EXPECTED.items():
            with self.subTest(protocol=path):
                self.assertEqual(_unread(_load(path)).alias, alias)

    def test_a_parsed_layer_keeps_its_per_packet_alias(self) -> None:
        from pcapkit.protocols.application.sslv3.protocol import SSLv3
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.protocols.link.arp.protocol import ARP

        self.assertEqual(ARP(INARP_REQUEST).alias, 'InARP')
        self.assertEqual(TLS(TLS12_RECORD).alias, 'TLS 1.2')
        self.assertEqual(SSLv3(TLS12_RECORD).alias, 'TLS 1.2')


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class FrameAliasLookupTests(unittest.TestCase):
    """``in`` and ``[]`` on a frame match a layer's alias, as ``ProtoChain`` does."""

    def test_a_layer_is_found_by_its_per_packet_alias(self) -> None:
        from pcapkit.protocols.link.arp.protocol import ARP
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        frame = Ethernet(_ethernet(0x0806, INARP_REQUEST))
        self.assertEqual(str(frame.protochain), 'Ethernet:InARP')
        for key in ('InARP', 'inarp'):
            with self.subTest(key=key):
                self.assertIn(key, frame)
                self.assertIn(key, frame.protochain)
                self.assertIs(type(frame[key]), ARP)

    def test_a_layer_is_found_by_an_alias_no_registry_key_holds(self) -> None:
        from pcapkit.protocols.link.c_tag.protocol import C_Tag
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        frame = Ethernet(_ethernet(0x8100, bytes.fromhex('0064') + struct.pack('!H', 0x0806) + INARP_REQUEST))
        self.assertEqual(str(frame.protochain), 'Ethernet:C-Tag:InARP')
        self.assertIn('C-Tag', frame)
        self.assertIs(type(frame['c-tag']), C_Tag)
        self.assertNotIn('S-Tag', frame)

    def test_a_layer_matches_its_own_alias(self) -> None:
        from pcapkit.protocols.application.tls.protocol import TLS

        record = TLS(TLS12_RECORD)
        self.assertIn('TLS 1.2', record)
        self.assertIs(record['TLS 1.2'], record)
        self.assertNotIn('TLS 1.3', record)


if __name__ == '__main__':
    unittest.main()
