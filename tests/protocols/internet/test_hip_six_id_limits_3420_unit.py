# -*- coding: utf-8 -*-
"""HIP_TRANSFORM, NAT_TRAVERSAL_MODE and ESP_TRANSFORM of more than six IDs (GitHub issue #3420).

A sender puts at most six IDs in each: Suite IDs in a HIP_TRANSFORM (RFC 5201 section
5.2.7), Mode IDs in a NAT_TRAVERSAL_MODE (RFC 5770 section 5.4) and Suite IDs in an
ESP_TRANSFORM (RFC 7402 section 5.1.2). A recipient of the first two accepts the first six
and drops the rest, which ``excess`` keeps, and one of an ESP_TRANSFORM handles them all.
Unset, more than six warns on a parse through ``nonconforming``, rebuilds byte-exactly and
is refused on a construction, as HIP_CIPHER is (#3413). ``wireshark`` reads and builds them
silently, every ID in the list, as Wireshark 4.6.10's ``dissect_hip_tlv`` lists each one its
Length holds; ``dpkt`` and ``scapy`` are as unset, as DPKT 1.9.8 and Scapy 2.8.0 dissect no
HIP. An ENCRYPTED takes its cipher from the first six Cipher IDs of a HIP_CIPHER under every
value, as a recipient drops the rest and Wireshark looks no cipher up. Every case builds its
own octets, so this is the unit tier.

"""
from __future__ import annotations

import contextlib
import importlib.util
import re
import struct
import unittest
import warnings
from typing import TYPE_CHECKING, NamedTuple
from unittest import mock

from tests._support import reimport_once_per_class
from tests.foundation import _roundtrip as wire

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): one rule of one protocol, case by case.
__tier__ = 'LATEST'

#: Whether DPKT and Scapy are installed, for the tests checking each engine itself.
HAS_DPKT = importlib.util.find_spec('dpkt') is not None
HAS_SCAPY = importlib.util.find_spec('scapy') is not None

#: ID counts past the six each RFC allows, odd and even.
OVER = (7, 8, 9, 13)

#: Every value of ``PCAPKIT_MIMIC`` that is as unset at these sites.
UNSET = (None, 'dpkt', 'scapy')


class Site(NamedTuple):
    """One parameter capping its IDs at six."""

    #: Parameter code.
    code: int
    #: HIP version the parameter is read under.
    version: int
    #: Whether two reserved octets lead the IDs.
    reserved: bool
    #: The data model's field of the IDs.
    field: str
    #: The ``from_fields`` keyword taking the IDs.
    keyword: str
    #: What one ID is called.
    name: str
    #: Whether a recipient drops the IDs past the sixth.
    drop: bool


#: Each parameter of #3420, by name.
SITES = {
    'HIP_TRANSFORM': Site(577, 1, False, 'suite_id', 'suites', 'Suite ID', True),  # RFC 5201 s5.2.7
    'NAT_TRAVERSAL_MODE': Site(608, 2, True, 'mode_id', 'modes', 'Mode ID', True),  # RFC 5770 s5.4
    'ESP_TRANSFORM': Site(4095, 2, True, 'suite_id', 'suites', 'Suite ID', False),  # RFC 7402 s5.1.2
}


def param(code: int, body: bytes) -> bytes:
    """A HIP parameter of ``body``, padded to eight octets (RFC 7401 s5.2.1)."""
    data = struct.pack('!HH', code, len(body)) + body
    return data + bytes(-len(data) % 8)


def ids(site: Site, count: int) -> bytes:
    """A ``site`` parameter of the distinct IDs 1 to ``count``."""
    return param(site.code, (b'\x00\x00' if site.reserved else b'') + struct.pack(f'!{count}H', *range(1, count + 1)))


def hip(params: bytes, version: int = 2) -> bytes:
    """A HIP I1 packet, next header 59, of the parameters ``params`` (RFC 7401 s5.1)."""
    return bytes([59, (32 + len(params)) // 8, 0x01, version << 4 | 0x01]) + bytes(36) + params


def over(site: Site, count: int) -> str:
    """What more than six IDs of ``site`` are warned of or refused."""
    return f'HIPv{site.version}: [ParamNo {site.code}] invalid format: {count} {site.name}s, more than 6'


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


@contextlib.contextmanager
def reported() -> 'Iterator[list[str]]':
    """Collect what the block warns of."""
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        messages = []  # type: list[str]
        yield messages
    messages.extend(str(item.message) for item in caught)


def read(cls: 'Any', data: bytes) -> 'tuple[Any, list[str], Any, list[str]]':
    """Parse ``data`` as ``cls`` and rebuild it, each with what it warned of."""
    with reported() as parsed:
        proto = cls(data)
    with reported() as rebuilt:
        again = cls.from_data(proto.info)
    return proto, parsed, again, rebuilt


def construct(site: Site, given: 'Any') -> 'tuple[Any, list[str]]':
    """Construct a HIP I1 packet of one ``site`` parameter of ``given``, with what it warned of.

    ``given`` is a count, for the IDs 1 to it, or the parameter's parsed data.

    """
    from pcapkit.const.hip.parameter import Parameter
    from pcapkit.protocols.internet.hip.protocol import HIP

    value = {site.keyword: list(range(1, given + 1))} if isinstance(given, int) else given
    with reported() as made:
        built = HIP.from_fields(parameters=[(Parameter(site.code), value)], extension=True, next=59, packet=1,
                                checksum=b'\x00\x00', controls_anonymous=False, shit=0, rhit=0, payload=b'',
                                version=site.version)
    return built, made


class HIPSixIDLimitTests(unittest.TestCase):
    """Each value's parse, rebuild and construction of more than six IDs, per parameter."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_a_parse_warns_and_rebuilds_byte_exactly(self) -> None:
        from pcapkit.const.hip.parameter import Parameter
        from pcapkit.protocols.internet.hip.protocol import HIP

        for name, site in SITES.items():
            for value in UNSET:
                for count in OVER:
                    data = hip(ids(site, count), site.version)
                    with self.subTest(site=name, mimic=value, count=count), mimic(value):
                        proto, parsed, again, rebuilt = read(HIP, data)
                        self.assertEqual((parsed, rebuilt), ([over(site, count)], [over(site, count)]))
                        self.assertEqual(again.data.hex(), data.hex())
                        self.assertEqual(again.info, proto.info)
                        item = proto.info.parameters[Parameter(site.code)]
                        self.assertEqual(item.length, len(data) - 40)
                        start = 44 + 2 * site.reserved
                        if site.drop:
                            # a recipient accepts the first six and drops the rest
                            self.assertEqual([int(i) for i in item[site.field]], [1, 2, 3, 4, 5, 6])
                            self.assertEqual(item.excess.hex(), data[start + 12:start + 2 * count].hex())
                        else:
                            # RFC 7402 s5.1.2: a recipient handles more than six, so none is dropped
                            self.assertEqual([int(i) for i in item[site.field]], list(range(1, count + 1)))
                            self.assertNotIn('excess', item)

    def test_under_ipv6_it_reads_on(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for name, site in SITES.items():
            for count in OVER:
                data = wire.ipv6(hip(ids(site, count), site.version), nxt=139)
                with self.subTest(site=name, count=count), mimic(None):
                    with self.assertNoLogs('pcapkit', level='ERROR'):
                        proto, parsed, again, rebuilt = read(IPv6, data)
                    self.assertEqual((str(proto.protochain), parsed),
                                     (f'IPv6:HIPv{site.version}', [over(site, count)]))
                    self.assertEqual(again.data.hex(), data.hex())
                    self.assertEqual(set(rebuilt), {over(site, count)})

    def test_a_construction_is_refused(self) -> None:
        from pcapkit.const.hip.parameter import Parameter
        from pcapkit.protocols.internet.hip.protocol import HIP
        from pcapkit.utilities.exceptions import ProtocolError

        for name, site in SITES.items():
            for value in UNSET:
                for count in OVER:
                    message = f'^{re.escape(over(site, count))}$'
                    with self.subTest(site=name, mimic=value, count=count, given='ids'), mimic(value):
                        with self.assertRaisesRegex(ProtocolError, message):
                            construct(site, count)
                    # parsed data given to a construction holds to the rule too
                    with self.subTest(site=name, mimic=value, count=count, given='data'), mimic(value):
                        with reported():
                            item = HIP(hip(ids(site, count), site.version)).info.parameters[Parameter(site.code)]
                        with self.assertRaisesRegex(ProtocolError, message):
                            construct(site, item)

    def test_wireshark_reads_and_builds_every_id_silently(self) -> None:
        from pcapkit.const.hip.parameter import Parameter
        from pcapkit.protocols.internet.hip.protocol import HIP

        for name, site in SITES.items():
            for count in OVER:
                data = hip(ids(site, count), site.version)
                with self.subTest(site=name, count=count), mimic('wireshark'):
                    proto, parsed, again, rebuilt = read(HIP, data)
                    built, made = construct(site, count)
                    self.assertEqual((parsed, rebuilt, made), ([], [], []))
                    self.assertEqual((again.data.hex(), built.data.hex()), (data.hex(), data.hex()))
                    for info in (proto.info, built.info):
                        item = info.parameters[Parameter(site.code)]
                        self.assertEqual([int(i) for i in item[site.field]], list(range(1, count + 1)))
                        self.assertNotIn('excess', item)

    def test_a_rebuild_across_values_round_trips(self) -> None:
        from pcapkit.protocols.internet.hip.protocol import HIP

        # data parsed under one value rebuilds the same octets under the other
        for name, site in SITES.items():
            data = hip(ids(site, 8), site.version)
            for parse, build in ((None, 'wireshark'), ('wireshark', None)):
                with self.subTest(site=name, parse=parse, build=build):
                    with mimic(parse), reported():
                        info = HIP(data).info
                    with mimic(build), reported():
                        self.assertEqual(HIP.from_data(info).data.hex(), data.hex())

    def test_six_or_fewer_is_the_control(self) -> None:
        from pcapkit.const.hip.parameter import Parameter
        from pcapkit.protocols.internet.hip.protocol import HIP

        for name, site in SITES.items():
            for value in (*UNSET, 'wireshark'):
                for count in range(1, 7):
                    data = hip(ids(site, count), site.version)
                    with self.subTest(site=name, mimic=value, count=count), mimic(value):
                        proto, parsed, again, rebuilt = read(HIP, data)
                        built, made = construct(site, count)
                        self.assertEqual((parsed, rebuilt, made), ([], [], []))
                        self.assertEqual((again.data.hex(), built.data.hex()), (data.hex(), data.hex()))
                        item = proto.info.parameters[Parameter(site.code)]
                        self.assertEqual([int(i) for i in item[site.field]], list(range(1, count + 1)))
                        self.assertNotIn('excess', item)

    def test_excess_must_be_whole_ids_past_six(self) -> None:
        from pcapkit.const.hip.parameter import Parameter
        from pcapkit.protocols.internet.hip.protocol import HIP
        from pcapkit.utilities.exceptions import ProtocolError

        # a parse keeps whole IDs past the sixth, and no other ``excess``
        def rebuild(site: Site, count: int, excess: 'Any') -> 'Any':
            proto = HIP(hip(ids(site, count), site.version))
            proto.info.parameters[Parameter(site.code)].__update__([('excess', excess)])
            return HIP.from_data(proto.info)

        for name, site in SITES.items():
            if not site.drop:
                continue
            alias = re.escape(f'HIPv{site.version}: [ParamNo {site.code}] invalid excess: ')
            cases = (
                (7, 'x', rf"^{alias}must be bytes, not 'x'$"),
                (7, b'\x00', rf'^{alias}must be whole {site.name}s past 6, not 1 octet\(s\) past 6$'),
                (5, b'\x00\x07', rf'^{alias}must be whole {site.name}s past 6, not 2 octet\(s\) past 5$'),
            )
            for count, excess, message in cases:
                with self.subTest(site=name, count=count, excess=excess), mimic(None), reported():
                    with self.assertRaisesRegex(ProtocolError, message):
                        rebuild(site, count, excess)

    @unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
    def test_the_installed_dpkt_reads_no_hip(self) -> None:
        from dpkt.ip6 import IP6

        # DPKT 1.9.8: ``IP6.unpack`` keeps the payload of a Next Header ``_protosw`` lacks as octets
        for name, site in SITES.items():
            data = hip(ids(site, 8), site.version)
            with self.subTest(site=name):
                self.assertEqual(IP6(wire.ipv6(data, nxt=139)).data, data)

    @unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
    def test_the_installed_scapy_reads_no_hip(self) -> None:
        from scapy.layers.inet6 import IPv6
        from scapy.packet import Raw

        # Scapy 2.8.0: no layer binds to Next Header 139, so ``IPv6`` hands its payload on as ``Raw``
        for name, site in SITES.items():
            data = hip(ids(site, 8), site.version)
            with self.subTest(site=name):
                packet = IPv6(wire.ipv6(data, nxt=139))
                self.assertIs(type(packet.payload), Raw)
                self.assertEqual(bytes(packet.payload), data)


#: An ENCRYPTED of the reserved octets and 20 more, which an AES cipher reads as a 16-octet IV
#: and four octets of data (RFC 7401 s5.2.18).
ENCRYPTED = param(641, bytes(4) + bytes(range(20)))


def cipher(*values: int) -> bytes:
    """A HIP_CIPHER parameter of the Cipher IDs ``values`` (RFC 7401 s5.2.8)."""
    return param(579, struct.pack(f'!{len(values)}H', *values))


class HIPEncryptedFirstSixTests(unittest.TestCase):
    """An ENCRYPTED takes its cipher from the first six Cipher IDs of a HIP_CIPHER."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def _encrypted(self, data: bytes) -> 'tuple[list[Any], list[str]]':
        """Parse and rebuild ``data``, returning its ENCRYPTED parameters and what the parse warned of."""
        from pcapkit.const.hip.parameter import Parameter
        from pcapkit.protocols.internet.hip.protocol import HIP

        proto, parsed, again, _ = read(HIP, data)
        self.assertEqual(again.data.hex(), data.hex())
        return proto.info.parameters.getlist(Parameter.ENCRYPTED), parsed

    def test_a_seventh_encrypted_takes_no_cipher_past_the_sixth(self) -> None:
        # six NULL-ENCRYPT, then an AES-128-CBC a recipient drops
        data = hip(cipher(1, 1, 1, 1, 1, 1, 2) + ENCRYPTED * 7)
        for value in (*UNSET, 'wireshark'):
            with self.subTest(mimic=value), mimic(value):
                encrypted, parsed = self._encrypted(data)
                self.assertEqual([int(item.cipher) for item in encrypted], [1] * 6 + [0xfffe])
                self.assertEqual({item.iv for item in encrypted}, {None})
                self.assertEqual([item.data for item in encrypted], [bytes(range(20))] * 7)
                self.assertIn('HIP: [ParamNo 641] too many ENCRYPTED parameters', parsed)

    def test_the_next_hip_cipher_follows_the_sixth(self) -> None:
        # the seventh ENCRYPTED takes the second HIP_CIPHER's AES-128-CBC, not the first's AES-256-CBC
        data = hip(cipher(1, 1, 1, 1, 1, 1, 4) + cipher(2) + ENCRYPTED * 7)
        for value in (*UNSET, 'wireshark'):
            with self.subTest(mimic=value), mimic(value):
                encrypted, parsed = self._encrypted(data)
                self.assertEqual([int(item.cipher) for item in encrypted], [1] * 6 + [2])
                self.assertEqual(encrypted[-1].iv, bytes(range(16)))
                self.assertEqual(encrypted[-1].data, bytes(range(16, 20)))
                self.assertNotIn('HIP: [ParamNo 641] too many ENCRYPTED parameters', parsed)


if __name__ == '__main__':
    unittest.main()
