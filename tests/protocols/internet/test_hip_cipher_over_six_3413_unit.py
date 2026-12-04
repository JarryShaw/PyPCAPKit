# -*- coding: utf-8 -*-
"""A HIP_CIPHER parameter of more than six Cipher IDs keeps them all (GitHub issue #3413).

RFC 7401 section 5.2.8 has a sender put at most six Cipher IDs in one HIP_CIPHER, and a
recipient accept the first six and drop the rest. Unset, ``cipher_id`` holds those six and
``excess`` the octets of the rest: more than six warns on a parse through
``nonconforming``, rebuilds byte-exactly and is refused on a construction (#3234).
``wireshark`` reads and builds them silently, every Cipher ID in ``cipher_id``, as
Wireshark 4.6.10's ``dissect_hip_tlv`` lists each one its Length holds; ``dpkt`` and
``scapy`` are as unset, as DPKT 1.9.8 and Scapy 2.8.0 dissect no HIP. Every case builds
its own octets, so this is the unit tier.

"""
from __future__ import annotations

import contextlib
import importlib.util
import re
import struct
import unittest
import warnings
from typing import TYPE_CHECKING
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

#: Cipher ID counts past the six RFC 7401 section 5.2.8 allows, odd and even.
OVER = (7, 8, 9, 13)

#: Header fields of a HIP I1 packet built from its fields, as :func:`hip` builds it.
BASE = {'next': 59, 'packet': 1, 'checksum': b'\x00\x00', 'controls_anonymous': False,
        'shit': 0, 'rhit': 0, 'payload': b'', 'version': 2}


def cipher(count: int) -> bytes:
    """A HIP_CIPHER parameter of the distinct Cipher IDs 1 to ``count``, padded (RFC 7401 s5.2.1)."""
    param = struct.pack(f'!HH{count}H', 579, 2 * count, *range(1, count + 1))
    return param + bytes(-len(param) % 8)


def hip(count: int) -> bytes:
    """A HIPv2 I1 packet, next header 59, of one HIP_CIPHER of ``count`` Cipher IDs (RFC 7401 s5.1)."""
    param = cipher(count)
    return bytes([59, (32 + len(param)) // 8, 0x01, 0x21]) + bytes(36) + param


def over(count: int) -> str:
    """What more than six Cipher IDs are warned of or refused."""
    return f'HIPv2: [ParamNo 579] invalid format: {count} Cipher IDs, more than 6'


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


def construct(count: int) -> 'tuple[Any, list[str]]':
    """Construct a HIP I1 packet of one HIP_CIPHER of ``count`` Cipher IDs, with what it warned of."""
    from pcapkit.const.hip.parameter import Parameter
    from pcapkit.protocols.internet.hip.protocol import HIP

    with reported() as made:
        built = HIP.from_fields(parameters=[(Parameter.HIP_CIPHER, {'ciphers': list(range(1, count + 1))})],
                                extension=True, **BASE)
    return built, made


class HIPCipherOverSixTests(unittest.TestCase):
    """Each value's parse, rebuild and construction of more than six Cipher IDs."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_a_parse_keeps_the_ids_past_the_sixth(self) -> None:
        from pcapkit.const.hip.parameter import Parameter
        from pcapkit.protocols.internet.hip.protocol import HIP

        for value in (None, 'dpkt', 'scapy'):
            for count in OVER:
                data = hip(count)
                with self.subTest(mimic=value, count=count), mimic(value):
                    proto, parsed, again, rebuilt = read(HIP, data)
                    self.assertEqual((parsed, rebuilt), ([over(count)], [over(count)]))
                    self.assertEqual(again.data.hex(), data.hex())
                    self.assertEqual(again.info, proto.info)
                    param = proto.info.parameters[Parameter.HIP_CIPHER]
                    # RFC 7401 s5.2.8: the first six are accepted, the rest the octets past them
                    self.assertEqual([int(item) for item in param.cipher_id], [1, 2, 3, 4, 5, 6])
                    self.assertEqual(param.excess.hex(), data[56:44 + 2 * count].hex())
                    self.assertEqual(param.length, len(data) - 40)

    def test_under_ipv6_it_reads_on(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for count in OVER:
            data = wire.ipv6(hip(count), nxt=139)
            with self.subTest(count=count), mimic(None):
                with self.assertNoLogs('pcapkit', level='ERROR'):
                    proto, parsed, again, rebuilt = read(IPv6, data)
                self.assertEqual((str(proto.protochain), parsed), ('IPv6:HIPv2', [over(count)]))
                self.assertEqual(again.data.hex(), data.hex())
                self.assertEqual(set(rebuilt), {over(count)})

    def test_a_construction_is_refused(self) -> None:
        from pcapkit.const.hip.parameter import Parameter
        from pcapkit.protocols.internet.hip.protocol import HIP
        from pcapkit.utilities.exceptions import ProtocolError

        for value in (None, 'dpkt', 'scapy'):
            for count in OVER:
                with self.subTest(mimic=value, count=count, given='ciphers'), mimic(value):
                    with self.assertRaisesRegex(ProtocolError, f'^{re.escape(over(count))}$'):
                        construct(count)
                # parsed data given to a construction holds to the rule too
                with self.subTest(mimic=value, count=count, given='data'), mimic(value):
                    with reported():
                        param = HIP(hip(count)).info.parameters[Parameter.HIP_CIPHER]
                    with self.assertRaisesRegex(ProtocolError, f'^{re.escape(over(count))}$'):
                        HIP.from_fields(parameters=[(Parameter.HIP_CIPHER, param)], extension=True, **BASE)

    def test_wireshark_reads_and_builds_every_id_silently(self) -> None:
        from pcapkit.const.hip.parameter import Parameter
        from pcapkit.protocols.internet.hip.protocol import HIP

        for count in OVER:
            data = hip(count)
            with self.subTest(count=count), mimic('wireshark'):
                proto, parsed, again, rebuilt = read(HIP, data)
                built, made = construct(count)
                self.assertEqual((parsed, rebuilt, made), ([], [], []))
                self.assertEqual((again.data.hex(), built.data.hex()), (data.hex(), data.hex()))
                for info in (proto.info, built.info):
                    param = info.parameters[Parameter.HIP_CIPHER]
                    self.assertEqual([int(item) for item in param.cipher_id], list(range(1, count + 1)))
                    self.assertNotIn('excess', param)

    def test_a_rebuild_across_values_round_trips(self) -> None:
        from pcapkit.protocols.internet.hip.protocol import HIP

        # data parsed under one value rebuilds the same octets under the other
        for parse, build in ((None, 'wireshark'), ('wireshark', None)):
            data = hip(8)
            with self.subTest(parse=parse, build=build):
                with mimic(parse), reported():
                    info = HIP(data).info
                with mimic(build), reported():
                    self.assertEqual(HIP.from_data(info).data.hex(), data.hex())

    @unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
    def test_the_installed_dpkt_reads_no_hip(self) -> None:
        from dpkt.ip6 import IP6

        # DPKT 1.9.8: ``IP6.unpack`` keeps the payload of a Next Header ``_protosw`` lacks as octets
        data = hip(8)
        self.assertEqual(IP6(wire.ipv6(data, nxt=139)).data, data)

    @unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
    def test_the_installed_scapy_reads_no_hip(self) -> None:
        from scapy.layers.inet6 import IPv6
        from scapy.packet import Raw

        # Scapy 2.8.0: no layer binds to Next Header 139, so ``IPv6`` hands its payload on as ``Raw``
        data = hip(8)
        packet = IPv6(wire.ipv6(data, nxt=139))
        self.assertIs(type(packet.payload), Raw)
        self.assertEqual(bytes(packet.payload), data)

    def test_six_or_fewer_is_the_control(self) -> None:
        from pcapkit.const.hip.parameter import Parameter
        from pcapkit.protocols.internet.hip.protocol import HIP

        for value in (None, 'wireshark', 'dpkt', 'scapy'):
            for count in range(1, 7):
                data = hip(count)
                with self.subTest(mimic=value, count=count), mimic(value):
                    proto, parsed, again, rebuilt = read(HIP, data)
                    built, made = construct(count)
                    self.assertEqual((parsed, rebuilt, made), ([], [], []))
                    self.assertEqual((again.data.hex(), built.data.hex()), (data.hex(), data.hex()))
                    param = proto.info.parameters[Parameter.HIP_CIPHER]
                    self.assertEqual([int(item) for item in param.cipher_id], list(range(1, count + 1)))
                    self.assertNotIn('excess', param)

    def test_excess_must_be_whole_ids_past_six(self) -> None:
        from pcapkit.const.hip.parameter import Parameter
        from pcapkit.protocols.internet.hip.protocol import HIP
        from pcapkit.utilities.exceptions import ProtocolError

        # a parse keeps whole Cipher IDs past the sixth, and no other ``excess``
        def rebuild(count: int, excess: 'Any') -> 'Any':
            proto = HIP(hip(count))
            proto.info.parameters[Parameter.HIP_CIPHER].__update__([('excess', excess)])
            return HIP.from_data(proto.info)

        cases = (
            (7, 'x', r"^HIPv2: \[ParamNo 579\] invalid excess: must be bytes, not 'x'$"),
            (7, b'\x00', r'^HIPv2: \[ParamNo 579\] invalid excess: must be whole Cipher IDs past 6, '
                         r'not 1 octet\(s\) past 6$'),
            (5, b'\x00\x07', r'^HIPv2: \[ParamNo 579\] invalid excess: must be whole Cipher IDs past 6, '
                             r'not 2 octet\(s\) past 5$'),
        )
        for count, excess, message in cases:
            with self.subTest(count=count, excess=excess), mimic(None), reported():
                with self.assertRaisesRegex(ProtocolError, message):
                    rebuild(count, excess)


if __name__ == '__main__':
    unittest.main()
