# -*- coding: utf-8 -*-
"""A Neighbor Discovery message whose Code is not 0 is warned of on a parse and refused on a construction.

GitHub issue #3472, after #3449. RFC 4861 makes Code 0 a validity check for a Router Solicitation
(section 6.1.1), a Router Advertisement (6.1.2), a Neighbor Solicitation (7.1.1), a Neighbor
Advertisement (7.1.2) and a Redirect (8.1), and has a receiver discard a message that fails one:

* Unset and under ``dpkt``, which reads no Neighbor Discovery message, a Code other than 0 is warned
  of once on a parse and a rebuild, and refused on a construction, as for types 141 and 142 (#3449).
* ``wireshark`` and ``scapy`` read and build it silently, as ``dissect_icmpv6``
  (``epan/dissectors/packet-icmpv6.c``) and Scapy 2.8.0's ``ICMPv6ND_RS``, ``ICMPv6ND_RA``,
  ``ICMPv6ND_NS``, ``ICMPv6ND_NA`` and ``ICMPv6ND_Redirect`` (``scapy/layers/inet6.py``) do.
* A Code the data holds is checked wherever the capture cuts the message after it, as for types 141
  and 142; one the cut leaves as zero is not.

tshark 5.0.0 reads each type under Codes 1 and 255 with no expert info, as ``wireshark`` does. Where
Scapy is installed, it reads and builds each case as the mimic does, on the release CI pins alone
(#3404). Every octet string is built here.

"""
from __future__ import annotations

import io
import ipaddress
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import skip_unless_pinned
from tests.protocols._rebuild import reported
from tests.protocols.internet.test_icmpv6_mld_2812_unit import ipv6 as mld_ipv6
from tests.protocols.internet.test_icmpv6_scapy_address_lists_3407_unit import HAS_SCAPY, SLLA, ReadTestCase, mimic

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): each message under each value of one process variable, and a
#: sweep of every cut, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Every value of ``PCAPKIT_MIMIC``, unset first.
VALUES = (None, 'wireshark', 'dpkt', 'scapy')

#: The values that warn of a Code other than 0 and refuse its construction.
STRICT = (None, 'dpkt')

#: Router and Neighbor Solicitation and Advertisement, and Redirect, the types (RFC 4861 section 4).
KINDS = (133, 134, 135, 136, 137)

#: Codes other than 0.
CODES = (1, 255)

#: A Target Link-Layer Address option (RFC 4861 section 4.6.1), of one unit.
TLLA = bytes.fromhex('0201' '020000000002')

#: The addresses the messages name.
TARGET = ipaddress.IPv6Address('2001:db8::1')
DESTINATION = ipaddress.IPv6Address('2001:db8::2')

#: Each type's body past the checksum, as RFC 4861 sections 4.1 to 4.5 lay it out.
BODIES = {
    133: bytes(4) + SLLA,
    # Cur Hop Limit 64, no flags, Router Lifetime 1800, Reachable Time and Retrans Timer 0
    134: bytes.fromhex('4000' '0708' '00000000' '00000000') + SLLA,
    135: bytes(4) + TARGET.packed + SLLA,
    # S and O set
    136: bytes.fromhex('60000000') + TARGET.packed + TLLA,
    137: bytes(4) + TARGET.packed + DESTINATION.packed + TLLA,
}

#: Each type's body as ``make()`` takes it, its option types ints.
FIELDS = {
    133: {'options': [(1, {'link_layer_address': SLLA[2:]})]},
    134: {'cur_hop_limit': 64, 'router_lifetime': 1800, 'options': [(1, {'link_layer_address': SLLA[2:]})]},
    135: {'target_address': TARGET, 'options': [(1, {'link_layer_address': SLLA[2:]})]},
    136: {'s_flag': True, 'o_flag': True, 'target_address': TARGET,
          'options': [(2, {'link_layer_address': TLLA[2:]})]},
    137: {'target_address': TARGET, 'destination_address': DESTINATION,
          'options': [(2, {'link_layer_address': TLLA[2:]})]},
}


def message(kind: int, code: int = 0) -> bytes:
    """A message of ``kind`` and ``code``, checksum ``abcd``, then its body."""
    return bytes([kind, code]) + bytes.fromhex('abcd') + BODIES[kind]


def make(kind: 'Any', code: int = 0) -> bytes:
    """A construction of ``kind`` and ``code``, checksum ``abcd``."""
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    return bytes(ICMPv6.from_fields(type=kind, code=code, checksum=b'\xab\xcd', body=FIELDS[int(kind)]))


def invalid(messages: 'list[str]', kind: int, code: int) -> 'list[str]':
    """The warnings in ``messages`` of ``kind``'s ``code``."""
    return [each for each in messages if each == f'warned: ICMPv6: [TypeNo {kind}] invalid code: {code}, not 0']


class NeighborDiscoveryCodeTests(ReadTestCase):
    """Each message, its Code 0 or not, under each value."""

    def rebuilds_reporting(self, layer: 'Any', raw: bytes, count: int) -> None:
        """``layer`` rebuilds as ``raw``, reporting what its parse did, ``count`` reports."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for data in (layer.info, layer.info.to_dict()):
            with reported() as messages:
                self.assertEqual(bytes(ICMPv6.from_data(data)).hex(), raw.hex())
            self.assertEqual(len(messages), count)

    def test_a_code_of_0_reads_and_builds_silently(self) -> None:
        from pcapkit.const.icmpv6.type import Type

        for kind in KINDS:
            raw = message(kind)
            for value in VALUES:
                for framed in (False, True):
                    with self.subTest(kind=kind, mimic=value, framed=framed), mimic(value):
                        layer, messages = self.read(raw, framed=framed)
                        self.assertEqual(messages, [])
                        self.assertEqual((layer.info.type, layer.info.code), (Type(kind), 0))
                        self.rebuilds(layer, raw)
                for each in (Type(kind), kind):
                    with self.subTest(kind=each, mimic=value, made=True), mimic(value), reported() as made:
                        self.assertEqual(make(each).hex(), raw.hex())
                    self.assertEqual(made, [])

    def test_a_code_other_than_0(self) -> None:
        from pcapkit.const.icmpv6.type import Type
        from pcapkit.utilities.exceptions import ProtocolError

        for kind in KINDS:
            for code in CODES:
                raw = message(kind, code)
                for value in VALUES:
                    for framed in (False, True):
                        with self.subTest(kind=kind, code=code, mimic=value, framed=framed), mimic(value):
                            layer, messages = self.read(raw, framed=framed)
                            self.assertEqual(len(invalid(messages, kind, code)), 1 if value in STRICT else 0)
                            # each warning is logged as well as warned
                            self.assertEqual(len(messages), 2 if value in STRICT else 0)
                            self.assertEqual(layer.info.code, code)
                            self.rebuilds_reporting(layer, raw, len(messages))
                    # make() takes the type as an enum member or an int
                    for each in (Type(kind), kind):
                        with self.subTest(kind=each, code=code, mimic=value, made=True), mimic(value):
                            if value in STRICT:
                                with reported(), self.assertRaisesRegex(ProtocolError, 'invalid code'):
                                    make(each, code)
                            else:
                                with reported() as made:
                                    self.assertEqual(make(each, code).hex(), raw.hex())
                                self.assertEqual(made, [])

    def test_every_cut(self) -> None:
        """Cut at every octet, behind IPv6 declaring the whole message and on its own.

        A Code the data holds is checked, past it or not; a cut before it leaves it as zero, and
        one inside the header keeps a framed message as ``Raw``, unchecked. ``scapy`` refuses a
        cut ahead of the options, keeping it as ``Raw`` behind IPv6 (#3488).

        """
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for kind in KINDS:
            whole = message(kind, 1)
            # each message closes with one option of 8 octets
            ahead = len(whole) - 8
            for cut in range(1, len(whole)):
                part = whole[:cut]
                for value in VALUES:
                    with self.subTest(kind=kind, cut=cut, mimic=value), mimic(value):
                        frame = mld_ipv6(part, len(whole))
                        with reported() as framed:
                            first = IPv6(io.BytesIO(frame), len(frame)).payload
                        if value == 'scapy' and cut < ahead:
                            self.assertNotIsInstance(first, ICMPv6)
                            self.assertEqual(framed, [])
                            with reported(), self.assertRaisesRegex(ProtocolError, 'message cut short'):
                                ICMPv6(io.BytesIO(part), len(part))
                            continue
                        with reported() as alone:
                            second = ICMPv6(io.BytesIO(part), len(part))
                        held = value in STRICT
                        self.assertEqual(len(invalid(framed, kind, 1)), 1 if held and cut >= 4 else 0)
                        self.assertEqual(len(invalid(alone, kind, 1)), 1 if held and cut >= 2 else 0)
                        self.assertEqual(second.info.code, 1 if cut >= 2 else 0)
                        layers = [first, second] if cut >= 4 else [second]
                        if cut < 4:
                            self.assertNotIsInstance(first, ICMPv6)
                        for layer in layers:
                            self.assertIsInstance(layer, ICMPv6)
                            for data in (layer.info, layer.info.to_dict()):
                                with warnings.catch_warnings():
                                    warnings.simplefilter('ignore')
                                    self.assertEqual(bytes(ICMPv6.from_data(data)).hex(), part.hex())


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(ReadTestCase):
    """Scapy itself reads and builds each case as the mimic does."""

    def setUp(self) -> None:
        from scapy import VERSION

        super().setUp()
        skip_unless_pinned(self, 'scapy', VERSION)

    @staticmethod
    def classes() -> 'dict[int, Any]':
        """Scapy's class for each type."""
        from scapy.layers.inet6 import ICMPv6ND_NA, ICMPv6ND_NS, ICMPv6ND_RA, ICMPv6ND_Redirect, ICMPv6ND_RS

        return dict(zip(KINDS, (ICMPv6ND_RS, ICMPv6ND_RA, ICMPv6ND_NS, ICMPv6ND_NA, ICMPv6ND_Redirect)))

    def test_each_case(self) -> None:
        from scapy.layers.inet6 import IPv6 as Scapy_IPv6

        for kind, klass in self.classes().items():
            for code in (0, *CODES):
                raw = message(kind, code)
                with self.subTest(kind=kind, code=code), mimic('scapy'):
                    # as Scapy dispatches the message behind IPv6, by its type alone
                    theirs = Scapy_IPv6(bytes(mld_ipv6(raw, len(raw))))
                    ours, messages = self.read(raw, framed=True)
                    self.assertEqual(messages, [])
                    self.assertIs(type(theirs.payload), klass)
                    self.assertEqual(theirs.payload.code, ours.info.code)

    def test_construction(self) -> None:
        from scapy.layers.inet6 import ICMPv6NDOptDstLLAddr, ICMPv6NDOptSrcLLAddr

        classes = self.classes()
        slla = ICMPv6NDOptSrcLLAddr(lladdr='02:00:00:00:00:01')
        tlla = ICMPv6NDOptDstLLAddr(lladdr='02:00:00:00:00:02')
        for code in CODES:
            cases = (
                classes[133](code=code, cksum=0xabcd) / slla,
                classes[134](code=code, cksum=0xabcd, chlim=64, prf=0, routerlifetime=1800) / slla,
                classes[135](code=code, cksum=0xabcd, tgt=str(TARGET)) / slla,
                classes[136](code=code, cksum=0xabcd, R=0, S=1, O=1, tgt=str(TARGET)) / tlla,
                classes[137](code=code, cksum=0xabcd, tgt=str(TARGET), dst=str(DESTINATION)) / tlla,
            )
            for kind, theirs in zip(KINDS, cases):
                with self.subTest(kind=kind, code=code), mimic('scapy'), reported() as messages:
                    made = make(kind, code)
                self.assertEqual(messages, [])
                self.assertEqual(bytes(theirs).hex(), made.hex())
                self.assertEqual(made.hex(), message(kind, code).hex())


if __name__ == '__main__':
    unittest.main()
