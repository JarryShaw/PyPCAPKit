# -*- coding: utf-8 -*-
"""Inverse ND Solicitation and Advertisement messages are dissected as RFC 3122 section 2 lays them out.

GitHub issue #3449, after #3416 and #3417. Types 141 and 142 read as ``InverseNeighborDiscovery``:
four octets of Reserved, kept as captured, then Neighbor Discovery options, read as in any other
Neighbor Discovery message. Each reads and builds byte-exactly, from its data and from ``make()``,
its type and its options' types an enum member or an int.

* A Code other than 0, which RFC 3122 sections 4.3.1 and 4.3.2 have the receiver discard, is warned
  of on a parse and a rebuild and refused on a construction, unset and under ``dpkt``, which reads
  no Inverse Neighbor Discovery message. ``wireshark`` and ``scapy`` read and build it silently, as
  ``dissect_icmpv6`` (``epan/dissectors/packet-icmpv6.c``) and Scapy 2.8.0's ``ICMPv6ND_INDSol`` and
  ``ICMPv6ND_INDAdv`` (``scapy/layers/inet6.py``) do.
* So is a missing required option: a Solicitation's Source or Target Link-layer Address, and an
  Advertisement's either or its Target Address List. A message the capture cuts is not checked, as
  the options may lie past the cut; one parsed on its own is, as its data ends where it does.
* Any other option is read as in any other Neighbor Discovery message, silently.
* A Reserved other than zeros is warned of as reserved bits, and refused on a construction,
  likewise (#3808); a cut is checked for the bits it captured.

tshark 5.0.0 reads each case silently, as ``wireshark`` does. Where Scapy is installed, it reads
each case as the mimic does, on the release CI pins alone (#3404). Every octet string is built here.

"""
from __future__ import annotations

import io
import ipaddress
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import HAS_SCAPY, VALUES, mimic, skip_unless_pinned
from tests.protocols._rebuild import reported
from tests.protocols.internet.test_icmpv6_dnssl_wireshark_name_3304_unit import MTU
from tests.protocols.internet.test_icmpv6_mld_2812_unit import ipv6 as mld_ipv6
from tests.protocols.internet.test_icmpv6_scapy_address_lists_3407_unit import SLLA, UNASSIGNED, ReadTestCase

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): two messages under each value of one process variable, and a
#: sweep of every cut, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: The values that warn of a nonconforming message and refuse its construction.
STRICT = (None, 'dpkt')

#: Inverse Neighbor Discovery Solicitation and Advertisement, the types (RFC 3122 section 2).
KINDS = (141, 142)

#: A Reserved other than zeros, which RFC 3122 section 4.3 has the receiver ignore.
RESERVED = bytes.fromhex('a1a2a3a4')

#: A Target Link-Layer Address option (RFC 4861 section 4.6.1), of one unit.
TLLA = bytes.fromhex('0201' '020000000002')

#: The address a Source or Target Address List option holds, ``2001:db8::1``.
ADDRESS = ipaddress.IPv6Address('2001:db8::1')


def address_list(kind: int) -> bytes:
    """A Source (9) or Target (10) Address List option of :data:`ADDRESS` (RFC 3122 section 3.1)."""
    return bytes([kind, 3]) + bytes(6) + ADDRESS.packed


#: Each type's required options, in order (RFC 3122 sections 4.3.1 and 4.3.2).
REQUIRED = {141: (SLLA, TLLA), 142: (SLLA, TLLA, address_list(10))}


def message(kind: int, options: bytes, code: int = 0, reserved: bytes = bytes(4)) -> bytes:
    """A message of ``kind`` and ``code``, checksum ``abcd``: ``reserved``, then ``options``."""
    return bytes([kind, code]) + bytes.fromhex('abcd') + reserved + options


def keys(layer: 'Any') -> 'list[int]':
    """The types of ``layer``'s options, in order."""
    return [int(key) for key, _ in layer.info.options.items(multi=True)]


def make(kind: 'Any', options: 'list[Any]', **fields: 'Any') -> bytes:
    """A construction of ``kind`` holding ``options``, checksum ``abcd``."""
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    code = fields.pop('code', 0)
    return bytes(ICMPv6.from_fields(type=kind, code=code, checksum=b'\xab\xcd',
                                    body={**fields, 'options': options}))


def reserved(kind: int, cut: int) -> 'list[str]':
    """What a parse reports of the bits of :data:`RESERVED` a message of ``kind`` cut at ``cut``
    captured, the rest of the field zero-filled (#3808)."""
    bits = int.from_bytes(RESERVED[:max(cut - 4, 0)].ljust(4, b'\x00'), 'big')
    text = f'ICMPv6: [TypeNo {kind}] invalid reserved: reserved bits {bits:#x}, not 0'
    return [f'logged: {text}', f'warned: {text}'] if bits else []


def given(kind: int) -> 'list[Any]':
    """The required options of ``kind``, as ``make()`` takes them, each type an int."""
    lla = [(1, {'link_layer_address': SLLA[2:]}), (2, {'link_layer_address': TLLA[2:]})]
    return lla + ([(10, {'addresses': [ADDRESS]})] if kind == 142 else [])


class InverseNeighborDiscoveryTests(ReadTestCase):
    """Each message, as RFC 3122 section 2 lays it out, under each value."""

    def rebuilds_reporting(self, layer: 'Any', raw: bytes, count: int) -> None:
        """``layer`` rebuilds as ``raw``, reporting what its parse did, ``count`` reports."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for data in (layer.info, layer.info.to_dict()):
            with reported() as messages:
                self.assertEqual(bytes(ICMPv6.from_data(data)).hex(), raw.hex())
            self.assertEqual(len(messages), count)

    def test_each_message_reads_rfc_3122_octets(self) -> None:
        from pcapkit.const.icmpv6.type import Type
        from pcapkit.protocols.internet.icmpv6.data import InverseNeighborDiscovery

        # RFC 3122 sections 2.1 and 2.2: an MTU option may follow, and a Solicitation may carry
        # a Source Address List
        extra = {141: (address_list(9) + MTU, [9, 5]), 142: (MTU, [5])}
        for kind in KINDS:
            required = b''.join(REQUIRED[kind])
            for options, types in ((required, []), (required + extra[kind][0], extra[kind][1])):
                raw = message(kind, options, reserved=RESERVED)
                for value in VALUES:
                    for framed in (False, True):
                        with self.subTest(kind=kind, types=types, mimic=value, framed=framed), mimic(value):
                            layer, messages = self.read(raw, framed=framed)
                            self.assertEqual(messages, reserved(kind, 8) if value in STRICT else [])
                            self.assertIs(type(layer.info), InverseNeighborDiscovery)
                            self.assertEqual((layer.info.type, layer.info.code), (Type(kind), 0))
                            self.assertEqual((layer.info.reserved, layer.info.length), (RESERVED, len(raw)))
                            self.assertEqual(keys(layer), [1, 2, *([10] if kind == 142 else []), *types])
                            self.rebuilds_reporting(layer, raw, len(messages))

    def test_make_writes_rfc_3122_octets(self) -> None:
        from pcapkit.const.icmpv6.nd_option import NDOption
        from pcapkit.const.icmpv6.type import Type
        from pcapkit.utilities.exceptions import ProtocolError

        for kind in (Type.Inverse_Neighbor_Discovery_Solicitation_Message,
                     Type.Inverse_Neighbor_Discovery_Advertisement_Message, 141, 142):
            options = given(int(kind))
            enums = [(NDOption(code), fields) for code, fields in options]
            for each in (options, enums):
                with self.subTest(kind=kind, enum=each is enums), mimic(None), reported() as messages:
                    made = make(kind, each)
                    self.assertEqual(made.hex(), message(int(kind), b''.join(REQUIRED[int(kind)])).hex())
                    self.rebuilds(self.read(made)[0], made)
                self.assertEqual(messages, [])
        with mimic(None), reported(), self.assertRaisesRegex(ProtocolError, 'invalid reserved: reserved bits'):
            make(141, given(141), reserved=RESERVED)
        with mimic('scapy'):
            self.assertEqual(make(141, given(141), reserved=RESERVED)[4:8], RESERVED)

    def test_make_refuses_a_reserved_of_other_than_four_octets(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for reserved in (bytes(3), bytes(5)):
            with self.subTest(reserved=reserved.hex()), mimic(None), reported():
                with self.assertRaisesRegex(ProtocolError, 'reserved'):
                    make(142, given(142), reserved=reserved)

    def test_a_code_other_than_0(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for kind in KINDS:
            for code in (1, 255):
                raw = message(kind, b''.join(REQUIRED[kind]), code=code)
                for value in VALUES:
                    with self.subTest(kind=kind, code=code, mimic=value), mimic(value):
                        layer, messages = self.read(raw)
                        invalid = [each for each in messages
                                   if each == f'warned: ICMPv6: [TypeNo {kind}] invalid code: {code}, not 0']
                        self.assertEqual(len(invalid), 1 if value in STRICT else 0)
                        self.assertEqual(len(messages), 2 * len(invalid))
                        self.assertEqual(layer.info.code, code)
                        self.rebuilds_reporting(layer, raw, len(messages))
                        if value in STRICT:
                            with reported(), self.assertRaisesRegex(ProtocolError, 'invalid code'):
                                make(kind, given(kind), code=code)
                        else:
                            with reported() as made:
                                self.assertEqual(make(kind, given(kind), code=code).hex(), raw.hex())
                            self.assertEqual(made, [])

    def test_a_missing_required_option(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        # each required option left out in turn, then all of them
        for kind in KINDS:
            required = REQUIRED[kind]
            cases = [(required[:index] + required[index + 1:], [index]) for index in range(len(required))]
            for options, missing in (*cases, ((), list(range(len(required))))):
                raw = message(kind, b''.join(options) + MTU)
                kept = [each for index, each in enumerate(given(kind)) if index not in missing]
                for value in VALUES:
                    for framed in (False, True):
                        with self.subTest(kind=kind, missing=missing, mimic=value, framed=framed), mimic(value):
                            layer, messages = self.read(raw, framed=framed)
                            reports = [each for each in messages
                                       if each.startswith(f'warned: ICMPv6: [TypeNo {kind}] missing required option')]
                            self.assertEqual(len(reports), len(missing) if value in STRICT else 0)
                            self.assertEqual(len(messages), 2 * len(reports))
                            self.assertEqual(len(keys(layer)), len(options) + 1)
                            self.rebuilds_reporting(layer, raw, len(messages))
                    with self.subTest(kind=kind, missing=missing, mimic=value, made=True), mimic(value):
                        if value in STRICT:
                            with reported(), self.assertRaisesRegex(ProtocolError, 'missing required option'):
                                make(kind, kept)
                        else:
                            with reported() as made:
                                self.assertEqual(make(kind, kept).hex(), message(kind, b''.join(options)).hex())
                            self.assertEqual(made, [])

    def test_any_other_option_is_read_as_in_any_nd_message(self) -> None:
        """RFC 3122 section 4.3 has the receiver ignore them, so nothing warns of them."""
        from pcapkit.protocols.internet.icmpv6.data import UnknownOption

        for kind in KINDS:
            # an unassigned option, a repeated one, and the required ones after the others
            raw = message(kind, UNASSIGNED + MTU + SLLA + b''.join(REQUIRED[kind]))
            for value in VALUES:
                with self.subTest(kind=kind, mimic=value), mimic(value):
                    layer, messages = self.read(raw)
                    self.assertEqual(messages, [])
                    self.assertEqual(keys(layer), [200, 5, 1, 1, 2, *([10] if kind == 142 else [])])
                    self.assertIs(type(next(iter(layer.info.options.values()))), UnknownOption)
                    self.rebuilds(layer, raw)

    def test_an_address_list_of_length_1_is_read_as_in_any_nd_message(self) -> None:
        """Its Length under 3, RFC 3122 section 4.3.2's minimum, is the option's to report (#3416)."""
        raw = message(142, SLLA + TLLA + bytes([10, 1]) + bytes(6))
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                layer, messages = self.read(raw)
                below = [each for each in messages if each.startswith('warned: ') and 'below 3' in each]
                self.assertEqual((len(below), len(messages)), (1, 2) if value in STRICT else (0, 0))
                self.assertEqual(keys(layer), [1, 2, 10])
                self.rebuilds_reporting(layer, raw, len(messages))

    def test_every_cut(self) -> None:
        """Cut at every octet, behind IPv6 declaring the whole message and on its own.

        In a frame, the cut is the capture's, so nothing is checked but the Reserved bits it
        captured (#3808). On its own, the end of the data is the message's: a cut between options
        leaves a whole message lacking the options past it, which is checked, and one inside the
        Reserved or an option is a cut. ``scapy`` reads a frame's cut inside an address list as
        the octets captured on their own, but where pcapkit refuses those octets, which it reads
        with the list to its Length, as unset (#3450). A cut inside the Reserved ``scapy``
        refuses, keeping it as ``Raw`` behind IPv6 (#3488).

        """
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.utilities.exceptions import ProtocolError

        whole = message(142, b''.join(REQUIRED[142]), reserved=RESERVED)
        # the octets at which an option starts, and how many required options lie past each
        between = {8: 3, 16: 2, 24: 1}
        for cut in range(4, len(whole)):
            part = whole[:cut]
            for value in VALUES:
                with self.subTest(cut=cut, mimic=value), mimic(value):
                    frame = mld_ipv6(part, len(whole))
                    with reported() as messages:
                        layers = [IPv6(io.BytesIO(frame), len(frame)).payload]
                    self.assertEqual([each for each in messages if 'TypeNo' in each],
                                     reserved(142, cut) if value in STRICT else [])
                    if value == 'scapy' and cut < 8:
                        # scapy keeps a message short of its options as ``Raw`` (#3488)
                        self.assertNotIsInstance(layers[0], ICMPv6)
                        with reported(), self.assertRaisesRegex(ProtocolError, 'message cut short'):
                            ICMPv6(io.BytesIO(part), len(part))
                        continue
                    try:
                        with reported() as messages:
                            layers.append(ICMPv6(io.BytesIO(part), len(part)))
                    except ProtocolError as error:
                        # scapy reads an address the data ends inside as the next option
                        self.assertEqual(value, 'scapy')
                        self.assertGreater(cut, 32)
                        self.assertIn('Length declares no octet', str(error))
                    else:
                        missing = [each for each in messages if 'missing required option' in each]
                        self.assertEqual(len(missing), 2 * between.get(cut, 0) if value in STRICT else 0)
                    for layer in layers:
                        self.assertIsInstance(layer, ICMPv6)
                        self.assertEqual(type(layer.info).__name__, 'InverseNeighborDiscovery')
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
    def theirs(raw: bytes) -> 'list[Any]':
        """``raw`` read by Scapy as the message its type names, then its options, in order."""
        from scapy.layers.inet6 import ICMPv6ND_INDAdv, ICMPv6ND_INDSol
        from scapy.packet import NoPayload

        layer = {141: ICMPv6ND_INDSol, 142: ICMPv6ND_INDAdv}[raw[0]](raw)
        layers = []
        while not isinstance(layer, NoPayload):
            layers.append(layer)
            layer = layer.payload
        return layers

    def test_each_case(self) -> None:
        from scapy.layers.inet6 import ICMPv6ND_INDAdv, ICMPv6ND_INDSol

        for kind, klass in zip(KINDS, (ICMPv6ND_INDSol, ICMPv6ND_INDAdv)):
            required = REQUIRED[kind]
            for code in (0, 1):
                for options in (required, required[1:], (), (*required, UNASSIGNED, MTU)):
                    raw = message(kind, b''.join(options), code=code, reserved=RESERVED)
                    with self.subTest(kind=kind, code=code, options=len(options)), mimic('scapy'):
                        theirs = self.theirs(raw)
                        ours, messages = self.read(raw)
                        self.assertEqual(messages, [])
                        self.assertIs(type(theirs[0]), klass)
                        self.assertEqual((theirs[0].type, theirs[0].code), (ours.info.type, ours.info.code))
                        self.assertEqual(theirs[0].reserved, int.from_bytes(ours.info.reserved, 'big'))
                        self.assertEqual([each.type for each in theirs[1:]], keys(ours))

    def test_construction(self) -> None:
        from scapy.layers.inet6 import (ICMPv6ND_INDAdv, ICMPv6ND_INDSol, ICMPv6NDOptDstLLAddr, ICMPv6NDOptSrcLLAddr,
                                        ICMPv6NDOptTgtAddrList)

        lla = (ICMPv6NDOptSrcLLAddr(lladdr='02:00:00:00:00:01')
               / ICMPv6NDOptDstLLAddr(lladdr='02:00:00:00:00:02'))
        cases = (
            (ICMPv6ND_INDSol(cksum=0xabcd) / lla, 141, given(141)),
            (ICMPv6ND_INDAdv(cksum=0xabcd) / lla / ICMPv6NDOptTgtAddrList(addrlist=[str(ADDRESS)]), 142,
             given(142)),
            # a Code other than 0, and a required option missing, which unset refuses to build
            (ICMPv6ND_INDSol(code=1, cksum=0xabcd), 141, {'code': 1}),
            (ICMPv6ND_INDAdv(cksum=0xabcd) / lla, 142, given(142)[:2]),
        )
        for theirs, kind, ours in cases:
            with self.subTest(kind=kind, theirs=theirs.summary()), mimic('scapy'), reported() as messages:
                if isinstance(ours, dict):
                    made = make(kind, [], **ours)
                else:
                    made = make(kind, ours)
                self.assertEqual(bytes(theirs).hex(), made.hex())
            self.assertEqual(messages, [])


if __name__ == '__main__':
    unittest.main()
