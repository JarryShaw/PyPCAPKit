# -*- coding: utf-8 -*-
"""A kept trailer warns, unless a specification places its octets there (#4323).

These cases pin :class:`~pcapkit.corekit.fields.extent.TrailerBlock` and
:func:`~pcapkit.corekit.schema.extent.placed`, the warning and its absence at
each spec-placed site (the OSPFv2 digest and LLS block, the OSPFv3 LLS block
and Authentication Trailer, UDP's surplus area), the link-layer pad Ethernet
and VLAN hand on as ``padded_to``, and ``PCAPKIT_OSPFV3_EXPECT_AT``.

Every case builds its own octets in memory and reads no capture.

"""

import contextlib
import os
import subprocess  # nosec: B404
import sys
import unittest
import unittest.mock
import warnings
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from typing import Iterator

#: Test tier (#1958): exercises warning hooks and a fresh interpreter's environment, which
#: differ by interpreter.
__tier__ = 'ALL'

LLS = b'\0\0\0\2' + b'\0\1\0\0'
AT = b'\0\1\0\x20' + b'\0\0\0\1' + b'\0' * 8 + b'\xaa' * 16
HELLO2 = b'\xff\xff\xff\0' + b'\0\x0a' + b'\x00' + b'\x01' + b'\0\0\0\x28' + b'\0' * 8
HELLO3 = b'\0\0\0\1' + b'\1' + b'\x00\x00\x13' + b'\0\x0a\0\x28' + b'\0' * 8


@contextlib.contextmanager
def _trailers() -> 'Iterator[list[str]]':
    """Collect the block's trailer warnings, and report every other warning again.

    The category is imported on each call: a module that purges ``pcapkit`` from
    :data:`sys.modules` leaves a class bound at import time stale for the code that
    warns, under a runner that loads no ``conftest``.

    """
    from pcapkit.utilities.warnings import TrailerWarning

    messages = []  # type: list[str]
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always', TrailerWarning)
        yield messages
    for item in caught:
        if issubclass(item.category, TrailerWarning):
            messages.append(str(item.message))
        else:
            warnings.warn_explicit(item.message, item.category, item.filename, item.lineno)


def ospf2(typ: int, body: bytes, auth: int = 0, data: bytes = b'\0' * 8, trailer: bytes = b'') -> bytes:
    return (bytes([2, typ]) + (24 + len(body)).to_bytes(2, 'big') + b'\1' * 4 + b'\0' * 4 + b'\0\0'
            + auth.to_bytes(2, 'big') + data + body + trailer)


def ospf3(typ: int, body: bytes, trailer: bytes = b'') -> bytes:
    return bytes([3, typ]) + (16 + len(body)).to_bytes(2, 'big') + b'\1' * 4 + b'\0' * 8 + body + trailer


def options3(bits: int) -> bytes:
    return HELLO3[:5] + bits.to_bytes(3, 'big') + HELLO3[8:]


def eth(ethertype: bytes, body: bytes) -> bytes:
    return b'\2' * 6 + b'\4' * 6 + ethertype + body


class TestTrailerWarning(unittest.TestCase):
    """The warning, and the blocks and pad that keep it quiet."""

    def parse(self, klass: 'type', octets: bytes) -> 'tuple[object, list[str]]':
        with _trailers() as messages:
            parsed = klass(octets)
        return parsed, messages

    def assertTrailerWarns(self, klass: 'type', octets: bytes, count: 'int | None',
                           length: str = 'Packet Length', alias: 'str | None' = None) -> None:
        parsed, messages = self.parse(klass, octets)
        if count is None:
            self.assertEqual(messages, [])
        else:
            alias = alias or parsed.alias  # type: ignore[attr-defined]
            noun, verb, pronoun = ('octet', 'is', 'it') if count == 1 else ('octets', 'are', 'them')
            self.assertEqual(messages, [f'{alias}: {count} {noun} past the {length} {verb} kept as a trailer, '
                                        f'though no specification places {pronoun} there'])
        # NOTE: The trailer is kept and rebuilt as captured either way.
        from pcapkit.utilities.warnings import TrailerWarning
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', TrailerWarning)
            self.assertEqual(bytes(klass.from_data(parsed.info)), octets)  # type: ignore[attr-defined]

    def test_category(self) -> None:
        from pcapkit.utilities.warnings import ProtocolWarning, TrailerWarning
        self.assertTrue(issubclass(TrailerWarning, ProtocolWarning))

    def test_block(self) -> None:
        from pcapkit.corekit.fields.extent import TrailerBlock

        block = TrailerBlock('lls', bool, 4)
        self.assertEqual((block.name, block.when, block.size), ('lls', bool, 4))
        self.assertEqual(repr(block), "TrailerBlock(name='lls', when=<class 'bool'>, size=4)")

    def test_placed(self) -> None:
        from pcapkit.corekit.fields.extent import Covers, Extent, TrailerBlock
        from pcapkit.corekit.fields.misc import PayloadField
        from pcapkit.corekit.fields.numbers import UInt8Field
        from pcapkit.corekit.schema.extent import placed
        from pcapkit.protocols.schema import Schema

        class Blocks(Schema):
            length: 'int' = UInt8Field()
            payload: 'bytes' = PayloadField(length=lambda pkt: pkt['length'])
            trailer: 'bytes' = Extent('length', Covers.PAYLOAD, 0, trailing=(
                TrailerBlock('skipped', lambda pkt: False, 8),
                TrailerBlock('fixed', lambda pkt: True, 2),
                TrailerBlock('sized', lambda pkt: True, lambda pkt, block: block[0]),
                TrailerBlock('negative', lambda pkt: True, -5),
            ))

        for trailer, count in ((b'', 0), (b'ab', 2), (b'ab\x03xyz!', 5), (b'ab\x09xy', 5)):
            with self.subTest(trailer=trailer):
                schema = Blocks(length=0, payload=b'', trailer=trailer)
                self.assertEqual(placed(schema), count)

    def test_pad_after_a_varying_header(self) -> None:
        from pcapkit.corekit.fields.extent import Covers, Extent
        from pcapkit.corekit.fields.misc import PayloadField
        from pcapkit.corekit.fields.numbers import UInt8Field
        from pcapkit.corekit.fields.strings import BytesField
        from pcapkit.corekit.schema.extent import keep_trailer
        from pcapkit.protocols.link.eapol.data import EAPOL
        from pcapkit.protocols.schema import Schema

        class Varying(Schema):
            head: 'bytes' = BytesField(length=lambda pkt: 1)
            length: 'int' = UInt8Field()
            payload: 'bytes' = PayloadField(length=lambda pkt: pkt['length'])
            trailer: 'bytes' = Extent('length', Covers.PAYLOAD, 0)

        self.assertIsNone(Varying.__extent__.origin)  # type: ignore[attr-defined]
        data = EAPOL(version=1, type=1, length=0)
        with _trailers() as caught:
            keep_trailer(Varying.unpack(b'\x00\x01a\x00\x00'), data, alias='Test', length='Length', padded_to=5)
            keep_trailer(Varying.unpack(b'\x00\x01a\x00\x00'), data, alias='Test', length='Length', padded_to=4)
        self.assertEqual([text[:24] for text in caught], ['Test: 1 octet past the L'])

    def test_ospfv1(self) -> None:
        from pcapkit.protocols.application.ospfv1.protocol import OSPFv1

        packet = bytes([1, 1]) + (28).to_bytes(2, 'big') + b'\1' * 4 + b'\0' * 16 + b'abcd'
        self.assertTrailerWarns(OSPFv1, packet, None)
        self.assertTrailerWarns(OSPFv1, packet + b'zz', 2)

    def test_ospfv2(self) -> None:
        from pcapkit.protocols.application.ospfv2.protocol import OSPFv2

        crypto = b'\0\0\1\x10\0\0\0\1'
        hello_l = HELLO2[:6] + b'\x10' + HELLO2[7:]
        for name, octets, count in (
            ('plain', ospf2(1, HELLO2), None),
            ('junk', ospf2(1, HELLO2, trailer=b'\1\2'), 2),
            ('digest', ospf2(1, HELLO2, 2, crypto, b'\xab' * 16), None),
            ('digest cut', ospf2(1, HELLO2, 2, crypto, b'\xab' * 10), None),
            ('digest and more', ospf2(1, HELLO2, 2, crypto, b'\xab' * 18), 2),
            ('digest and LLS', ospf2(1, hello_l, 2, crypto, b'\xab' * 16 + LLS), None),
            ('LLS', ospf2(1, hello_l, trailer=LLS), None),
            ('LLS cut', ospf2(1, hello_l, trailer=LLS[:3]), None),
            ('LLS in DD', ospf2(2, b'\x05\xdc\x10\0\0\0\0\1', trailer=LLS), None),
            ('LLS unflagged', ospf2(1, HELLO2, trailer=LLS), 8),
            ('LLS in LSR', ospf2(3, b'\0' * 12, trailer=LLS), 8),
        ):
            with self.subTest(name):
                self.assertTrailerWarns(OSPFv2, octets, count)

    def test_ospfv3(self) -> None:
        from pcapkit.protocols.application.ospfv3.protocol import OSPFv3

        for name, octets, count in (
            ('plain', ospf3(1, HELLO3), None),
            ('junk', ospf3(1, HELLO3, b'\x09\x09'), 2),
            ('LLS', ospf3(1, options3(0x213), LLS), None),
            ('AT', ospf3(1, options3(0x413), AT), None),
            ('AT cut', ospf3(1, options3(0x413), AT[:20]), None),
            ('LLS and AT', ospf3(1, options3(0x613), LLS + AT), None),
            ('LLS and AT in DD', ospf3(2, b'\0\0\x06\x13' + b'\0' * 8, LLS + AT), None),
            ('AT unflagged', ospf3(1, HELLO3, AT), 32),
            ('LLS as AT', ospf3(1, options3(0x413), b'\0\0\0\2'), 2),
        ):
            with self.subTest(name):
                self.assertTrailerWarns(OSPFv3, octets, count)

    def test_ospfv3_expect_at(self) -> None:
        from pcapkit.protocols.application.ospfv3.protocol import OSPFv3
        from pcapkit.utilities import config

        for typ, body in ((3, b'\0\0\x20\1' + b'\0' * 4 + b'\1' * 4), (4, b'\0' * 4), (5, b'')):
            for expect, count in ((False, 32), (True, None)):
                with self.subTest(type=typ, expect=expect), \
                        unittest.mock.patch.object(config, 'OSPFV3_EXPECT_AT', expect):
                    self.assertTrailerWarns(OSPFv3, ospf3(typ, body, AT), count)
        with unittest.mock.patch.object(config, 'OSPFV3_EXPECT_AT', True):
            self.assertTrailerWarns(OSPFv3, ospf3(1, HELLO3, AT), 32)

    def test_switch(self) -> None:
        code = 'from pcapkit.utilities import config; print(config.OSPFV3_EXPECT_AT)'
        for value, expected, warned in ((None, 'False', False), ('on', 'True', False),
                                        ('0', 'False', False), ('maybe', 'False', True)):
            with self.subTest(value=value):
                env = {key: text for key, text in os.environ.items() if key != 'PCAPKIT_OSPFV3_EXPECT_AT'}
                if value is not None:
                    env['PCAPKIT_OSPFV3_EXPECT_AT'] = value
                done = subprocess.run([sys.executable, '-c', code], env=env, capture_output=True,  # nosec: B603
                                      text=True, check=True, timeout=120)
                self.assertEqual(done.stdout.strip(), expected)
                self.assertEqual('PCAPKIT_OSPFV3_EXPECT_AT' in done.stderr, warned, done.stderr)

    def test_udp(self) -> None:
        from pcapkit.protocols.transport.udp.protocol import UDP
        from pcapkit.protocols.transport.udp.schema import UDP as Schema_UDP

        self.assertEqual(Schema_UDP.__extent__.trailing[0].name, 'options')  # type: ignore[attr-defined]
        datagram = b'\4\xd2\x16\x2e\0\x0b\0\0abc'
        self.assertTrailerWarns(UDP, datagram, None)
        self.assertTrailerWarns(UDP, datagram + b'\1\2\0\0', None)
        parsed, _ = self.parse(UDP, datagram + b'\1\2')
        self.assertEqual(parsed.info.trailer, b'\1\2')  # type: ignore[attr-defined]

    def test_unplaced_sites(self) -> None:
        from pcapkit.protocols.internet.ipx.protocol import IPX
        from pcapkit.protocols.link.eapol.protocol import EAPOL
        from pcapkit.protocols.link.pppoe.protocol import PPPoE

        self.assertTrailerWarns(IPX, b'\xff\xff\0\x20\0\4' + b'\0' * 24 + b'xy' + b'\7', 1)
        self.assertTrailerWarns(EAPOL, b'\1\0\0\2abcd', 2, 'Packet Body Length')
        self.assertTrailerWarns(PPPoE, b'\x11\0\0\1\0\2abcd', 2, 'LENGTH')
        # NOTE: With no link layer under it, zero octets are no pad.
        self.assertTrailerWarns(EAPOL, b'\1\0\0\0' + b'\0' * 42, 42, 'Packet Body Length')

    def test_padded_to(self) -> None:
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        eapol, body = b'\1\0\0\0', ('EAPOL', 'Packet Body Length')
        pppoe, tags = ('PPPoE', 'LENGTH'), b'\x11\0\0\1\0\4\1\1\0\0'
        for name, octets, count, (alias, length) in (
            ('zero pad', eth(b'\x88\x8e', eapol + b'\0' * 42), None, body),
            ('short zero pad', eth(b'\x88\x8e', eapol + b'\0' * 10), None, body),
            ('nonzero pad', eth(b'\x88\x8e', eapol + b'\0' * 41 + b'\1'), 42, body),
            ('pad and FCS', eth(b'\x88\x8e', eapol + b'\0' * 42 + b'\xde\xad\xbe\xef'), 4, body),
            ('PPPoE', eth(b'\x88\x63', b'\x11\0\0\1\0\0' + b'\0' * 40), None, pppoe),
            ('PPPoE pad after tags', eth(b'\x88\x63', tags + b'\0' * 36), None, pppoe),
            ('PPPoE tags and FCS', eth(b'\x88\x63', tags + b'\0' * 36 + b'\1' * 4), 4, pppoe),
            ('PPPoE nonzero pad', eth(b'\x88\x63', b'\x11\0\0\1\0\0' + b'\0' * 39 + b'\1'), 40, pppoe),
            ('IPX', eth(b'\x81\x37', b'\xff\xff\0\x1e\0\4' + b'\0' * 24 + b'\0' * 16), None, ('IPX', 'Packet Length')),
            ('IPX and FCS', eth(b'\x81\x37', b'\xff\xff\0\x1e\0\4' + b'\0' * 40 + b'\1' * 4), 4, ('IPX', 'Packet Length')),
            ('VLAN', eth(b'\x81\x00', b'\0\5\x88\x8e' + eapol + b'\0' * 42), None, body),
            ('VLAN nonzero', eth(b'\x81\x00', b'\0\5\x88\x8e' + eapol + b'\5' * 42), 42, body),
        ):
            with self.subTest(name):
                self.assertTrailerWarns(Ethernet, octets, count, length, alias)


if __name__ == '__main__':
    unittest.main()
