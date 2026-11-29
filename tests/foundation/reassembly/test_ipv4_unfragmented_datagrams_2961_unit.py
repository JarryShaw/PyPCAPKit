# -*- coding: utf-8 -*-
"""IPv4 reassembly takes fragments only, whatever their DF flag. C.f. #2961.

The IPv4 adapters handed every datagram with DF clear to reassembly, a whole
one included, and dismissed every one with DF set, a fragment included. So each
unfragmented frame came out as a one-fragment datagram, and a whole datagram
reusing a buffered BUFID flushed that buffer (#2270). The owner ruled for
Wireshark's convention: only a fragment, MF set or a non-zero offset, enters
reassembly, and DF plays no part. A whole datagram neither appears in the output
nor flushes a buffer, its BUFID's included; only its timestamp still advances the
timeout.

Every case builds its octets here and reads no capture. Classes are imported
inside each test, after :func:`~tests._support.reimport_once_per_class`.

"""
from __future__ import annotations

import importlib.util
from ipaddress import ip_address
import os
import tempfile
import types
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import close_extractor, reimport_once_per_class
from tests.foundation import _roundtrip as wire

if TYPE_CHECKING:
    from typing import Any

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)

#: A UDP datagram, 40 octets long, for the frames to carry.
DATAGRAM = wire.udp(bytes(range(32)))
#: Where a datagram is cut into two fragments, in octets.
CUT = 16
#: Each shape of IPv4 datagram, as its fragment offset and **MF** flag.
SHAPES = {'first': (0, True), 'middle': (CUT, True), 'last': (CUT, False), 'whole': (0, False)}


def piece(shape: str) -> bytes:
    """The octets of :data:`DATAGRAM` an IPv4 datagram of ``shape`` carries."""
    offset, mf = SHAPES[shape]
    return DATAGRAM[offset:offset + CUT] if mf else DATAGRAM[offset:]


class FakeFrame:
    """A frame of one parsed IPv4 layer, with the frame information the adapters read."""

    def __init__(self, ipv4: object, *, number: int, time: float) -> None:
        self.layers = {'IPv4': ipv4}
        self.info = types.SimpleNamespace(number=number, time_epoch=time, timestamp_epoch=time)

    def __contains__(self, name: str) -> bool:
        return name in self.layers

    def __getitem__(self, name: str) -> object:
        return self.layers[name]


class TestIPv4ReassemblyIgnoresWholeDatagrams(unittest.TestCase):
    """Pin that the IPv4 reassembler ignores a datagram with offset zero and MF clear."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def _packet(self, *, num: int, fo: int, mf: bool, payload: bytes, ts: 'float | None' = None):
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.foundation.reassembly.ip.data import Packet

        bufid = (ip_address('192.0.2.1'), ip_address('198.51.100.2'), 9, TransType.UDP)
        return Packet(bufid, num, fo, 20, mf, 20 + len(payload), b'H' * 20, bytearray(payload),
                      1000.0 + num if ts is None else ts)

    def _reassembler(self, strict: bool, *packets):
        from pcapkit.foundation.reassembly.ipv4.reassembly import IPv4

        reasm = IPv4(strict=strict)
        for packet in packets:
            reasm(packet)
        return reasm

    def test_a_whole_datagram_is_not_reported(self) -> None:
        for strict in (True, False):
            with self.subTest(strict=strict):
                reasm = self._reassembler(strict, self._packet(num=1, fo=0, mf=False, payload=b'A' * 16))
                self.assertEqual(reasm._buffer, {})  # pylint: disable=protected-access
                self.assertEqual(reasm.datagram, ())

    def test_a_whole_datagram_flushes_no_buffer(self) -> None:
        # a whole datagram reusing a buffered BUFID leaves that buffer as it was
        for strict in (True, False):
            with self.subTest(strict=strict):
                reasm = self._reassembler(strict,
                                          self._packet(num=1, fo=0, mf=True, payload=b'A' * 16),
                                          self._packet(num=2, fo=0, mf=False, payload=b'B' * 16))
                buf, = reasm._buffer.values()  # pylint: disable=protected-access
                self.assertEqual((buf.index, bytes(buf.datagram)), ([1], b'A' * 16))
                self.assertEqual(reasm._dtgram, [])  # pylint: disable=protected-access

    def test_a_whole_datagram_still_advances_the_timeout(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion
        from pcapkit.foundation.reassembly.ipv4.reassembly import IPv4

        # its timestamp is the capture's clock, as every frame's is in an extraction
        late = 1001.0 + 2 * IPv4.__timeout__
        for strict in (True, False):
            with self.subTest(strict=strict):
                reasm = self._reassembler(strict,
                                          self._packet(num=1, fo=0, mf=True, payload=b'A' * 16),
                                          self._packet(num=2, fo=0, mf=False, payload=b'B' * 16, ts=late))
                self.assertEqual(reasm._buffer, {})  # pylint: disable=protected-access
                self.assertEqual([(datagram.index, datagram.completed) for datagram in reasm.datagram],
                                 [((1,), Completion.TIMEOUT)])


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class TestIPv4AdapterHandsOverFragmentsOnly(unittest.TestCase):
    """Pin which IPv4 layers the PCAP and PCAP-NG adapters hand to reassembly."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def _frame(self, shape: str, *, df: bool) -> FakeFrame:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        offset, mf = SHAPES[shape]
        return FakeFrame(IPv4(wire.ipv4(piece(shape), ident=77, offset=offset, mf=mf, df=df)),
                         number=5, time=1000.5)

    def _adapters(self):
        from pcapkit.toolkit import pcap, pcapng

        return {'pcap': pcap.ipv4_reassembly, 'pcapng': pcapng.ipv4_reassembly}

    def test_a_whole_datagram_is_not_handed_over(self) -> None:
        for name, adapter in self._adapters().items():
            for df in (False, True):
                with self.subTest(adapter=name, df=df):
                    self.assertIsNone(adapter(self._frame('whole', df=df)))

    def test_a_fragment_is_handed_over_whatever_its_df_flag(self) -> None:
        for name, adapter in self._adapters().items():
            for shape in ('first', 'middle', 'last'):
                with self.subTest(adapter=name, shape=shape):
                    clear = adapter(self._frame(shape, df=False))
                    df_set = adapter(self._frame(shape, df=True))
                    self.assertIsNotNone(clear)
                    self.assertIsNotNone(df_set)
                    assert clear is not None and df_set is not None
                    offset, mf = SHAPES[shape]
                    self.assertEqual((clear.fo, clear.mf, clear.num, clear.timestamp, bytes(clear.payload)),
                                     (offset, mf, 5, 1000.5, piece(shape)))
                    # the headers differ in the DF bit and the checksum alone
                    fields = ('bufid', 'num', 'fo', 'ihl', 'mf', 'tl', 'payload', 'timestamp')
                    self.assertEqual([getattr(df_set, field) for field in fields],
                                     [getattr(clear, field) for field in fields])


def has(engine: str) -> bool:
    """Whether ``engine``'s third-party package is installed."""
    return engine == 'default' or importlib.util.find_spec(engine) is not None


def ipv4_frames(*shapes: 'tuple[int, str, bool]') -> 'list[bytes]':
    """An Ethernet frame per ``(ident, shape, df)``, each carrying a piece of :data:`DATAGRAM`."""
    frames = []
    for ident, shape, df in shapes:
        offset, mf = SHAPES[shape]
        frames.append(wire.ethernet(wire.ipv4(piece(shape), ident=ident, offset=offset, mf=mf, df=df),
                                    0x0800))
    return frames


def reassemble(test: unittest.TestCase, engine: str, frames: 'list[bytes]', *,
               pcapng: bool = False) -> 'list[Any]':
    """The datagrams ``engine`` reassembles out of ``frames`` with IPv4 reassembly."""
    from pcapkit import extract

    records = [(1, number, octets) for number, octets in enumerate(frames)]
    with tempfile.TemporaryDirectory() as tmp, warnings.catch_warnings():
        path = os.path.join(tmp, 'ipv4.pcapng' if pcapng else 'ipv4.pcap')
        with open(path, 'wb') as file:
            file.write(wire.pcapng(records) if pcapng else wire.pcap(records))
        warnings.simplefilter('ignore')
        extractor = extract(fin=path, engine=engine, reassembly=['ipv4'])
        try:
            if extractor._exnam != engine:  # pylint: disable=protected-access
                test.skipTest(f'{engine} did not run')
            return list(extractor.reassembly.ipv4)
        finally:
            close_extractor(extractor)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class TestIPv4ReassemblyOutputHoldsFragmentedDatagramsOnly(unittest.TestCase):
    """Pin an extraction's IPv4 reassembly output end to end."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def _summary(self, datagrams: 'list[Any]') -> 'list[tuple[int, tuple[int, ...], Any, bytes]]':
        return [(datagram.id.id, datagram.index, datagram.completed, datagram.payload)
                for datagram in datagrams]

    def test_the_default_engine_reassembles_fragments_alone(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        frames = ipv4_frames((1, 'whole', False), (2, 'whole', True),
                             (3, 'first', False), (3, 'last', False),
                             (4, 'first', True), (4, 'last', True),
                             (5, 'first', False), (5, 'whole', False), (5, 'last', False))
        for pcapng in (False, True):
            with self.subTest(pcapng=pcapng):
                datagrams = reassemble(self, 'default', frames, pcapng=pcapng)
                self.assertEqual(self._summary(datagrams),
                                 [(3, (3, 4), Completion.COMPLETE, DATAGRAM),
                                  (4, (5, 6), Completion.COMPLETE, DATAGRAM),
                                  (5, (7, 9), Completion.COMPLETE, DATAGRAM)])

    def test_no_engine_reports_a_whole_datagram(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        # DF clear throughout, since the DPKT and Scapy adapters still dismiss
        # a fragment with DF set
        frames = ipv4_frames((1, 'whole', False), (2, 'first', False), (2, 'whole', False),
                             (2, 'last', False), (3, 'whole', False))
        for engine in ('default', 'dpkt', 'scapy'):
            with self.subTest(engine=engine):
                if not has(engine):
                    self.skipTest(f'{engine} not installed')
                self.assertEqual(self._summary(reassemble(self, engine, frames)),
                                 [(2, (2, 4), Completion.COMPLETE, DATAGRAM)])


if __name__ == '__main__':
    unittest.main()
