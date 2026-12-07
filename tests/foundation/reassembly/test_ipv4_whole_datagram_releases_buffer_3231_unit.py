# -*- coding: utf-8 -*-
"""A whole IPv4 datagram with DF clear releases the buffer its BUFID names. C.f. #3231.

RFC 791, section 3.2: "If this is a whole datagram (that is both the fragment
offset and the more fragments fields are zero), then any reassembly resources
associated with this buffer identifier are released". RFC 6864, section 4.1
exempts an atomic datagram, DF set: "All devices that examine IPv4 headers MUST
ignore the IPv4 ID field of atomic datagrams." So the adapters hand over a whole
datagram with DF clear alone, and the reassembler reports the buffer it releases
incomplete; the whole datagram itself is not reported (#2961).

With ``PCAPKIT_MIMIC`` at ``wireshark`` or ``scapy`` it releases nothing:
Wireshark's ``dissect_ip_v4`` (``epan/dissectors/packet-ip.c``) calls
``fragment_add_check`` only under MF or a non-zero offset, and Scapy's
``_defrag_ip_pkt`` (``scapy/layers/inet.py``) buffers a datagram only under them
too. DPKT reassembles nothing, so ``dpkt`` follows the RFC.

Every case builds its octets here and reads no capture. Classes are imported
inside each test, after :func:`~tests._support.reimport_once_per_class`.

"""
from __future__ import annotations

import contextlib
import unittest
from ipaddress import ip_address
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class
from tests.foundation import _roundtrip as wire
from tests.foundation.reassembly.test_ipv4_unfragmented_datagrams_2961_unit import (DATAGRAM, HAS_RUNTIME,
                                                                                   FakeFrame, has, ipv4_frames,
                                                                                   piece, reassemble)

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Each value of :data:`pcapkit.utilities.config.MIMIC`, unset first.
VALUES = (None, 'wireshark', 'dpkt', 'scapy')
#: The values whose engine releases nothing on a whole datagram.
KEEPING = ('wireshark', 'scapy')
#: The Identification every buffered fragment here carries.
IDENT = 9


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


def packet(*, num: int, fo: int, mf: bool, payload: bytes, ident: int = IDENT, proto: 'Any' = None) -> 'Any':
    """An IPv4 reassembly record, of the BUFID every case shares unless told otherwise."""
    from pcapkit.const.reg.transtype import TransType
    from pcapkit.foundation.reassembly.ip.data import Packet

    bufid = (ip_address('192.0.2.1'), ip_address('198.51.100.2'), ident,
             TransType.UDP if proto is None else proto)
    return Packet(bufid, num, fo, 20, mf, 20 + len(payload), b'H' * 20, bytearray(payload),
                  1000.0 + num)


def interleaved() -> 'list[Any]':
    """A first fragment, a whole datagram and a last fragment, all of one BUFID."""
    return [packet(num=1, fo=0, mf=True, payload=b'A' * 16),
            packet(num=2, fo=0, mf=False, payload=b'B' * 16),
            packet(num=3, fo=16, mf=False, payload=b'C' * 16)]


class TestReassemblerReleasesTheBuffer(unittest.TestCase):
    """Pin what the IPv4 reassembler does with a whole datagram, under each value."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def _reassembler(self, strict: bool, packets: 'list[Any]') -> 'Any':
        from pcapkit.foundation.reassembly.ipv4.reassembly import IPv4

        reasm = IPv4(strict=strict)
        for record in packets:
            reasm(record)
        return reasm

    def test_a_whole_datagram_releases_its_bufids_buffer(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        first, whole, last = interleaved()
        for value in VALUES:
            for strict in (True, False):
                with self.subTest(mimic=value, strict=strict), mimic(value):
                    reasm = self._reassembler(strict, [first, whole])
                    if value in KEEPING:
                        self.assertEqual(list(reasm._buffer), [first.bufid])  # pylint: disable=protected-access
                        self.assertEqual(reasm._dtgram, [])  # pylint: disable=protected-access
                    else:
                        # released at once, and stored, before any later fragment arrives
                        self.assertEqual(reasm._buffer, {})  # pylint: disable=protected-access
                        released, = reasm._dtgram  # pylint: disable=protected-access
                        self.assertEqual((released.index, released.completed), ((1,), Completion.PARTIAL))
                        self.assertEqual(released.payload, (b'A' * 16,) if strict else b'A' * 16)
                    reasm(last)
                    got = [(datagram.index, datagram.completed) for datagram in reasm.datagram]
                    if value in KEEPING:
                        self.assertEqual(got, [((1, 3), Completion.COMPLETE)])
                    else:
                        # the last fragment opens a buffer of its own, which never completes
                        self.assertEqual(got, [((3,), Completion.PARTIAL), ((1,), Completion.PARTIAL)])

    def test_only_the_buffer_its_bufid_names_is_released(self) -> None:
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.foundation.reassembly.data import Completion

        first, _, last = interleaved()
        # another Identification, and another protocol, make another BUFID
        others = [packet(num=2, fo=0, mf=False, payload=b'B' * 16, ident=IDENT + 1),
                  packet(num=3, fo=0, mf=False, payload=b'B' * 16, proto=TransType.TCP)]
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                reasm = self._reassembler(False, [first, *others, last])
                self.assertEqual([(datagram.index, datagram.completed) for datagram in reasm.datagram],
                                 [((1, 3), Completion.COMPLETE)])

    def test_a_whole_datagram_is_never_reported(self) -> None:
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                reasm = self._reassembler(False, [packet(num=1, fo=0, mf=False, payload=b'B' * 16)])
                self.assertEqual((reasm._buffer, reasm.datagram), ({}, ()))  # pylint: disable=protected-access


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class TestAdaptersHandOverAWholeDatagramWithDFClear(unittest.TestCase):
    """Pin that every IPv4 adapter hands over a whole datagram with DF clear, and none with DF set."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def _octets(self, *, df: bool) -> bytes:
        return wire.ethernet(wire.ipv4(piece('whole'), ident=IDENT, df=df), 0x0800)

    def _adapters(self) -> 'dict[str, Any]':
        """Each adapter installed, as a function of a frame's octets."""
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.toolkit import pcap, pcapng

        def default(adapter: 'Any') -> 'Any':
            return lambda octets: adapter(FakeFrame(IPv4(octets[14:]), number=5, time=1000.5))

        adapters = {'pcap': default(pcap.ipv4_reassembly), 'pcapng': default(pcapng.ipv4_reassembly)}
        if has('dpkt'):
            import dpkt

            from pcapkit.toolkit import dpkt as toolkit_dpkt

            adapters['dpkt'] = lambda octets: toolkit_dpkt.ipv4_reassembly(
                dpkt.ethernet.Ethernet(octets), 1000.5, count=5)
        if has('scapy'):
            # NOTE: importing the IP layer binds it under Ethernet, so that ``Ether`` dissects it.
            import scapy.layers.inet  # pylint: disable=unused-import
            from scapy.layers.l2 import Ether

            from pcapkit.toolkit import scapy as toolkit_scapy

            adapters['scapy'] = lambda octets: toolkit_scapy.ipv4_reassembly(Ether(octets), count=5)
        return adapters

    def test_a_whole_datagram_with_df_clear_is_handed_over(self) -> None:
        # whatever the value: the reassembler, not the adapter, follows it
        for value in VALUES:
            for name, adapter in self._adapters().items():
                with self.subTest(mimic=value, adapter=name), mimic(value):
                    record = adapter(self._octets(df=False))
                    self.assertIsNotNone(record)
                    assert record is not None
                    self.assertEqual((record.bufid[2], record.fo, record.mf, record.num, bytes(record.payload)),
                                     (IDENT, 0, False, 5, DATAGRAM))

    def test_an_atomic_datagram_is_not(self) -> None:
        for value in VALUES:
            for name, adapter in self._adapters().items():
                with self.subTest(mimic=value, adapter=name), mimic(value):
                    self.assertIsNone(adapter(self._octets(df=True)))


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class TestExtractionReleasesTheBuffer(unittest.TestCase):
    """Pin the issue's reproduction end to end, on every engine with an IPv4 adapter installed."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_a_whole_datagram_between_two_fragments(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        for df in (False, True):
            frames = ipv4_frames((IDENT, 'first', False), (IDENT, 'whole', df), (IDENT, 'last', False))
            for engine, pcapng in (('default', False), ('default', True), ('dpkt', False), ('scapy', False)):
                if not has(engine):
                    continue
                for value in VALUES:
                    with self.subTest(df=df, engine=engine, pcapng=pcapng, mimic=value), mimic(value):
                        got = [(datagram.id.id, datagram.index, datagram.completed)
                               for datagram in reassemble(self, engine, frames, pcapng=pcapng)]
                        if df or value in KEEPING:
                            self.assertEqual(got, [(IDENT, (1, 3), Completion.COMPLETE)])
                        else:
                            self.assertEqual(got, [(IDENT, (3,), Completion.PARTIAL),
                                                   (IDENT, (1,), Completion.PARTIAL)])


if __name__ == '__main__':
    unittest.main()
