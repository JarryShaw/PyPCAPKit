# -*- coding: utf-8 -*-
"""An IPv4 fragment whose Total Length is not 0 but below its header length. C.f. #3353.

A Total Length counts the header and the data (RFC 791, section 3.1), so such a
fragment declares no data. Unset, it stays out of reassembly and is warned of, rather
than end its datagram before its own offset, and so it does under ``wireshark``, as
``dissect_ip_v4`` (``epan/dissectors/packet-ip.c``) flags it ``ei_ip_bogus_ip_length``
and returns before ``fragment_add_check``, and under ``dpkt``, which reassembles
nothing. Under ``scapy`` it is lined up by that length less the header's, below zero,
and holds every octet after its header: ``_defrag_ip_pkt`` takes
``ip.len - (ip.ihl << 2)`` as its length, and ``IP.extract_padding`` keeps no padding
then (``scapy/layers/inet.py``). A Total Length of 0 is TSO's, and declares nothing.

A fragment here is ``(offset, mf, held, declared)``, ``declared`` being the Total
Length less the 20-octet header, so a negative one is the case at hand.

"""
from __future__ import annotations

import random
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import reimport_once_per_class
from tests.foundation import _roundtrip as wire
from tests.foundation.reassembly.test_ip_fragment_cut_short_3288_unit import cut
from tests.foundation.reassembly.test_ip_overlap_gap_scapy_3306_unit import (HAS_SCAPY,
                                                                             defrag_ip_pkt_model,
                                                                             feed, released, whole)
from tests.foundation.reassembly.test_ip_overlap_resolution_3227_3275_unit import DATA
from tests.foundation.reassembly.test_ip_reassembly_scapy_mimic_3257_unit import (ENGINES, IDENT,
                                                                                  START, fragment,
                                                                                  reassemble)
from tests.foundation.reassembly.test_ipv4_unfragmented_datagrams_2961_unit import HAS_RUNTIME, has
from tests.foundation.reassembly.test_ipv4_whole_datagram_releases_buffer_3231_unit import (VALUES,
                                                                                            mimic)

if TYPE_CHECKING:
    from typing import Any

#: The issue's reproduction: [0, 8) and [8, 16) with MF set, then a tail at 16 with MF
#: clear whose Total Length of 10 is below its 20-octet header, 8 octets after it.
REPRODUCTION = [whole(0, True, DATA[:8]), whole(8, True, DATA[8:16]), (16, False, DATA[16:24], -10)]


def bogus(*, offset: int, mf: bool, data: bytes, total: int) -> bytes:
    """An Ethernet frame of an IPv4 fragment carrying ``data`` at ``offset``, its Total Length ``total``."""
    header = bytearray(wire.ipv4(data, ident=IDENT, offset=offset, mf=mf)[:20])
    header[2:4] = total.to_bytes(2, 'big')
    header[10:12] = b'\x00\x00'
    header[10:12] = wire.checksum(bytes(header)).to_bytes(2, 'big')
    return wire.ethernet(bytes(header) + data, 0x0800)


def left_out(frame: int) -> str:
    """The warning for frame ``frame`` left out, its Total Length 10."""
    return (f'IPv4: datagram 7 from 192.0.2.1 to 192.0.2.2 leaves out a fragment whose Total Length 10 '
            f'is below its header length 20 (frame {frame})')


class TestAFragmentBelowItsHeader(unittest.TestCase):
    """Pin where such a fragment goes under each value, and that it ends no datagram early."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_the_issues_reproduction(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        for value in VALUES:
            with self.subTest(mimic=value):
                _, got, warned = feed(False, REPRODUCTION, value=value)
                if value == 'scapy':
                    self.assertEqual((got, warned), ([((1, 2, 3), Completion.COMPLETE, DATA[:24])], []))
                else:
                    # NOTE: left out, it cannot end the datagram at octet 6, before octets 6-15.
                    self.assertEqual((got, warned), ([((1, 2), Completion.PARTIAL, (DATA[:16],))], [left_out(3)]))

    def test_a_later_tail_completes_it(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        for value in VALUES:
            with self.subTest(mimic=value):
                _, got, warned = feed(False, [*REPRODUCTION, whole(16, False, DATA[16:24])], value=value)
                if value == 'scapy':
                    # completed at frame 3, so the tail opens a buffer of its own, and leaves a gap there
                    self.assertEqual((got, warned), ([((1, 2, 3), Completion.COMPLETE, DATA[:24]),
                                                      ((4,), Completion.OVERLAP, ())], []))
                else:
                    self.assertEqual((got, warned), ([((1, 2, 4), Completion.COMPLETE, DATA[:24])], [left_out(3)]))

    def test_a_first_or_middle_one(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        first = [(0, True, DATA[:8], -10), whole(8, True, DATA[8:16]), whole(16, False, DATA[16:24])]
        middle = [whole(0, True, DATA[:8]), (8, True, DATA[8:16], -10), whole(16, False, DATA[16:24])]
        for value in VALUES:
            with self.subTest(mimic=value):
                _, got, warned = feed(False, first, value=value)
                if value == 'scapy':
                    # the length below zero leaves the next fragment a gap, so the buffer is dropped
                    self.assertEqual((got, warned), ([((1, 2, 3), Completion.OVERLAP, (DATA[8:16],))], []))
                else:
                    # its header is not the datagram's, and nothing of it is merged
                    self.assertEqual((got, warned), ([((2, 3), Completion.PARTIAL, (DATA[8:24],))], [left_out(1)]))
                _, got, warned = feed(False, middle, value=value)
                if value == 'scapy':
                    self.assertEqual((got, warned), ([((1, 2, 3), Completion.OVERLAP, (DATA[:8],))], []))
                else:
                    self.assertEqual((got, warned), ([((1, 3), Completion.PARTIAL, (DATA[:8], DATA[16:24]))],
                                                     [left_out(2)]))

    def test_where_the_length_falls(self) -> None:
        from pcapkit.foundation.reassembly.ip.data import Packet
        from pcapkit.foundation.reassembly.ipv4.reassembly import IPv4
        from pcapkit.foundation.reassembly.ipv6.reassembly import IPv6

        whole_ = cut(v6=False, num=1, fo=8, mf=True, payload=DATA[:8], declared=8)
        for (ihl, tl), below in {(20, 0): False, (20, 1): True, (20, 19): True, (20, 20): False,
                                 (20, 28): False, (24, 22): True, (24, 24): False}.items():
            with self.subTest(ihl=ihl, tl=tl):
                info = Packet(whole_.bufid, 1, 8, ihl, True, tl, bytes(ihl), whole_.payload, whole_.timestamp)
                self.assertIs(IPv4()._below_header(info), below)  # pylint: disable=protected-access
        # NOTE: IPv6's adapters derive ``tl`` from the octets captured.
        for declared in (0, 8, 16):
            with self.subTest(v6=True, declared=declared):
                info = cut(v6=True, num=1, fo=8, mf=True, payload=b'', declared=declared)
                self.assertFalse(IPv6()._below_header(info))  # pylint: disable=protected-access

    def test_a_zero_total_length_declares_nothing(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion
        from pcapkit.foundation.reassembly.ip.data import Packet
        from pcapkit.foundation.reassembly.ipv4.reassembly import IPv4
        from pcapkit.utilities.warnings import ProtocolWarning

        tail = cut(v6=False, num=2, fo=8, mf=False, payload=DATA[8:16], declared=8)
        tail = Packet(tail.bufid, 2, 8, tail.ihl, False, 0, tail.header, tail.payload, tail.timestamp)
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value), warnings.catch_warnings():
                warnings.simplefilter('error', ProtocolWarning)
                reasm = IPv4()
                reasm(cut(v6=False, num=1, fo=0, mf=True, payload=DATA[:8], declared=8))
                reasm(tail)
                self.assertEqual([(d.index, d.completed, d.payload) for d in reasm.datagram],
                                 [((1, 2), Completion.COMPLETE, DATA[:16])])

    def test_defrag_ip_pkt_is_followed_exactly(self) -> None:
        # NOTE: seeded; about a quarter of the fragments declare a Total Length below the header.
        rng = random.Random(3353)
        for trial in range(1000):
            fragments = []  # type: list[tuple[int, bool, bytes, int]]
            for _ in range(rng.randint(1, 5)):
                offset, mf = 8 * rng.randint(0, 4), rng.random() < 0.6
                mf = mf or not offset
                size = 8 * rng.randint(1, 3) if mf else rng.randint(1, 24)
                data = bytes(rng.randrange(1, 256) for _ in range(size))
                declared = -rng.randint(1, 19) if rng.random() < 0.25 else size
                fragments.append((offset, mf, data, declared))
            with self.subTest(trial=trial):
                reasm, _, _ = feed(False, fragments)
                self.assertEqual(released(reasm), defrag_ip_pkt_model(fragments))


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TestScapyItself(unittest.TestCase):
    """Hold the reassembler to Scapy's own ``_defrag_ip_pkt``, on fragments built by Scapy."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_defrag_ip_pkt(self) -> None:
        from collections import defaultdict

        from scapy.layers.inet import IP, BadFragments, _defrag_ip_pkt
        from scapy.packet import Raw

        cases = {
            'the reproduction': REPRODUCTION,
            'a lone tail': [whole(0, True, DATA[:8]), (8, False, DATA[8:16], -10)],
            'a first one': [(0, True, DATA[:8], -10), whole(8, True, DATA[8:16]), whole(16, False, DATA[16:24])],
            'a gap before it': [whole(0, True, DATA[:8]), (16, False, DATA[16:24], -10)],
        }
        for case, fragments in cases.items():
            frags, events = defaultdict(list), []  # type: Any, list[tuple[Any, ...]]
            for num, (offset, mf, payload, declared) in enumerate(fragments, 1):
                packet = IP(bytes(IP(src='192.0.2.1', dst='192.0.2.2', id=7, proto=253, frag=offset // 8,
                                     flags='MF' if mf else 0, len=20 + declared) / Raw(payload)))
                try:
                    _, datagram = _defrag_ip_pkt(packet, frags)
                except BadFragments:
                    events.append(('overlap', tuple(range(1, num + 1))))
                    continue
                if datagram is not None:
                    events.append(('complete', tuple(range(1, num + 1)), bytes(datagram[IP].payload)))
            with self.subTest(case=case):
                reasm, _, _ = feed(False, fragments)
                self.assertEqual(released(reasm), events)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class TestEveryEngineReachesTheSite(unittest.TestCase):
    """Pin the issue's reproduction end to end, through :func:`pcapkit.extract` on each engine."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_the_issues_reproduction(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        frames = [(START, fragment(v6=False, offset=0, mf=True, data=DATA[:8])),
                  (START + 1, fragment(v6=False, offset=8, mf=True, data=DATA[8:16])),
                  (START + 2, bogus(offset=16, mf=False, data=DATA[16:24], total=10))]
        for engine, pcapng in ENGINES:
            if not has(engine):
                continue
            for value in VALUES:
                with self.subTest(engine=engine, pcapng=pcapng, mimic=value), mimic(value):
                    got = reassemble(self, engine, frames, v6=False, pcapng=pcapng)
                    if value != 'scapy':
                        self.assertEqual(got, [((1, 2), Completion.PARTIAL, (DATA[:16],))])
                    elif engine == 'dpkt':
                        # NOTE: its adapter ends such a fragment at its header (#1616).
                        self.assertEqual(got, [((1, 2, 3), Completion.COMPLETE, DATA[:16])])
                    else:
                        self.assertEqual(got, [((1, 2, 3), Completion.COMPLETE, DATA[:24])])


if __name__ == '__main__':
    unittest.main()
