# -*- coding: utf-8 -*-
"""How a later fragment with MF clear, moving a datagram's end, leaves the earlier end. C.f. #3287.

Receipt is tracked in 8-octet blocks, and the partial last block of the fragment
ending the datagram counts as received. Once a later fragment with MF clear moves
the end (RFC 791, section 3.2), the earlier one no longer ends it, so the rest of
its partial block is a hole again: the datagram is not complete until those octets
arrive (RFC 791, section 3.2; RFC 8200, section 4.5), and times out otherwise. A
fragment that held the block whole keeps it received.

Under ``PCAPKIT_MIMIC=wireshark`` the first fragment with MF clear fixes the end, as
``fragment_add_work`` in Wireshark's ``epan/reassemble.c`` sets ``datalen`` once and
flags a later tail ``FD_MULTIPLETAILS`` (#3227), so no end moves. ``dpkt``, which
reassembles nothing, keeps the RFC rules, and so does ``scapy`` for IPv6, as
``defragment6`` warns of the hole (#3316). For IPv4, ``scapy`` follows ``_defrag_ip_pkt``,
which drops the buffer at a tail with a gap below it, so no second tail joins it (#3306).

"""
from __future__ import annotations

import random
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import reimport_once_per_class
from tests.foundation.reassembly.test_ip_overlap_resolution_3227_3275_unit import (DATA, feed,
                                                                                   packet, summary)
from tests.foundation.reassembly.test_ip_reassembly_scapy_mimic_3257_unit import (ENGINES, START,
                                                                                  fragment,
                                                                                  reassemble)
from tests.foundation.reassembly.test_ipv4_unfragmented_datagrams_2961_unit import HAS_RUNTIME, has
from tests.foundation.reassembly.test_ipv4_whole_datagram_releases_buffer_3231_unit import (VALUES,
                                                                                            mimic)

if TYPE_CHECKING:
    from typing import Optional

#: The issue's fragments: [8, 12) with MF clear, then [16, 24) with MF clear, then [0, 8).
PROBE = [(8, False, DATA[8:12]), (16, False, DATA[16:24]), (0, True, DATA[:8])]
#: The warning ``wireshark`` gives on the probe's second tail, which runs past its end.
TOO_LONG = 'ends at octet 12, dropping octets 16-23 received for it (frame 2)'


def rfc791_model(fragments: 'list[tuple[int, bool, bytes]]') -> 'Optional[tuple[tuple[int, ...], bytes]]':
    """The first datagram RFC 791 section 3.2 completes, if any, counted per octet.

    The latest fragment with MF clear sets the total data length, the latest copy of
    an octet wins, and the datagram completes once every octet up to that length has
    arrived.

    """
    octets, tdl = {}, None  # type: dict[int, int], Optional[int]
    for num, (offset, mf, payload) in enumerate(fragments, 1):
        octets.update(zip(range(offset, offset + len(payload)), payload))
        if not mf:
            tdl = offset + len(payload)
        if tdl is not None and all(index in octets for index in range(tdl)):
            return tuple(range(1, num + 1)), bytes(octets[index] for index in range(tdl))
    return None


class TestALaterTailReopensTheBlock(unittest.TestCase):
    """Pin the hole an earlier tail's partial block leaves once a later one moves the end."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_the_issues_probe(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        for value in VALUES:
            for v6 in (False, True):
                with self.subTest(v6=v6, mimic=value), mimic(value):
                    reasm, warned = feed(v6, PROBE)
                    if value == 'wireshark':
                        self.assertEqual(summary(reasm), [((1, 2, 3), Completion.COMPLETE, DATA[:12])])
                        self.assertEqual(len(warned), 1)
                        self.assertIn(TOO_LONG, warned[0])
                        continue
                    if value == 'scapy' and not v6:
                        self.assertEqual((summary(reasm), warned),
                                         ([((3,), Completion.PARTIAL, (DATA[:8],)), ((1,), Completion.OVERLAP, ()),
                                           ((2,), Completion.OVERLAP, ())], []))
                        continue
                    # octets 12-15 never arrived, so frame 1's partial block is left out of the runs
                    self.assertEqual((summary(reasm), warned),
                                     ([((1, 2, 3), Completion.PARTIAL, (DATA[:8], DATA[16:24]))], []))

    def test_the_contiguous_payload_keeps_the_hole_zero_filled(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion
        from pcapkit.foundation.reassembly.ipv4.reassembly import IPv4
        from pcapkit.foundation.reassembly.ipv6.reassembly import IPv6

        for v6 in (False, True):
            with self.subTest(v6=v6):
                reasm = (IPv6 if v6 else IPv4)(strict=False)
                for num, (fo, mf, payload) in enumerate(PROBE, 1):
                    reasm(packet(v6=v6, num=num, fo=fo, mf=mf, payload=payload))
                datagram, = reasm.datagram
                self.assertEqual((datagram.completed, datagram.payload),
                                 (Completion.PARTIAL, DATA[:12] + bytes(4) + DATA[16:24]))

    def test_the_hole_times_out(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        for value in (None, 'dpkt'):
            for v6 in (False, True):
                with self.subTest(v6=v6, mimic=value), mimic(value):
                    reasm, _ = feed(v6, PROBE)
                    self.assertEqual([(d.index, d.completed) for d in reasm.expire(1000.0 + 61)],
                                     [((1, 2, 3), Completion.TIMEOUT)])

    def test_the_missing_octets_complete_it(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        # NOTE: an offset is a multiple of 8, so octets 12-15 come in a fragment overlapping frame 1.
        fragments = [*PROBE, (8, True, DATA[8:16])]
        for value in VALUES:
            if value == 'wireshark':
                continue
            for v6 in (False, True):
                with self.subTest(v6=v6, mimic=value), mimic(value):
                    reasm, warned = feed(v6, fragments)
                    self.assertEqual(warned, [])
                    if value == 'scapy' and not v6:
                        # both tails dropped their buffers, so frames 3 and 4 wait for one
                        self.assertEqual(summary(reasm)[0], ((3, 4), Completion.PARTIAL, (DATA[:16],)))
                        continue
                    if v6:
                        # RFC 8200 abandons the datagram on the overlap instead
                        self.assertEqual([(d.index, d.completed) for d in reasm.datagram],
                                         [((1, 2, 3, 4), Completion.OVERLAP)])
                        continue
                    self.assertEqual(summary(reasm), [((1, 2, 3, 4), Completion.COMPLETE, DATA[:24])])

    def test_the_hole_is_not_compared_for_conflicts(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        # NOTE: octets 12-15 were never received, so filling them disagrees with nothing.
        fragments = [(8, False, DATA[8:12]), (16, False, DATA[16:24]), (8, True, DATA[8:16]), (0, True, DATA[:8])]
        reasm, _ = feed(False, fragments)
        datagram, = reasm.datagram
        self.assertEqual((datagram.index, datagram.completed, datagram.payload, datagram.conflict),
                         ((1, 2, 3, 4), Completion.COMPLETE, DATA[:24], ()))

    def test_a_block_held_whole_stays_received(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        fragments = [(8, True, DATA[8:16]), (8, False, DATA[8:12]), (16, False, DATA[16:24]), (0, True, DATA[:8])]
        reasm, warned = feed(False, fragments)
        self.assertEqual(summary(reasm), [((1, 2, 3, 4), Completion.COMPLETE, DATA[:24])])
        self.assertEqual(warned, ['IPv4: datagram 7 from 192.0.2.1 to 192.0.2.2 ends at octet 12, '
                                  'dropping octets 12-15 received for it (frame 2)'])

    def test_every_move_reopens_its_block(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        # NOTE: the end moves from 20 down to 12, then up to 32, so blocks 1 and 2 both reopen.
        fragments = [(16, False, DATA[16:20]), (8, False, DATA[8:12]), (24, False, DATA[24:32]),
                     (0, True, DATA[:8]), (8, True, DATA[8:16])]
        reasm, _ = feed(False, fragments)
        self.assertEqual(summary(reasm), [((1, 2, 3, 4, 5), Completion.PARTIAL, (DATA[:16], DATA[24:32]))])
        reasm, _ = feed(False, [*fragments, (16, True, DATA[16:24])])
        self.assertEqual(summary(reasm), [((1, 2, 3, 4, 5, 6), Completion.COMPLETE, DATA[:32])])

    def test_a_cut_tail_short_of_its_block(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion
        from pcapkit.foundation.reassembly.ip.data import Packet
        from pcapkit.foundation.reassembly.ipv4.reassembly import IPv4

        # frame 1 declares [16, 20) but holds none of it, so nothing reaches its block
        empty = packet(v6=False, num=1, fo=16, mf=False, payload=b'')
        cut = Packet(empty.bufid, 1, 16, empty.ihl, False, empty.tl + 4, empty.header, bytearray(), empty.timestamp)
        reasm = IPv4()
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            reasm(cut)
            reasm(packet(v6=False, num=2, fo=8, mf=False, payload=DATA[8:12]))
            reasm(packet(v6=False, num=3, fo=0, mf=True, payload=DATA[:8]))
        self.assertEqual(summary(reasm), [((1, 2, 3), Completion.COMPLETE, DATA[:12])])

    def test_rfc_791_is_followed_exactly(self) -> None:
        # NOTE: seeded; offsets on the 8-octet grid, non-final fragments in whole blocks.
        rng = random.Random(3287)
        for trial in range(1000):
            fragments = []
            for _ in range(rng.randint(1, 6)):
                offset, mf = 8 * rng.randint(0, 6), rng.random() < 0.6
                if not offset:
                    mf = True
                size = 8 * rng.randint(1, 3) if mf else rng.randint(0, 24)
                fragments.append((offset, mf, bytes(rng.randrange(1, 256) for _ in range(size))))
            with self.subTest(trial=trial):
                reasm, _ = feed(False, fragments)
                done = [(d.index, d.payload) for d in reasm._dtgram if d.completed]  # pylint: disable=protected-access
                self.assertEqual(done[0] if done else None, rfc791_model(fragments))


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class TestEveryEngineReachesTheSite(unittest.TestCase):
    """Pin the probe end to end, through :func:`pcapkit.extract` on each engine with an IP adapter."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_the_issues_probe(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        for engine, pcapng in ENGINES:
            if not has(engine):
                continue
            for value in VALUES:
                for v6 in (False, True):
                    frames = [(START + num, fragment(v6=v6, offset=offset, mf=mf, data=data))
                              for num, (offset, mf, data) in enumerate(PROBE)]
                    with self.subTest(engine=engine, pcapng=pcapng, v6=v6, mimic=value), mimic(value):
                        got = reassemble(self, engine, frames, v6=v6, pcapng=pcapng)
                        if value == 'wireshark':
                            self.assertEqual(got, [((1, 2, 3), Completion.COMPLETE, DATA[:12])])
                        elif value == 'scapy' and not v6:
                            # each tail drops its buffer, as ``_defrag_ip_pkt`` finds a gap below it
                            self.assertEqual(got, [((3,), Completion.PARTIAL, (DATA[:8],)),
                                                   ((1,), Completion.OVERLAP, ()), ((2,), Completion.OVERLAP, ())])
                        else:
                            self.assertEqual(got, [((1, 2, 3), Completion.PARTIAL, (DATA[:8], DATA[16:24]))])


if __name__ == '__main__':
    unittest.main()
