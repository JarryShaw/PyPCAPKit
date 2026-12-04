# -*- coding: utf-8 -*-
"""IP fragments that overlap, leave a gap or end a datagram early, under ``PCAPKIT_MIMIC=scapy``. C.f. #3306.

For IPv4 the reassembler follows Scapy's ``_defrag_ip_pkt`` (``scapy/layers/inet.py``).
A buffer is checked only at a fragment with MF clear: its fragments, sorted by offset,
must each start where the lengths declared before them end, or
``_defrag_iter_and_check_offsets`` raises ``BadFragments`` and the buffer is dropped,
reported as OVERLAP. Otherwise the octets each holds are joined, those past the
fragment with MF clear included, with no warning. :func:`defrag_ip_pkt_model`
transcribes it.

For IPv6, ``defragment6`` (``scapy/layers/inet6.py``) never reads M, so a datagram ends
at the furthest octet received once a fragment with M clear has come, the fragments
taken in order of offset. It warns of an overlap and of a hole, padding the hole with
``X``, and #3316 reads such a flag as unset: an overlap still abandons the datagram,
and a hole still waits.

Where Scapy is installed, its own functions are run on the same fragments, and the
reassembler is held to them, ``defragment6`` on the release CI pins alone (#3404).

"""
from __future__ import annotations

import importlib.util
import logging
import random
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class, skip_unless_pinned
from tests.foundation.reassembly.test_ip_fragment_cut_short_3288_unit import cut
from tests.foundation.reassembly.test_ip_overlap_resolution_3227_3275_unit import DATA, summary
from tests.foundation.reassembly.test_ip_reassembly_scapy_mimic_3257_unit import (ENGINES, START,
                                                                                  fragment,
                                                                                  reassemble)
from tests.foundation.reassembly.test_ipv4_unfragmented_datagrams_2961_unit import HAS_RUNTIME, has
from tests.foundation.reassembly.test_ipv4_whole_datagram_releases_buffer_3231_unit import mimic

if TYPE_CHECKING:
    from typing import Any, Optional

#: Whether Scapy is installed, to run its own reassembly beside the reassembler's.
HAS_SCAPY = importlib.util.find_spec('scapy') is not None


def whole(offset: int, mf: bool, data: bytes) -> 'tuple[int, bool, bytes, int]':
    """A fragment holding every octet it declares."""
    return offset, mf, data, len(data)


def feed(v6: bool, fragments: 'list[tuple[int, bool, bytes, int]]', *,
         value: 'Optional[str]' = 'scapy') -> 'tuple[Any, list[Any], list[str]]':
    """A reassembler fed ``(offset, mf, held, declared)`` fragments under ``value``, summarised, and its warnings."""
    from pcapkit.foundation.reassembly.ipv4.reassembly import IPv4
    from pcapkit.foundation.reassembly.ipv6.reassembly import IPv6
    from pcapkit.utilities.warnings import ProtocolWarning

    reasm = (IPv6 if v6 else IPv4)()
    with warnings.catch_warnings(record=True) as caught, mimic(value):
        warnings.simplefilter('always')
        for num, (fo, mf, payload, declared) in enumerate(fragments, 1):
            reasm(cut(v6=v6, num=num, fo=fo, mf=mf, payload=payload, declared=declared))
        got = summary(reasm)
    return reasm, got, [str(each.message) for each in caught if issubclass(each.category, ProtocolWarning)]


def defrag_ip_pkt_model(fragments: 'list[tuple[int, bool, bytes, int]]') -> 'list[tuple[Any, ...]]':
    """What ``_defrag_ip_pkt`` (``scapy/layers/inet.py``) does with ``fragments``, of one BUFID.

    Each fragment joins the buffer. At one with MF clear, the buffer's fragments are
    sorted by offset, the earliest-arrived first among equal ones, and each must start
    where the lengths declared before it end: if so, ``('complete', index, octets)``,
    the octets each holds joined; if not, ``('overlap', index)``. Either frees the
    buffer. A fragment with offset zero and MF clear is no fragment, and is ignored.

    """
    events, held = [], []  # type: list[tuple[Any, ...]], list[tuple[int, int, int, bytes]]
    for num, (offset, mf, payload, declared) in enumerate(fragments, 1):
        if not offset and not mf:
            continue
        held.append((num, offset, declared, payload))
        if mf:
            continue
        index = tuple(each[0] for each in held)
        at, octets = 0, b''
        for (_, first, length, data) in sorted(held, key=lambda each: each[1]):
            if first != at:
                events.append(('overlap', index))
                break
            at, octets = at + length, octets + data
        else:
            events.append(('complete', index, octets))
        held = []
    return events


def released(reasm: 'Any') -> 'list[tuple[Any, ...]]':
    """The datagrams ``reasm`` released, completed or abandoned, in the form of :func:`defrag_ip_pkt_model`."""
    return [('complete', d.index, d.payload) if d.completed else ('overlap', d.index)
            for d in reasm._dtgram]  # pylint: disable=protected-access


def random_fragments(rng: 'random.Random', *, v6: bool) -> 'list[tuple[int, bool, bytes, int]]':
    """Fragments on the 8-octet grid, non-final ones in whole blocks; a third of IPv4's cut short."""
    fragments = []
    for _ in range(rng.randint(1, 6)):
        offset, mf = 8 * rng.randint(0, 6), rng.random() < 0.6
        if not offset and not v6:
            mf = True
        size = 8 * rng.randint(1, 3) if mf else rng.randint(1, 24)
        data = bytes(rng.randrange(1, 256) for _ in range(size))
        held = rng.randrange(size) if not v6 and rng.random() < 0.3 else size
        fragments.append((offset, mf, data[:held], size))
    return fragments


def shuffled_cut(rng: 'random.Random') -> 'list[tuple[int, bool, bytes, int]]':
    """A datagram cut on the 8-octet grid, any one fragment with MF clear, in a random order.

    Only the last fragment may end mid-block, and only if it has MF clear.

    """
    edges = [0, *(8 * bound for bound in sorted(rng.sample(range(1, 6), rng.randint(0, 4)))), 48]
    tail = rng.randrange(len(edges) - 1)
    if tail == len(edges) - 2:
        edges[-1] += rng.randint(0, 7)
    data = bytes(rng.randrange(1, 256) for _ in range(edges[-1]))
    fragments = [whole(first, place != tail, data[first:stop])
                 for place, (first, stop) in enumerate(zip(edges, edges[1:]))]
    rng.shuffle(fragments)
    return fragments


class TestIPv4FollowsDefragIpPkt(unittest.TestCase):
    """Pin each site under ``scapy`` for IPv4, and hold the reassembler to ``_defrag_ip_pkt``."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_the_issues_sites(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        complete, overlap, partial = Completion.COMPLETE, Completion.OVERLAP, Completion.PARTIAL
        cases = {
            'an overlap': ([whole(0, True, DATA[:16]), whole(8, True, DATA[8:16]), whole(16, False, DATA[16:24])],
                           [((1, 2, 3), overlap, (DATA[:16],))]),
            'an exact duplicate': ([whole(0, True, DATA[:8]), whole(0, True, DATA[:8]), whole(8, False, DATA[8:16])],
                                   [((1, 2, 3), overlap, (DATA[:8],))]),
            'octets past the tail': ([whole(0, True, DATA[:8]), whole(16, True, DATA[16:24]),
                                      whole(8, False, DATA[8:16])],
                                     [((1, 2, 3), complete, DATA[:24])]),
            'a gap below the tail': ([whole(0, True, DATA[:8]), whole(16, False, DATA[16:24]),
                                      whole(8, True, DATA[8:16])],
                                     [((3,), partial, (DATA[8:16],)), ((1, 2), overlap, (DATA[:8],))]),
            'the tail first': ([whole(8, False, DATA[8:16]), whole(0, True, DATA[:8])],
                               [((2,), partial, (DATA[:8],)), ((1,), overlap, ())]),
            'a second tail': ([whole(0, True, DATA[:8]), whole(8, False, DATA[8:12]), whole(8, False, DATA[8:16])],
                              [((1, 2), complete, DATA[:12]), ((3,), overlap, ())]),
            'a cut fragment': ([(0, True, DATA[:10], 16), whole(16, False, DATA[16:24])],
                               [((1, 2), complete, DATA[:10] + DATA[16:24])]),
        }
        for case, (fragments, expected) in cases.items():
            with self.subTest(case=case):
                _, got, warned = feed(False, fragments)
                self.assertEqual((got, warned), (expected, []))

    def test_a_datagram_too_long_to_declare_stays_incomplete(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        # NOTE: the lengths line up to octet 65536, past the 65515 a 20-octet header leaves.
        fragments = [whole(0, True, b'\x01' * 32768), whole(32768, True, b'\x02' * 32760),
                     whole(65528, False, b'\x03' * 8)]
        _, got, _ = feed(False, fragments)
        self.assertEqual([(index, completed) for (index, completed, _) in got], [((1, 2, 3), Completion.PARTIAL)])

    def test_an_abandonment_is_logged(self) -> None:
        with self.assertLogs('pcapkit.foundation.reassembly.ip.reassembly', level='DEBUG') as logs:
            feed(False, [whole(0, True, DATA[:8]), whole(16, False, DATA[16:24])])
        self.assertEqual(len(logs.records), 1)
        self.assertIn('on frame 2, whose fragments leave a gap or an overlap', logs.output[0])

    def test_defrag_ip_pkt_is_followed_exactly(self) -> None:
        rng = random.Random(3306)
        for trial in range(1000):
            fragments = random_fragments(rng, v6=False)
            with self.subTest(trial=trial):
                reasm, _, _ = feed(False, fragments)
                self.assertEqual(released(reasm), defrag_ip_pkt_model(fragments))


class TestIPv6EndsAtTheFurthestOctet(unittest.TestCase):
    """Pin each site under ``scapy`` for IPv6, and that a flagged one reads as unset."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_no_fragment_ends_a_datagram_before_octets_received(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        complete, partial = Completion.COMPLETE, Completion.PARTIAL
        hole = [whole(24, True, DATA[24:32]), whole(8, False, DATA[8:16]), whole(0, True, DATA[:8])]
        cases = {
            'octets past the tail': ([whole(0, True, DATA[:8]), whole(16, True, DATA[16:24]),
                                      whole(8, False, DATA[8:16])],
                                     [((1, 2, 3), complete, DATA[:24])]),
            'a fragment past the end': ([whole(8, False, DATA[8:16]), whole(16, True, DATA[16:24]),
                                         whole(0, True, DATA[:8])],
                                        [((1, 2, 3), complete, DATA[:24])]),
            'a joined atomic fragment': ([whole(8, True, DATA[8:16]), whole(0, False, DATA[:8])],
                                         [((1, 2), complete, DATA[:16])]),
            # NOTE: the end is octet 32, so the hole at 16 waits rather than abandoning.
            'a hole past the tail': (hole, [((1, 2, 3), partial, (DATA[:16], DATA[24:32]))]),
            'the hole filled': ([*hole, whole(16, True, DATA[16:24])], [((1, 2, 3, 4), complete, DATA[:32])]),
        }
        for case, (fragments, expected) in cases.items():
            with self.subTest(case=case):
                _, got, warned = feed(True, fragments)
                self.assertEqual((got, warned), (expected, []))
                _, unset, _ = feed(True, fragments, value=None)
                self.assertNotEqual(unset, expected)

    def test_a_flagged_site_reads_as_unset(self) -> None:
        cases = {
            'an overlap': [whole(0, True, DATA[:16]), whole(8, True, DATA[8:16]), whole(16, False, DATA[16:24])],
            'a second tail with a gap': [whole(8, False, DATA[8:12]), whole(16, False, DATA[16:24]),
                                         whole(0, True, DATA[:8])],
            'a gap': [whole(0, True, DATA[:8]), whole(16, False, DATA[16:24])],
            'a cut fragment': [(0, True, DATA[:10], 16), whole(16, False, DATA[16:24])],
        }
        for case, fragments in cases.items():
            with self.subTest(case=case):
                _, got, _ = feed(True, fragments)
                _, unset, _ = feed(True, fragments, value=None)
                self.assertEqual(got, unset)
                self.assertFalse(any(completed for (_, completed, _) in got))


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TestScapyItself(unittest.TestCase):
    """Hold the reassembler to Scapy's own ``_defrag_ip_pkt`` and ``defragment6``, on the same fragments."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_defrag_ip_pkt(self) -> None:
        from collections import defaultdict

        from scapy.layers.inet import IP, BadFragments, _defrag_ip_pkt
        from scapy.packet import Raw

        rng = random.Random(33060)
        for trial in range(300):
            fragments = random_fragments(rng, v6=False)
            frags, events, pending = defaultdict(list), [], []  # type: Any, list[tuple[Any, ...]], list[int]
            for num, (offset, mf, payload, declared) in enumerate(fragments, 1):
                packet = IP(bytes(IP(src='192.0.2.1', dst='192.0.2.2', id=7, proto=253, frag=offset // 8,
                                     flags='MF' if mf else 0, len=20 + declared) / Raw(payload)))
                try:
                    fragmented, datagram = _defrag_ip_pkt(packet, frags)
                except BadFragments as error:
                    pending.append(num)
                    self.assertEqual(len(error.frags), len(pending))
                    events.append(('overlap', tuple(pending)))
                    pending = []
                    continue
                if not fragmented:
                    continue
                pending.append(num)
                if datagram is not None:
                    events.append(('complete', tuple(pending), bytes(datagram[IP].payload)))
                    pending = []
            with self.subTest(trial=trial):
                reasm, _, _ = feed(False, fragments)
                self.assertEqual(released(reasm), events)
                self.assertEqual(defrag_ip_pkt_model(fragments), events)

    def test_defragment6(self) -> None:
        from scapy import VERSION
        from scapy.config import conf
        from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment, defragment6
        from scapy.packet import Raw

        # NOTE: 2.8.0's defragment6 sorts the fragments by offset, where 2.7.0 kept arrival order (#3404).
        skip_unless_pinned(self, 'scapy', VERSION)

        def scapy(numbered: 'list[tuple[int, tuple[int, bool, bytes, int]]]') -> 'tuple[bytes, bool]':
            """``defragment6``'s octets for ``numbered`` fragments, and whether it warned."""
            packets = [IPv6(bytes(IPv6(src='2001:db8::1', dst='2001:db8::2', plen=8 + len(data))
                                  / IPv6ExtHdrFragment(id=7, offset=offset // 8, m=int(mf), nh=59) / Raw(data)))
                       for (_, (offset, mf, data, _)) in numbered]
            with mock.patch.object(conf, 'warning_threshold', 0), \
                    self.assertLogs('scapy.runtime', level='WARNING') as logs:
                logging.getLogger('scapy.runtime').warning('probe')
                octets = bytes(defragment6(packets)[IPv6].payload)
            return octets, any('Padding with XXXX' in line for line in logs.output)

        # The tail arriving first: defragment6 and the reassembler both read it in order of offset.
        fragments = [whole(8, False, DATA[8:16]), whole(0, True, DATA[:8])]
        reasm, _, _ = feed(True, fragments)
        self.assertEqual([(datagram.index, datagram.payload) for datagram in reasm.datagram], [((1, 2), DATA[:16])])
        self.assertEqual(scapy(list(enumerate(fragments, 1))), (DATA[:16], False))

        rng = random.Random(33061)
        for trial in range(300):
            fragments = shuffled_cut(rng) if trial % 2 else random_fragments(rng, v6=True)
            reasm, _, _ = feed(True, fragments)
            for datagram in reasm.datagram:
                numbered = [(num, fragments[num - 1]) for num in datagram.index]
                with self.subTest(trial=trial, index=datagram.index):
                    if not datagram.completed:
                        if any(not mf for (_, (_, mf, _, _)) in numbered):
                            self.assertTrue(scapy(numbered)[1])
                        continue
                    # NOTE: RFC 8200 lets an exact duplicate be dropped, which defragment6 warns of.
                    kept = [each for (place, each) in enumerate(numbered)
                            if each[1][:3] not in [other[1][:3] for other in numbered[:place]]]
                    self.assertEqual(scapy(kept), (datagram.payload, False))


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class TestEveryEngineReachesTheSites(unittest.TestCase):
    """Pin an IPv4 and an IPv6 site end to end, through :func:`pcapkit.extract` on each engine."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_octets_past_the_tail_and_an_overlap(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        past = [(0, True, DATA[:8]), (16, True, DATA[16:24]), (8, False, DATA[8:16])]
        overlap = [(0, True, DATA[:16]), (8, True, DATA[8:16]), (16, False, DATA[16:24])]
        for engine, pcapng in ENGINES:
            if not has(engine):
                continue
            for v6 in (False, True):
                with self.subTest(engine=engine, pcapng=pcapng, v6=v6), mimic('scapy'):
                    frames = [(START + num, fragment(v6=v6, offset=offset, mf=mf, data=data))
                              for num, (offset, mf, data) in enumerate(past)]
                    self.assertEqual(reassemble(self, engine, frames, v6=v6, pcapng=pcapng),
                                     [((1, 2, 3), Completion.COMPLETE, DATA[:24])])
                    frames = [(START + num, fragment(v6=v6, offset=offset, mf=mf, data=data))
                              for num, (offset, mf, data) in enumerate(overlap)]
                    expected = ([((3,), Completion.PARTIAL, (DATA[16:24],)), ((1, 2), Completion.OVERLAP, (DATA[:16],))]
                                if v6 else [((1, 2, 3), Completion.OVERLAP, (DATA[:16],))])
                    self.assertEqual(reassemble(self, engine, frames, v6=v6, pcapng=pcapng), expected)


if __name__ == '__main__':
    unittest.main()
