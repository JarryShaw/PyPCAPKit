# -*- coding: utf-8 -*-
"""An IP fragment that carries no data. C.f. #3356.

Neither RFC 791 nor RFC 8200 forbids an empty fragment, so unset it joins its datagram,
adding no octet, and one with MF clear ends the datagram at its offset (RFC 791, section
3.2; RFC 8200, section 4.5). ``dpkt``, which reassembles nothing, keeps that, and so
does ``scapy``: ``_defrag_ip_pkt`` takes ``ip.len - (ip.ihl << 2)``, 0, as its length
(``scapy/layers/inet.py``), and ``defragment6`` appends nothing for it
(``scapy/layers/inet6.py``).

Under ``PCAPKIT_MIMIC=wireshark`` it stays out of reassembly, as ``dissect_ip_v4``
(``epan/dissectors/packet-ip.c``) calls ``fragment_add_check`` only when
``ip_len > hlen``, and ``dissect_fraghdr`` (``epan/dissectors/packet-ipv6.c``) only when
``frag_plen``, the Payload Length less the headers up to the Fragment header's end, is
above 0, so an empty tail ends no datagram, and an IPv6 Payload Length of 0 carries
none. tshark 4.6.10 leaves the issue's reproduction unreassembled, and reassembles an
empty middle fragment's datagram from the other three. A fragment here is
``(offset, mf, held, declared)``.

"""
from __future__ import annotations

import random
import unittest
from typing import TYPE_CHECKING

from tests._support import reimport_once_per_class
from tests.foundation.reassembly.test_ip_fragment_cut_short_3288_unit import cut
from tests.foundation.reassembly.test_ip_overlap_gap_scapy_3306_unit import (HAS_SCAPY, feed,
                                                                             released, whole)
from tests.foundation.reassembly.test_ip_overlap_resolution_3227_3275_unit import (DATA, declare,
                                                                                   packet,
                                                                                   wireshark_model)
from tests.foundation.reassembly.test_ip_reassembly_scapy_mimic_3257_unit import (ENGINES, START,
                                                                                  fragment,
                                                                                  reassemble)
from tests.foundation.reassembly.test_ipv4_unfragmented_datagrams_2961_unit import HAS_RUNTIME, has
from tests.foundation.reassembly.test_ipv4_whole_datagram_releases_buffer_3231_unit import (VALUES,
                                                                                            mimic)

if TYPE_CHECKING:
    from typing import Any

#: The issue's reproduction: [0, 8) with MF set, then an empty fragment at 8 with MF clear.
REPRODUCTION = [whole(0, True, DATA[:8]), whole(8, False, b'')]
#: [0, 8), an empty fragment at 8, then [8, 16) and [16, 24), the last with MF clear.
MIDDLE = [whole(0, True, DATA[:8]), whole(8, True, b''), whole(8, True, DATA[8:16]),
          whole(16, False, DATA[16:24])]
#: [0, 24) in three fragments with MF set, then an empty one at 24 with MF clear.
AFTER = [whole(0, True, DATA[:8]), whole(8, True, DATA[8:16]), whole(16, True, DATA[16:24]),
         whole(24, False, b'')]


class TestAnEmptyFragment(unittest.TestCase):
    """Pin where a fragment that carries no data goes under each value."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_the_issues_reproduction(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        for value in VALUES:
            for v6 in (False, True):
                with self.subTest(v6=v6, mimic=value):
                    _, got, warned = feed(v6, REPRODUCTION, value=value)
                    self.assertEqual(warned, [])
                    if value == 'wireshark':
                        # left out, so nothing has fixed the end
                        self.assertEqual(got, [((1,), Completion.PARTIAL, (DATA[:8],))])
                    else:
                        self.assertEqual(got, [((1, 2), Completion.COMPLETE, DATA[:8])])

    def test_an_empty_middle_or_trailing_one(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        for value in VALUES:
            for v6 in (False, True):
                with self.subTest(v6=v6, mimic=value):
                    _, got, _ = feed(v6, MIDDLE, value=value)
                    index = (1, 3, 4) if value == 'wireshark' else (1, 2, 3, 4)
                    self.assertEqual(got, [(index, Completion.COMPLETE, DATA[:24])])
                    _, got, _ = feed(v6, AFTER, value=value)
                    if value == 'wireshark':
                        self.assertEqual(got, [((1, 2, 3), Completion.PARTIAL, (DATA[:24],))])
                    else:
                        self.assertEqual(got, [((1, 2, 3, 4), Completion.COMPLETE, DATA[:24])])

    def test_an_empty_first_one_lends_no_header(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion
        from pcapkit.foundation.reassembly.ipv4.reassembly import IPv4
        from pcapkit.foundation.reassembly.ipv6.reassembly import IPv6

        fragments = [(0, True, b''), (0, True, DATA[:8]), (8, True, DATA[8:16]), (16, False, DATA[16:24])]
        for v6 in (False, True):
            empty, kept = (declare(b'E' * 40, 0), declare(b'K' * 40, 8)) if v6 else (b'E' * 20, b'K' * 20)
            headers = [empty, kept, b'', b'']
            for value in VALUES:
                with self.subTest(v6=v6, mimic=value), mimic(value):
                    reasm = (IPv6 if v6 else IPv4)()
                    for num, (fo, mf, payload) in enumerate(fragments, 1):
                        reasm(packet(v6=v6, num=num, fo=fo, mf=mf, payload=payload, header=headers[num - 1]))
                    datagram, = reasm.datagram
                    self.assertEqual((datagram.completed, datagram.payload), (Completion.COMPLETE, DATA[:24]))
                    if value == 'wireshark':
                        self.assertEqual((datagram.index, datagram.header), ((2, 3, 4), kept))
                    else:
                        self.assertEqual(datagram.index, (1, 2, 3, 4))

    def test_a_zero_payload_length_carries_none(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion
        from pcapkit.foundation.reassembly.ip.data import Packet
        from pcapkit.foundation.reassembly.ipv6.reassembly import IPv6

        tail = cut(v6=True, num=2, fo=8, mf=False, payload=DATA[8:16], declared=8)
        header = tail.header[:4] + bytes(2) + tail.header[6:]
        tail = Packet(tail.bufid, 2, 8, tail.ihl, False, tail.tl, header, tail.payload, tail.timestamp)
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                reasm = IPv6()
                reasm(cut(v6=True, num=1, fo=0, mf=True, payload=DATA[:8], declared=8))
                reasm(tail)
                got = [(d.index, d.completed, d.payload) for d in reasm.datagram]
                if value == 'wireshark':
                    self.assertEqual(got, [((1,), Completion.PARTIAL, (DATA[:8],))])
                else:
                    self.assertEqual(got, [((1, 2), Completion.COMPLETE, DATA[:16])])

    def test_where_the_length_falls(self) -> None:
        from pcapkit.foundation.reassembly.ip.data import Packet
        from pcapkit.foundation.reassembly.ipv4.reassembly import IPv4
        from pcapkit.foundation.reassembly.ipv6.reassembly import IPv6

        base = cut(v6=False, num=1, fo=8, mf=True, payload=b'', declared=0)
        # NOTE: ``(ihl, tl, held)``; a Total Length below the header's is ``_below_header``'s.
        for (ihl, tl, held), empty in {(20, 20, 0): True, (20, 20, 4): True, (24, 24, 0): True,
                                       (20, 21, 1): False, (20, 28, 8): False, (20, 10, 0): False,
                                       (20, 0, 0): True, (20, 0, 1): False}.items():
            with self.subTest(v6=False, ihl=ihl, tl=tl, held=held):
                info = Packet(base.bufid, 1, 8, ihl, True, tl, bytes(ihl), bytearray(held), base.timestamp)
                self.assertIs(IPv4()._carries_no_data(info), empty)  # pylint: disable=protected-access
        extension = b'\x11\x00' + bytes(6)  # an 8-octet extension header, Hdr Ext Len 0
        for (declared, held, ext), empty in {(0, 0, b''): True, (1, 1, b''): False, (8, 8, b''): False,
                                             (0, 4, b''): True, (0, 0, extension): True,
                                             (1, 1, extension): False}.items():
            with self.subTest(v6=True, declared=declared, held=held, extension=bool(ext)):
                info = cut(v6=True, num=1, fo=8, mf=True, payload=bytes(held), declared=declared, extension=ext)
                self.assertIs(IPv6()._carries_no_data(info), empty)  # pylint: disable=protected-access

    def test_a_header_too_short_to_read(self) -> None:
        from pcapkit.foundation.reassembly.ip.data import Packet
        from pcapkit.foundation.reassembly.ipv6.reassembly import IPv6

        whole_ = cut(v6=True, num=1, fo=8, mf=True, payload=b'', declared=0)
        for held, empty in ((0, True), (8, False)):
            with self.subTest(held=held):
                info = Packet(whole_.bufid, 1, 8, 4, True, 4 + held, whole_.header[:4], bytearray(held),
                              whole_.timestamp)
                self.assertIs(IPv6()._carries_no_data(info), empty)  # pylint: disable=protected-access

    def test_leaving_one_out_is_logged(self) -> None:
        with self.assertLogs('pcapkit.foundation.reassembly.ip.reassembly', level='DEBUG') as logs:
            feed(False, REPRODUCTION, value='wireshark')
        self.assertEqual(len(logs.records), 1)
        self.assertIn('leaving frame 2 out, a fragment of buffer', logs.output[0])
        self.assertIn('that carries no data', logs.output[0])

    def test_fragment_add_work_is_fed_what_carries_data(self) -> None:
        # NOTE: seeded; offsets on the 8-octet grid, non-final fragments in whole blocks,
        # and about a quarter of them empty.
        rng = random.Random(3356)
        for trial in range(1000):
            fragments = []  # type: list[tuple[int, bool, bytes, int]]
            for _ in range(rng.randint(1, 6)):
                offset, mf = 8 * rng.randint(0, 6), rng.random() < 0.6
                if not offset:
                    mf = True
                size = 8 * rng.randint(1, 3) if mf else rng.randint(1, 24)
                if rng.random() < 0.25:
                    size = 0
                fragments.append(whole(offset, mf, bytes(rng.randrange(1, 256) for _ in range(size))))
            kept = [(num, (offset, mf, data)) for num, (offset, mf, data, _) in enumerate(fragments, 1) if data]
            expected = wireshark_model([each for _, each in kept])
            if expected is not None:
                expected = (tuple(num for num, _ in kept[:len(expected[0])]), expected[1])
            for v6 in (False, True):
                with self.subTest(trial=trial, v6=v6):
                    reasm, _, _ = feed(v6, fragments, value='wireshark')
                    done = [(d.index, d.payload) for d in reasm._dtgram if d.completed]  # pylint: disable=protected-access
                    self.assertEqual(done[0] if done else None, expected)


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TestScapyItself(unittest.TestCase):
    """Hold the reassembler to Scapy's own ``_defrag_ip_pkt``, on fragments built by Scapy."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_defrag_ip_pkt(self) -> None:
        from collections import defaultdict

        from scapy.layers.inet import IP, BadFragments, _defrag_ip_pkt
        from scapy.packet import Raw

        # NOTE: an empty first fragment by offset is left out, as the Mimic Mode row says.
        for case, fragments in {'the reproduction': REPRODUCTION, 'a middle one': MIDDLE,
                                'a trailing one': AFTER}.items():
            frags, events = defaultdict(list), []  # type: Any, list[tuple[Any, ...]]
            for num, (offset, mf, payload, _) in enumerate(fragments, 1):
                packet_ = IP(bytes(IP(src='192.0.2.1', dst='192.0.2.2', id=7, proto=253, frag=offset // 8,
                                      flags='MF' if mf else 0) / Raw(payload)))
                try:
                    _, datagram = _defrag_ip_pkt(packet_, frags)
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
    """Pin the issue's reproduction and an empty middle fragment end to end, on each engine."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_the_issues_reproduction_and_an_empty_middle_one(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        def frames(v6: bool, fragments: 'list[tuple[int, bool, bytes, int]]') -> 'list[tuple[int, bytes]]':
            return [(START + num, fragment(v6=v6, offset=offset, mf=mf, data=data))
                    for num, (offset, mf, data, _) in enumerate(fragments)]

        for engine, pcapng in ENGINES:
            if not has(engine):
                continue
            for value in VALUES:
                for v6 in (False, True):
                    with self.subTest(engine=engine, pcapng=pcapng, v6=v6, mimic=value), mimic(value):
                        got = reassemble(self, engine, frames(v6, REPRODUCTION), v6=v6, pcapng=pcapng)
                        if value == 'wireshark':
                            self.assertEqual(got, [((1,), Completion.PARTIAL, (DATA[:8],))])
                        else:
                            self.assertEqual(got, [((1, 2), Completion.COMPLETE, DATA[:8])])
                        got = reassemble(self, engine, frames(v6, MIDDLE), v6=v6, pcapng=pcapng)
                        index = (1, 3, 4) if value == 'wireshark' else (1, 2, 3, 4)
                        self.assertEqual(got, [(index, Completion.COMPLETE, DATA[:24])])


if __name__ == '__main__':
    unittest.main()
