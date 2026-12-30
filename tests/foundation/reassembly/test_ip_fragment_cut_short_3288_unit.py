# -*- coding: utf-8 -*-
"""How an IP fragment the capture cut short is reassembled. C.f. #3288.

Unset, the octets the capture holds are merged, and the rest of the length the
fragment's header declares is a hole (RFC 791, section 3.2; RFC 8200, section 4.5),
but a final IPv6 fragment cut short ends its datagram at the cut, as the adapters
take its length from the octets captured (#1567). ``dpkt``, which reassembles nothing,
keeps that, and so does ``scapy`` for IPv6, as ``defragment6`` warns of the hole a cut
leaves (#3316). For IPv4, ``scapy`` follows ``_defrag_ip_pkt``, which lines fragments
up by the lengths declared and joins the octets held, closing over a cut (#3306).

Under ``PCAPKIT_MIMIC=wireshark`` such a fragment stays out of reassembly, as
``dissect_ip_v4`` (``epan/dissectors/packet-ip.c``) and ``ipv6_reassemble_do``
(``epan/dissectors/packet-ipv6.c``) call ``fragment_add_check`` only when
``tvb_bytes_exist`` holds for the length the header declares. The IPv6 adapters derive
``tl`` from the octets captured, so the IPv6 reassembler reads that length from the
Payload Length. A Total Length or Payload Length of 0 declares nothing, so no cut
shows there. :func:`wireshark_model` is ``fragment_add_work``'s transcription, fed the
fragments ``tvb_bytes_exist`` lets through.

"""
from __future__ import annotations

import os
import random
import struct
import tempfile
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import VALUES, close_extractor, mimic, reimport_once_per_class
from tests.foundation.reassembly.test_ip_overlap_resolution_3227_3275_unit import (DATA, declare,
                                                                                   packet, summary,
                                                                                   wireshark_model)
from tests.foundation.reassembly.test_ip_reassembly_scapy_mimic_3257_unit import (ENGINES, START,
                                                                                  fragment)
from tests.foundation.reassembly.test_ipv4_unfragmented_datagrams_2961_unit import HAS_RUNTIME, has

if TYPE_CHECKING:
    from typing import Any, Optional

#: Fragments as ``(offset, mf, payload, declared)``: [0, 16) cut after 10 octets, then
#: [16, 24) with MF clear.
FIRST_CUT = [(0, True, DATA[:10], 16), (16, False, DATA[16:24], 8)]
#: [0, 16), then [16, 24) with MF clear cut after 4 octets.
LAST_CUT = [(0, True, DATA[:16], 16), (16, False, DATA[16:20], 8)]
#: :data:`FIRST_CUT`, then a whole copy of its first fragment.
WHOLE_COPY = [*FIRST_CUT, (0, True, DATA[:16], 16)]


def cut(*, v6: bool, num: int, fo: int, mf: bool, payload: bytes, declared: int,
        extension: bytes = b'') -> 'Any':
    """A fragment whose header declares ``declared`` octets, as the adapters hand it over.

    An IPv4 one declares them in ``tl``; an IPv6 one in the Payload Length, ``tl``
    counting the octets captured, after the unfragmentable ``extension`` headers.

    """
    from pcapkit.foundation.reassembly.ip.data import Packet

    whole = packet(v6=v6, num=num, fo=fo, mf=mf, payload=payload)
    if v6:
        header = declare(whole.header + extension, declared)
        return Packet(whole.bufid, num, fo, len(header), mf, len(header) + len(payload), header,
                      bytearray(payload), whole.timestamp)
    return Packet(whole.bufid, num, fo, whole.ihl, mf, whole.ihl + declared, whole.header,
                  bytearray(payload), whole.timestamp)


def feed(v6: bool, fragments: 'list[tuple[int, bool, bytes, int]]') -> 'Any':
    """An IPv4 or IPv6 reassembler fed ``(offset, mf, payload, declared)`` fragments."""
    from pcapkit.foundation.reassembly.ipv4.reassembly import IPv4
    from pcapkit.foundation.reassembly.ipv6.reassembly import IPv6

    reasm = (IPv6 if v6 else IPv4)()
    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        for num, (fo, mf, payload, declared) in enumerate(fragments, 1):
            reasm(cut(v6=v6, num=num, fo=fo, mf=mf, payload=payload, declared=declared))
    return reasm


def capture(records: 'list[tuple[bytes, Optional[int]]]', *, pcapng: bool) -> bytes:
    """A capture of ``(frame, kept)`` records, a frame cut after ``kept`` octets unless :obj:`None`.

    The record keeps the frame's original length, as a snapshot length leaves it.

    """
    def block(kind: int, body: bytes) -> bytes:
        body += b'\x00' * (-len(body) % 4)
        return struct.pack('<II', kind, 12 + len(body)) + body + struct.pack('<I', 12 + len(body))

    if pcapng:
        out = [block(0x0A0D0D0A, struct.pack('<IHHq', 0x1A2B3C4D, 1, 0, -1)),
               block(0x00000001, struct.pack('<HHI', 1, 0, 0xFFFF))]
    else:
        out = [struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 0xFFFF, 1)]
    for num, (frame, kept) in enumerate(records):
        held = frame[:kept]
        if pcapng:
            ticks = (START + num) * 10 ** 6
            out.append(block(0x00000006, struct.pack('<IIIII', 0, ticks >> 32, ticks & 0xFFFFFFFF,
                                                     len(held), len(frame)) + held))
        else:
            out.append(struct.pack('<IIII', START + num, 0, len(held), len(frame)) + held)
    return b''.join(out)


class TestACutFragment(unittest.TestCase):
    """Pin where a fragment the capture cut short goes, and how a cut is seen."""

    def test_a_cut_fragment_stays_out_under_wireshark(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        for value in VALUES:
            for v6 in (False, True):
                with self.subTest(v6=v6, mimic=value), mimic(value):
                    got = summary(feed(v6, FIRST_CUT))
                    if value == 'wireshark':
                        self.assertEqual(got, [((2,), Completion.PARTIAL, (DATA[16:24],))])
                    elif value == 'scapy' and not v6:
                        self.assertEqual(got, [((1, 2), Completion.COMPLETE, DATA[:10] + DATA[16:24])])
                    else:
                        # the octets it holds are merged, its partial last block a hole
                        self.assertEqual(got, [((1, 2), Completion.PARTIAL, (DATA[:8], DATA[16:24]))])

    def test_a_cut_final_fragment(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        for value in VALUES:
            for v6 in (False, True):
                with self.subTest(v6=v6, mimic=value), mimic(value):
                    got = summary(feed(v6, LAST_CUT))
                    if value == 'wireshark':
                        # left out, so nothing has fixed the end
                        self.assertEqual(got, [((1,), Completion.PARTIAL, (DATA[:16],))])
                    elif v6 or value == 'scapy':
                        # NOTE: an IPv6 fragment's length comes from the octets captured, so the
                        # cut ends the datagram, as the Mimic Mode row says (#1567); under
                        # ``scapy``, ``_defrag_ip_pkt`` joins an IPv4 one's octets held.
                        self.assertEqual(got, [((1, 2), Completion.COMPLETE, DATA[:20])])
                    else:
                        self.assertEqual(got, [((1, 2), Completion.PARTIAL, (DATA[:16],))])

    def test_a_whole_copy_completes_it(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        for value in VALUES:
            for v6 in (False, True):
                with self.subTest(v6=v6, mimic=value), mimic(value):
                    got = summary(feed(v6, WHOLE_COPY))
                    if value == 'wireshark':
                        self.assertEqual(got, [((2, 3), Completion.COMPLETE, DATA[:24])])
                    elif value == 'scapy' and not v6:
                        # completed at frame 2, so the copy opens a buffer of its own
                        self.assertEqual(got, [((3,), Completion.PARTIAL, (DATA[:16],)),
                                               ((1, 2), Completion.COMPLETE, DATA[:10] + DATA[16:24])])
                    elif v6:
                        # the copy is longer than the cut fragment, so no exact duplicate of it
                        self.assertEqual(got, [((1, 2, 3), Completion.OVERLAP, (DATA[:8], DATA[16:24]))])
                    else:
                        self.assertEqual(got, [((1, 2, 3), Completion.COMPLETE, DATA[:24])])

    def test_one_octet_short_is_a_cut(self) -> None:
        from pcapkit.foundation.reassembly.ipv4.reassembly import IPv4
        from pcapkit.foundation.reassembly.ipv6.reassembly import IPv6
        from pcapkit.foundation.reassembly.mimic import _cut_short

        for v6 in (False, True):
            reasm = (IPv6 if v6 else IPv4)()
            for held, short in ((15, True), (16, False), (17, False)):
                with self.subTest(v6=v6, held=held):
                    # NOTE: 17 holds an octet past the declared length, a trailer, not a cut.
                    info = cut(v6=v6, num=1, fo=0, mf=True, payload=bytes(held), declared=16)
                    self.assertIs(_cut_short(reasm, info), short)

    def test_a_zero_length_declares_nothing(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion
        from pcapkit.foundation.reassembly.ip.data import Packet
        from pcapkit.foundation.reassembly.ipv4.reassembly import IPv4
        from pcapkit.foundation.reassembly.ipv6.reassembly import IPv6
        from pcapkit.foundation.reassembly.mimic import _cut_short

        for v6 in (False, True):
            first = cut(v6=v6, num=1, fo=0, mf=True, payload=DATA[:16], declared=16)
            if v6:
                header = first.header[:4] + bytes(2) + first.header[6:]
                first = Packet(first.bufid, 1, 0, first.ihl, True, first.tl, header, first.payload, first.timestamp)
            else:
                first = Packet(first.bufid, 1, 0, first.ihl, True, 0, first.header, first.payload, first.timestamp)
            with self.subTest(v6=v6), mimic('wireshark'):
                reasm = (IPv6 if v6 else IPv4)()
                self.assertFalse(_cut_short(reasm, first))
                reasm(first)
                reasm(cut(v6=v6, num=2, fo=16, mf=False, payload=DATA[16:24], declared=8))
                if v6:
                    # NOTE: ``frag_plen`` is then below 0, so the fragment carries no data (#3356).
                    self.assertEqual(summary(reasm), [((2,), Completion.PARTIAL, (DATA[16:24],))])
                else:
                    self.assertEqual(summary(reasm), [((1, 2), Completion.COMPLETE, DATA[:24])])

    def test_the_payload_length_counts_the_unfragmentable_part(self) -> None:
        from pcapkit.foundation.reassembly.ipv6.reassembly import IPv6
        from pcapkit.foundation.reassembly.mimic import _cut_short

        reasm = IPv6()
        extension = b'\x11\x00' + bytes(6)  # an 8-octet extension header, Hdr Ext Len 0
        for held, short in ((15, True), (16, False)):
            with self.subTest(held=held):
                info = cut(v6=True, num=1, fo=0, mf=True, payload=bytes(held), declared=16, extension=extension)
                self.assertEqual(int.from_bytes(info.header[4:6], 'big'), 8 + 8 + 16)
                self.assertIs(_cut_short(reasm, info), short)

    def test_a_header_too_short_to_read(self) -> None:
        from pcapkit.foundation.reassembly.ip.data import Packet
        from pcapkit.foundation.reassembly.ipv6.reassembly import IPv6
        from pcapkit.foundation.reassembly.mimic import _cut_short

        whole = cut(v6=True, num=1, fo=0, mf=True, payload=b'', declared=16)
        info = Packet(whole.bufid, 1, 0, 4, True, 4, whole.header[:4], bytearray(), whole.timestamp)
        self.assertFalse(_cut_short(IPv6(), info))

    def test_fragment_add_work_is_fed_what_tvb_bytes_exist_lets_through(self) -> None:
        # NOTE: seeded; offsets on the 8-octet grid, non-final fragments in whole blocks,
        # and about a third of the fragments cut somewhere short of their length.
        rng = random.Random(3288)
        for trial in range(1000):
            fragments = []  # type: list[tuple[int, bool, bytes, int]]
            for _ in range(rng.randint(1, 6)):
                offset, mf = 8 * rng.randint(0, 6), rng.random() < 0.6
                if not offset:
                    mf = True
                size = 8 * rng.randint(1, 3) if mf else rng.randint(1, 24)
                data = bytes(rng.randrange(1, 256) for _ in range(size))
                held = rng.randrange(size) if rng.random() < 0.3 else size
                fragments.append((offset, mf, data[:held], size))
            kept = [(num, (offset, mf, data)) for num, (offset, mf, data, size) in enumerate(fragments, 1)
                    if len(data) == size]
            expected = wireshark_model([each for _, each in kept])
            if expected is not None:
                expected = (tuple(num for num, _ in kept[:len(expected[0])]), expected[1])
            for v6 in (False, True):
                with self.subTest(trial=trial, v6=v6), mimic('wireshark'):
                    reasm = feed(v6, fragments)
                    done = [(d.index, d.payload) for d in reasm._dtgram if d.completed]  # pylint: disable=protected-access
                    self.assertEqual(done[0] if done else None, expected)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class TestEveryEngineReachesTheSite(unittest.TestCase):
    """Pin a snapshot-length cut end to end, through :func:`pcapkit.extract` on each engine."""

    def setUp(self) -> None:
        # Extracting resolves the descriptors in Extractor.__reassembly__ in place; a private
        # import, put back on restore, keeps the shared ones lazy.
        reimport_once_per_class(self, restore=True)

    def reassemble(self, engine: str, records: 'list[tuple[bytes, Optional[int]]]', *, v6: bool,
                   pcapng: bool) -> 'list[tuple[tuple[int, ...], Any, Any]]':
        """Each datagram ``engine`` reassembles out of ``records``, summarised."""
        from pcapkit import extract

        name = 'ipv6' if v6 else 'ipv4'
        with tempfile.TemporaryDirectory() as tmp, warnings.catch_warnings():
            path = os.path.join(tmp, f'{name}.pcapng' if pcapng else f'{name}.pcap')
            with open(path, 'wb') as file:
                file.write(capture(records, pcapng=pcapng))
            warnings.simplefilter('ignore')
            extractor = extract(fin=path, engine=engine, reassembly=[name])
            try:
                if extractor._exnam != engine:  # pylint: disable=protected-access
                    self.skipTest(f'{engine} did not run')
                return [(datagram.index, datagram.completed, datagram.payload)
                        for datagram in getattr(extractor.reassembly, name)]
            finally:
                close_extractor(extractor)

    def test_a_cut_fragment_and_its_whole_copy(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        for engine, pcapng in ENGINES:
            if not has(engine):
                continue
            for value in VALUES:
                for v6 in (False, True):
                    # NOTE: Ethernet, then the IPv4 header or the IPv6 and Fragment headers.
                    above = 14 + (48 if v6 else 20)
                    records = [(fragment(v6=v6, offset=0, mf=True, data=DATA[:16]), above + 10),
                               (fragment(v6=v6, offset=16, mf=False, data=DATA[16:24]), None),
                               (fragment(v6=v6, offset=0, mf=True, data=DATA[:16]), None)]
                    with self.subTest(engine=engine, pcapng=pcapng, v6=v6, mimic=value), mimic(value):
                        got = self.reassemble(engine, records[:2], v6=v6, pcapng=pcapng)
                        if value == 'wireshark':
                            self.assertEqual(got, [((2,), Completion.PARTIAL, (DATA[16:24],))])
                        elif value == 'scapy' and not v6:
                            self.assertEqual(got, [((1, 2), Completion.COMPLETE, DATA[:10] + DATA[16:24])])
                        else:
                            self.assertEqual(got, [((1, 2), Completion.PARTIAL, (DATA[:8], DATA[16:24]))])
                        got = self.reassemble(engine, records, v6=v6, pcapng=pcapng)
                        if value == 'wireshark':
                            self.assertEqual(got, [((2, 3), Completion.COMPLETE, DATA[:24])])
                        elif value == 'scapy' and not v6:
                            self.assertEqual(got, [((3,), Completion.PARTIAL, (DATA[:16],)),
                                                   ((1, 2), Completion.COMPLETE, DATA[:10] + DATA[16:24])])
                        elif v6:
                            self.assertEqual(got, [((1, 2, 3), Completion.OVERLAP, (DATA[:8], DATA[16:24]))])
                        else:
                            self.assertEqual(got, [((1, 2, 3), Completion.COMPLETE, DATA[:24])])


if __name__ == '__main__':
    unittest.main()
