# -*- coding: utf-8 -*-
"""How IP fragments that overlap, or do not fit a datagram's end, resolve. C.f. #3227, #3275.

Unset, an IPv4 fragment overwrites the octets it overlaps (RFC 791, section 3.2), and
an IPv6 one abandons its datagram as OVERLAP (RFC 8200, section 4.5). A fragment after
which the datagram would end before octets received for it abandons an IPv6 datagram
too, as fragments that do not fit, while an IPv4 one keeps RFC 791's total data length
and warns of the octets past it (#3275). ``dpkt``, which reassembles nothing, keeps
those rules. ``scapy`` follows Scapy's ``_defrag_ip_pkt`` for IPv4, keeping RFC 8200's
for an IPv6 overlap, as ``defragment6`` warns of one (#3306, #3316).

Under ``PCAPKIT_MIMIC=wireshark`` both versions resolve as ``fragment_add_work`` in
Wireshark's ``epan/reassemble.c`` does (#3227): no datagram is abandoned, the first
fragment with MF clear fixes the total data length, and each octet comes from the
fragment with the lowest offset, the earliest-arrived among equal ones.
:func:`wireshark_model` transcribes that function, and the reassembler is held to it.

"""
from __future__ import annotations

import bisect
import random
import unittest
import warnings
from ipaddress import ip_address
from typing import TYPE_CHECKING

from tests._support import reimport_once_per_class
from tests.foundation.reassembly.test_ip_reassembly_scapy_mimic_3257_unit import (ENGINES, START,
                                                                                  fragment,
                                                                                  reassemble)
from tests.foundation.reassembly.test_ipv4_unfragmented_datagrams_2961_unit import HAS_RUNTIME, has
from tests.foundation.reassembly.test_ipv4_whole_datagram_releases_buffer_3231_unit import (VALUES,
                                                                                            mimic)

if TYPE_CHECKING:
    from typing import Any, Optional

#: Datagram octets, with no zero octet in them, so a hole shows.
DATA = bytes(range(1, 65))
#: The fragments of #3275's probe: [32, 48) with MF clear, then [8, 16) with MF clear,
#: then [0, 8).
PROBE = [(32, False, DATA[32:48]), (8, False, DATA[8:16]), (0, True, DATA[:8])]


def declare(header: bytes, length: int) -> bytes:
    """An IPv6 ``header`` whose Payload Length declares ``length`` octets of fragment data.

    It counts the unfragmentable part's extension headers, the 8-octet Fragment header
    and the data (RFC 8200, sections 3 and 4.5), as ``PCAPKIT_MIMIC=wireshark`` reads it
    to see a fragment the capture cut short (#3288).

    """
    return header[:4] + (len(header) - 40 + 8 + length).to_bytes(2, 'big') + header[6:]


def packet(*, v6: bool, num: int, fo: int, mf: bool, payload: bytes, header: bytes = b'') -> 'Any':
    """A fragment of the one BUFID every case shares, whole unless an IPv6 ``header`` declares more."""
    from pcapkit.const.reg.transtype import TransType
    from pcapkit.foundation.reassembly.ip.data import Packet

    if v6:
        src, dst, ihl = ip_address('2001:db8::1'), ip_address('2001:db8::2'), 40
    else:
        src, dst, ihl = ip_address('192.0.2.1'), ip_address('192.0.2.2'), 20
    header = header or (declare(b'H' * ihl, len(payload)) if v6 else b'H' * ihl)
    return Packet((src, dst, 7, TransType.UDP), num, fo, len(header), mf,
                  len(header) + len(payload), header, bytearray(payload), 1000.0)


def feed(v6: bool, fragments: 'list[tuple[int, bool, bytes]]', *,
         headers: 'Optional[list[bytes]]' = None) -> 'tuple[Any, list[str]]':
    """An IPv4 or IPv6 reassembler fed ``(offset, mf, payload)`` fragments, and what it warned."""
    from pcapkit.foundation.reassembly.ipv4.reassembly import IPv4
    from pcapkit.foundation.reassembly.ipv6.reassembly import IPv6
    from pcapkit.utilities.warnings import ProtocolWarning

    reasm = (IPv6 if v6 else IPv4)()
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        for num, (fo, mf, payload) in enumerate(fragments, 1):
            header = headers[num - 1] if headers else b''
            reasm(packet(v6=v6, num=num, fo=fo, mf=mf, payload=payload, header=header))
    return reasm, [str(warning.message) for warning in caught if issubclass(warning.category, ProtocolWarning)]


def summary(reasm: 'Any') -> 'list[tuple[tuple[int, ...], Any, Any]]':
    """Each datagram ``reasm`` reports, as its index, completion and payload."""
    return [(datagram.index, datagram.completed, datagram.payload) for datagram in reasm.datagram]


def wireshark_model(fragments: 'list[tuple[int, bool, bytes]]') -> 'Optional[tuple[tuple[int, ...], bytes]]':
    """The first datagram ``fragment_add_work`` (``epan/reassemble.c``) completes, if any.

    Fragments are kept sorted by offset, a new one after those of an equal offset
    (``LINK_FRAG``). The first with MF clear sets ``datalen``. The datagram completes
    once the fragments run without a gap from offset zero to ``datalen``, and is then
    copied in that order, each fragment only past the octets copied before it and
    never past ``datalen``.

    """
    held, datalen = [], None  # type: list[tuple[int, bytes]], Optional[int]
    for num, (offset, mf, payload) in enumerate(fragments, 1):
        held.insert(bisect.bisect_right([each[0] for each in held], offset), (offset, payload))
        if not mf and datalen is None:
            datalen = offset + len(payload)
        if datalen is None:
            continue
        contiguous = 0
        for (first, data) in held:
            if first > contiguous:
                break
            contiguous = max(contiguous, first + len(data))
        if contiguous < datalen:
            continue
        octets, dfpos = bytearray(datalen), 0
        for (first, data) in held:
            stop = min(first + len(data), datalen)
            if stop > dfpos:
                octets[dfpos:stop] = data[dfpos - first:stop - first]
                dfpos = stop
        return tuple(range(1, num + 1)), bytes(octets)
    return None


class TestADatagramsEnd(unittest.TestCase):
    """Pin a fragment after which the datagram would end before octets received for it (#3275)."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_the_issues_probe(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        waiting = [((1, 2, 3), Completion.PARTIAL, (DATA[:16], DATA[32:48]))]
        for value in VALUES:
            with self.subTest(v6=False, mimic=value), mimic(value):
                reasm, warned = feed(False, PROBE)
                if value == 'wireshark':
                    # NOTE: the first tail fixes the end at 48, so frame 2 drops nothing.
                    self.assertEqual((summary(reasm), warned), (waiting, []))
                    continue
                if value == 'scapy':
                    # ``_defrag_ip_pkt`` finds a gap below each tail, so each drops its buffer
                    self.assertEqual((summary(reasm), warned),
                                     ([((3,), Completion.PARTIAL, (DATA[:8],)), ((1,), Completion.OVERLAP, ()),
                                       ((2,), Completion.OVERLAP, ())], []))
                    continue
                # RFC 791's result stays, and frame 1's octets are reported as it leaves them out
                self.assertEqual(summary(reasm), [((1, 2, 3), Completion.COMPLETE, DATA[:16])])
                self.assertEqual(warned, ['IPv4: datagram 7 from 192.0.2.1 to 192.0.2.2 ends at octet 16, '
                                          'dropping octets 32-47 received for it (frame 2)'])
            with self.subTest(v6=True, mimic=value), mimic(value):
                reasm, warned = feed(True, PROBE)
                # NOTE: under ``scapy`` the end stays at the furthest octet, 48, so the hole waits.
                if value in ('wireshark', 'scapy'):
                    self.assertEqual((summary(reasm), warned), (waiting, []))
                    continue
                # abandoned on frame 2, whose octets are not kept; frame 3 opens a buffer of its own
                self.assertEqual(summary(reasm), [((3,), Completion.PARTIAL, (DATA[:8],)),
                                                  ((1, 2), Completion.OVERLAP, (DATA[32:48],))])
                self.assertEqual(warned, [])

    def test_a_fragment_past_an_end_already_fixed(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        fragments = [(8, False, DATA[8:16]), (16, True, DATA[16:24]), (0, True, DATA[:8])]
        message = ('IPv{}: datagram 7 from {} to {} ends at octet 16, dropping octets 16-23 '
                   'received for it (frame 2)')
        for value in VALUES:
            for v6 in (False, True):
                with self.subTest(v6=v6, mimic=value), mimic(value):
                    reasm, warned = feed(v6, fragments)
                    if value == 'scapy':
                        # the IPv4 tail has a gap below it; an IPv6 datagram ends at octet 24
                        self.assertEqual(warned, [])
                        self.assertEqual(summary(reasm), [((1, 2, 3), Completion.COMPLETE, DATA[:24])] if v6 else
                                         [((2, 3), Completion.PARTIAL, (DATA[:8], DATA[16:24])),
                                          ((1,), Completion.OVERLAP, ())])
                        continue
                    if v6 and value != 'wireshark':
                        self.assertEqual(summary(reasm), [((3,), Completion.PARTIAL, (DATA[:8],)),
                                                          ((1, 2), Completion.OVERLAP, (DATA[8:16],))])
                        self.assertEqual(warned, [])
                        continue
                    self.assertEqual(summary(reasm), [((1, 2, 3), Completion.COMPLETE, DATA[:16])])
                    hosts = ('2001:db8::1', '2001:db8::2') if v6 else ('192.0.2.1', '192.0.2.2')
                    self.assertEqual(warned, [message.format(6 if v6 else 4, *hosts)])

    def test_a_later_tail_moves_the_end_unless_mimicking_wireshark(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        # NOTE: nothing lies past 24, so RFC 791 and RFC 8200 drop nothing here.
        fragments = [(8, False, DATA[8:16]), (16, False, DATA[16:24]), (0, True, DATA[:8])]
        for value in VALUES:
            for v6 in (False, True):
                with self.subTest(v6=v6, mimic=value), mimic(value):
                    reasm, warned = feed(v6, fragments)
                    if value == 'scapy' and not v6:
                        # ``_defrag_ip_pkt`` finds a gap below each tail, so each drops its buffer
                        self.assertEqual((summary(reasm), warned),
                                         ([((3,), Completion.PARTIAL, (DATA[:8],)), ((1,), Completion.OVERLAP, ()),
                                           ((2,), Completion.OVERLAP, ())], []))
                        continue
                    if value != 'wireshark':
                        self.assertEqual((summary(reasm), warned),
                                         ([((1, 2, 3), Completion.COMPLETE, DATA[:24])], []))
                        continue
                    # ``fragment_add_work`` keeps the first tail's ``datalen``, so frame 2 runs past it
                    self.assertEqual(summary(reasm), [((1, 2, 3), Completion.COMPLETE, DATA[:16])])
                    self.assertEqual(len(warned), 1)
                    self.assertIn('ends at octet 16, dropping octets 16-23 received for it (frame 2)', warned[0])

    def test_the_issues_probe_completes_whole_under_wireshark(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        fragments = [*PROBE, (16, True, DATA[16:32])]
        for v6 in (False, True):
            with self.subTest(v6=v6), mimic('wireshark'):
                reasm, warned = feed(v6, fragments)
                self.assertEqual((summary(reasm), warned),
                                 ([((1, 2, 3, 4), Completion.COMPLETE, DATA[:48])], []))

    def test_an_abandonment_is_logged(self) -> None:
        with self.assertLogs('pcapkit.foundation.reassembly.ip.reassembly', level='DEBUG') as logs:
            feed(True, PROBE[:2])
        self.assertEqual(len(logs.records), 1)
        self.assertIn('on frame 2, which ends it at octet 16, before octets 32-47', logs.output[0])


class TestOverlappingFragments(unittest.TestCase):
    """Pin which copy of an overlapped octet a datagram keeps, under each value (#3227)."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_which_copy_wins(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        a, b, x, y, z = b'A' * 16, b'B' * 16, b'X' * 8, b'Y' * 16, b'ZZZZ'
        cases = {
            # case: (fragments, RFC 791's payload, fragment_add_work's payload, conflict)
            'equal offsets': ([(0, True, a[:8]), (0, True, b[:8]), (8, False, z)],
                              b[:8] + z, a[:8] + z, ((0, 7),)),
            'a longer copy after': ([(0, True, a[:8]), (0, True, b), (16, False, z)],
                                    b + z, a[:8] + b[8:] + z, ((0, 7),)),
            'a lower offset first': ([(0, True, y), (8, True, x), (16, False, z)],
                                     y[:8] + x + z, y + z, ((8, 15),)),
            'a lower offset later': ([(8, True, x), (0, True, y), (16, False, z)],
                                     y + z, y + z, ((8, 15),)),
        }
        for case, (fragments, latest, lowest, conflict) in cases.items():
            for value in VALUES:
                for v6 in (False, True):
                    with self.subTest(case=case, v6=v6, mimic=value), mimic(value):
                        reasm, warned = feed(v6, fragments)
                        self.assertEqual(warned, [])
                        datagrams = reasm.datagram
                        if value == 'scapy' and not v6:
                            # ``_defrag_ip_pkt`` drops the buffer at frame 3, which is not merged
                            datagram, = datagrams
                            self.assertEqual((datagram.index, datagram.completed, datagram.payload),
                                             ((1, 2, 3), Completion.OVERLAP, (latest[:-len(z)],)))
                            self.assertEqual(datagram.conflict, conflict)
                            continue
                        if v6 and value != 'wireshark':
                            # RFC 8200 abandons the datagram on frame 2, which overlaps frame 1
                            self.assertEqual([(d.index, d.completed) for d in datagrams],
                                             [((3,), Completion.PARTIAL), ((1, 2), Completion.OVERLAP)])
                            continue
                        datagram, = datagrams
                        self.assertEqual((datagram.index, datagram.completed), ((1, 2, 3), Completion.COMPLETE))
                        self.assertEqual(datagram.payload, lowest if value == 'wireshark' else latest)
                        self.assertEqual(datagram.conflict, conflict)

    def test_the_first_offset_zero_header_stays_under_wireshark(self) -> None:
        for v6 in (False, True):
            kept, other = (declare(b'K' * 40, 8), declare(b'D' * 40, 8)) if v6 else (b'K' * 20, b'D' * 20)
            for value in (None, 'wireshark'):
                if v6 and value is None:
                    continue
                with self.subTest(v6=v6, mimic=value), mimic(value):
                    reasm, _ = feed(v6, [(0, True, DATA[:8]), (0, True, DATA[:8]), (8, False, DATA[8:12])],
                                    headers=[kept, other, b''])
                    datagram, = reasm.datagram
                    self.assertEqual(datagram.header, kept if value == 'wireshark' else other)

    def test_fragment_add_work_is_followed_exactly(self) -> None:
        # NOTE: seeded; offsets on the 8-octet grid, non-final fragments in whole blocks.
        rng = random.Random(3227)
        for trial in range(1000):
            fragments = []
            for _ in range(rng.randint(1, 6)):
                offset, mf = 8 * rng.randint(0, 6), rng.random() < 0.6
                if not offset:
                    mf = True
                size = 8 * rng.randint(1, 3) if mf else rng.randint(0, 24)
                fragments.append((offset, mf, bytes(rng.randrange(1, 256) for _ in range(size))))
            # NOTE: ``fragment_add_work`` never sees an empty fragment, which
            # ``dissect_ip_v4`` and ``dissect_fraghdr`` leave out (#3356).
            kept = [(num, each) for num, each in enumerate(fragments, 1) if each[2]]
            expected = wireshark_model([each for _, each in kept])
            if expected is not None:
                expected = (tuple(num for num, _ in kept[:len(expected[0])]), expected[1])
            for v6 in (False, True):
                with self.subTest(trial=trial, v6=v6), mimic('wireshark'):
                    reasm, _ = feed(v6, fragments)
                    done = [(d.index, d.payload) for d in reasm._dtgram if d.completed]  # pylint: disable=protected-access
                    self.assertEqual(done[0] if done else None, expected)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class TestEveryEngineReachesTheSites(unittest.TestCase):
    """Pin both sites end to end, through :func:`pcapkit.extract` on each engine with an IP adapter."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_overlapping_copies_and_the_issues_probe(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        def frames(v6: bool, fragments: 'list[tuple[int, bool, bytes]]') -> 'list[tuple[int, bytes]]':
            return [(START + num, fragment(v6=v6, offset=offset, mf=mf, data=data))
                    for num, (offset, mf, data) in enumerate(fragments)]

        copies = [(0, True, b'A' * 8), (0, True, b'B' * 8), (8, False, b'ZZZZ')]
        for engine, pcapng in ENGINES:
            if not has(engine):
                continue
            for value in VALUES:
                for v6 in (False, True):
                    with self.subTest(engine=engine, pcapng=pcapng, v6=v6, mimic=value), mimic(value):
                        got = reassemble(self, engine, frames(v6, copies), v6=v6, pcapng=pcapng)
                        if value == 'wireshark':
                            self.assertEqual(got, [((1, 2, 3), Completion.COMPLETE, b'A' * 8 + b'ZZZZ')])
                        elif value == 'scapy' and not v6:
                            self.assertEqual(got, [((1, 2, 3), Completion.OVERLAP, (b'B' * 8,))])
                        elif v6:
                            self.assertEqual(got, [((3,), Completion.PARTIAL, (b'ZZZZ',)),
                                                   ((1, 2), Completion.OVERLAP, (b'A' * 8,))])
                        else:
                            self.assertEqual(got, [((1, 2, 3), Completion.COMPLETE, b'B' * 8 + b'ZZZZ')])
                        got = reassemble(self, engine, frames(v6, PROBE), v6=v6, pcapng=pcapng)
                        if value == 'wireshark' or value == 'scapy' and v6:
                            self.assertEqual(got, [((1, 2, 3), Completion.PARTIAL, (DATA[:16], DATA[32:48]))])
                        elif value == 'scapy':
                            self.assertEqual(got, [((3,), Completion.PARTIAL, (DATA[:8],)),
                                                   ((1,), Completion.OVERLAP, ()), ((2,), Completion.OVERLAP, ())])
                        elif v6:
                            self.assertEqual(got, [((3,), Completion.PARTIAL, (DATA[:8],)),
                                                   ((1, 2), Completion.OVERLAP, (DATA[32:48],))])
                        else:
                            self.assertEqual(got, [((1, 2, 3), Completion.COMPLETE, DATA[:16])])


if __name__ == '__main__':
    unittest.main()
