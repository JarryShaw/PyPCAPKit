# -*- coding: utf-8 -*-
"""IP reassembly under ``PCAPKIT_MIMIC=scapy``, end to end. C.f. #3257.

Scapy abandons no fragment buffer by time: ``_defrag_ip_pkt``
(``scapy/layers/inet.py``), which ``IPSession`` (``scapy/sessions.py``) runs, and
``defragment6`` (``scapy/layers/inet6.py``) read no clock. ``defragment6`` groups
fragments by Identification and never reads M, so an IPv6 atomic fragment joins the
buffer its BUFID names, where RFC 6946 section 4 has it reassembled in isolation.
Joined, it ends the datagram no sooner than the furthest octet received, so one
merged past it completes the datagram with it (#3306).

Unset, and under ``dpkt``, which reassembles nothing, a buffer is abandoned 60 seconds
after its first-arriving fragment (RFC 1122, section 3.3.2; RFC 8200, section 4.5),
and an atomic fragment stands alone. ``wireshark`` abandons none and ignores an atomic
fragment (#3224). Each case writes its own capture and reads it with
:func:`pcapkit.extract`, on every engine with an IP adapter installed.

"""
from __future__ import annotations

import os
import tempfile
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import VALUES, close_extractor, mimic, reimport_once_per_class
from tests.foundation import _roundtrip as wire
from tests.foundation.reassembly.test_ipv4_unfragmented_datagrams_2961_unit import HAS_RUNTIME, has

if TYPE_CHECKING:
    from typing import Any

#: The values whose engine abandons no buffer by time.
UNTIMED = ('wireshark', 'scapy')
#: Each engine with an IP adapter, and whether it reads the capture as PCAP-NG.
ENGINES = (('default', False), ('default', True), ('dpkt', False), ('scapy', False))
#: A UDP datagram of 32 octets, which the fragments below cut at :data:`CUT`.
DATAGRAM = wire.udp(bytes(range(24)))
#: Where a datagram is cut into two fragments, in octets.
CUT = 16
#: The Identification every buffered fragment carries.
IDENT = 9
#: The capture clock, in seconds, at the first frame.
START = 1000


def fragment(*, v6: bool, offset: int, mf: bool, data: bytes, ident: int = IDENT) -> bytes:
    """An Ethernet frame of an IPv4 or IPv6 fragment carrying ``data`` at ``offset``."""
    if v6:
        return wire.ethernet(wire.ipv6_fragment(data, ident=ident, offset=offset, mf=mf), 0x86DD)
    return wire.ethernet(wire.ipv4(data, ident=ident, offset=offset, mf=mf), 0x0800)


def reassemble(test: unittest.TestCase, engine: str, frames: 'list[tuple[int, bytes]]', *, v6: bool,
               pcapng: bool) -> 'list[tuple[tuple[int, ...], Any, Any]]':
    """Each datagram ``engine`` reassembles out of ``(seconds, frame)`` records, summarised."""
    from pcapkit import extract

    name = 'ipv6' if v6 else 'ipv4'
    records = [(seconds, 0, octets) for seconds, octets in frames]
    with tempfile.TemporaryDirectory() as tmp, warnings.catch_warnings():
        path = os.path.join(tmp, f'{name}.pcapng' if pcapng else f'{name}.pcap')
        with open(path, 'wb') as file:
            file.write(wire.pcapng(records) if pcapng else wire.pcap(records))
        warnings.simplefilter('ignore')
        extractor = extract(fin=path, engine=engine, reassembly=[name])
        try:
            if extractor._exnam != engine:  # pylint: disable=protected-access
                test.skipTest(f'{engine} did not run')
            return [(datagram.index, datagram.completed, datagram.payload)
                    for datagram in getattr(extractor.reassembly, name)]
        finally:
            close_extractor(extractor)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class TestNoBufferExpiresByTime(unittest.TestCase):
    """Pin what a ``timeout`` left out does to a datagram whose fragments are far apart."""

    def setUp(self) -> None:
        # Extracting resolves the descriptors in Extractor.__reassembly__ in place; a private
        # import, put back on restore, keeps the shared ones lazy.
        reimport_once_per_class(self, restore=True)

    def test_fragments_past_the_rfc_deadline(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        # NOTE: 61 s is just past the RFC's 60, and Scapy 2.8.0 reassembles across 1e9 s (#3257).
        for gap in (61, 1_000_000_000):
            for v6 in (False, True):
                frames = [(START, fragment(v6=v6, offset=0, mf=True, data=DATAGRAM[:CUT])),
                          (START + gap, fragment(v6=v6, offset=CUT, mf=False, data=DATAGRAM[CUT:]))]
                for engine, pcapng in ENGINES:
                    if not has(engine):
                        continue
                    for value in VALUES:
                        with self.subTest(gap=gap, v6=v6, engine=engine, pcapng=pcapng, mimic=value), mimic(value):
                            got = reassemble(self, engine, frames, v6=v6, pcapng=pcapng)
                            if value in UNTIMED:
                                self.assertEqual(got, [((1, 2), Completion.COMPLETE, DATAGRAM)])
                            else:
                                self.assertEqual(got, [((2,), Completion.PARTIAL, (DATAGRAM[CUT:],)),
                                                       ((1,), Completion.TIMEOUT, (DATAGRAM[:CUT],))])


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class TestAnAtomicFragmentJoinsItsBuffer(unittest.TestCase):
    """Pin where an IPv6 atomic fragment goes, under each value."""

    def setUp(self) -> None:
        # Extracting resolves the descriptors in Extractor.__reassembly__ in place; a private
        # import, put back on restore, keeps the shared ones lazy.
        reimport_once_per_class(self, restore=True)

    def test_an_atomic_fragment_joins_the_buffer_its_bufid_names(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        pending = (START, fragment(v6=True, offset=CUT, mf=False, data=DATAGRAM[CUT:]))
        cases = {
            'pending': [pending, (START + 1, fragment(v6=True, offset=0, mf=False, data=DATAGRAM[:CUT]))],
            'another id': [pending, (START + 1, fragment(v6=True, offset=0, mf=False, data=DATAGRAM[:CUT],
                                                         ident=IDENT + 1))],
            'alone': [(START, fragment(v6=True, offset=0, mf=False, data=DATAGRAM))],
        }
        # NOTE: incomplete datagrams carry their received runs, as ``extract`` reassembles strictly.
        waiting = ((1,), Completion.PARTIAL, (DATAGRAM[CUT:],))
        expected = {
            # NOTE: RFC 6946 section 4 reassembles it apart, and keeps the buffer.
            None: {'pending': [waiting, ((2,), Completion.COMPLETE, DATAGRAM[:CUT])],
                   'another id': [waiting, ((2,), Completion.COMPLETE, DATAGRAM[:CUT])],
                   'alone': [((1,), Completion.COMPLETE, DATAGRAM)]},
            'wireshark': {'pending': [waiting], 'another id': [waiting], 'alone': []},
            # NOTE: joined, it ends the datagram no sooner than frame 1, so the two complete it.
            'scapy': {'pending': [((1, 2), Completion.COMPLETE, DATAGRAM)],
                      'another id': [waiting, ((2,), Completion.COMPLETE, DATAGRAM[:CUT])],
                      'alone': [((1,), Completion.COMPLETE, DATAGRAM)]},
        }
        expected['dpkt'] = expected[None]
        for case, frames in cases.items():
            for engine, pcapng in ENGINES:
                if not has(engine):
                    continue
                for value in VALUES:
                    with self.subTest(case=case, engine=engine, pcapng=pcapng, mimic=value), mimic(value):
                        got = reassemble(self, engine, frames, v6=True, pcapng=pcapng)
                        self.assertEqual(got, expected[value][case])

    def test_a_joined_atomic_fragment_never_completes_a_datagram_short(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        frames = [(START, fragment(v6=True, offset=CUT, mf=False, data=DATAGRAM[CUT:])),
                  (START + 1, fragment(v6=True, offset=0, mf=False, data=DATAGRAM[:CUT]))]
        for engine, pcapng in ENGINES:
            if not has(engine):
                continue
            with self.subTest(engine=engine, pcapng=pcapng), mimic('scapy'):
                (index, completed, payload), = reassemble(self, engine, frames, v6=True, pcapng=pcapng)
                # NOTE: frame 1's 16 octets lie past the atomic fragment's, and are kept.
                self.assertEqual((index, completed), ((1, 2), Completion.COMPLETE))
                self.assertEqual(len(payload), len(DATAGRAM))


if __name__ == '__main__':
    unittest.main()
