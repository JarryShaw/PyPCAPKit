# -*- coding: utf-8 -*-
"""SCTP associations are traced as flows, keyed on their Verification Tags (#3198).

:class:`~pcapkit.foundation.traceflow.sctp.traceflow.SCTP` finds a flow by the tag each
endpoint sent as its Initiate Tag, which every packet sent to that endpoint carries
(RFC 9260 s8.5), so a multi-homed endpoint's addresses are one flow (s6.4). INIT and
INIT ACK name both tags, pairing the two directions; a packet bundling an ABORT or a
SHUTDOWN COMPLETE ends the flow (s9), its T bit telling a reflected tag (s8.5.1). The
packets are built by hand, so no capture is read.

"""
from __future__ import annotations

import importlib.util
import tempfile
import unittest
from ipaddress import ip_address
from typing import TYPE_CHECKING

from tests._support import reimport_once_per_class

if TYPE_CHECKING:
    from typing import Any

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)

#: The client, the server and the server's other address (RFC 9260 s6.4).
CLIENT, SERVER, ALTERNATE = '192.0.2.10', '198.51.100.20', '198.51.100.21'
#: The client's and the server's SCTP ports.
CPORT, SPORT = 49152, 7777
#: The Initiate Tag each endpoint sends, and so the tag of every packet sent to it.
CTAG, STAG = 0x1A2B3C4D, 0x5E6F7081


class TracerCase(unittest.TestCase):
    """A fresh import per class, an output root per test, and packet builders."""

    def setUp(self) -> None:
        # Extracting resolves the descriptors in Extractor.__traceflow__ in place; a private
        # import, put back on restore, keeps the shared ones lazy.
        reimport_once_per_class(self, restore=True)
        tmp = tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name

    def tracer(self, **kwargs: 'Any') -> 'Any':
        from pcapkit.foundation.traceflow.sctp.traceflow import SCTP

        return SCTP(fout=self.root, format='json', **kwargs)

    def packet(self, index: int, vtag: int, *chunks: str, out: bool = True, src: 'str | None' = None,
               dst: 'str | None' = None, timestamp: 'float | None' = None, init_tag: 'int | None' = None,
               reflected: bool = False, user_data: 'tuple[Any, ...]' = ()) -> 'Any':
        """A packet bundling ``chunks``, by name, from the client if ``out``, else from the server."""
        from pcapkit.const.reg.linktype import LinkType
        from pcapkit.const.sctp.chunk import Chunk
        from pcapkit.foundation.traceflow.sctp.data import Packet

        names = {'INIT': Chunk.Initiation, 'INIT ACK': Chunk.Initiation_Acknowledgement,
                 'COOKIE ECHO': Chunk.State_Cookie, 'COOKIE ACK': Chunk.Cookie_Acknowledgement,
                 'DATA': Chunk.Payload_Data, 'SACK': Chunk.Selective_Acknowledgement,
                 'SHUTDOWN': Chunk.Shutdown, 'SHUTDOWN ACK': Chunk.Shutdown_Acknowledgement,
                 'SHUTDOWN COMPLETE': Chunk.Shutdown_Complete, 'ABORT': Chunk.Abort}
        src = src or (CLIENT if out else SERVER)
        dst = dst or (SERVER if out else CLIENT)
        return Packet(LinkType.ETHERNET, index, {'frame': index}, ip_address(src), ip_address(dst),
                      CPORT if out else SPORT, SPORT if out else CPORT, vtag,
                      float(index) if timestamp is None else timestamp, tuple(names[name] for name in chunks),
                      init_tag, reflected, user_data)

    def handshake(self, trace: 'Any') -> 'None':
        """Frames 1 to 4: INIT, INIT ACK, COOKIE ECHO and COOKIE ACK (RFC 9260 s5.1)."""
        trace(self.packet(1, 0, 'INIT', init_tag=CTAG))
        trace(self.packet(2, CTAG, 'INIT ACK', out=False, init_tag=STAG))
        trace(self.packet(3, STAG, 'COOKIE ECHO'))
        trace(self.packet(4, CTAG, 'COOKIE ACK', out=False))

    def finalised(self) -> 'list[Any]':
        """The flows the tracer class's callbacks are handed, for this test."""
        from pcapkit.foundation.traceflow.sctp.traceflow import SCTP

        flows = []  # type: list[Any]
        SCTP.register_callback(flows.append)
        self.addCleanup(SCTP.__callback_fn__.remove, flows.append)
        return flows


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class AssociationTests(TracerCase):
    """A flow is an association, both directions of it by default."""

    def test_init_and_init_ack_pair_the_two_directions(self) -> None:
        trace = self.tracer()
        label = trace.trace(self.packet(1, 0, 'INIT', init_tag=CTAG))
        self.assertEqual(label, f'{CLIENT}_{CPORT}-{SERVER}_{SPORT}-1.0')
        # the INIT names its sender's tag alone, so the flow it opens is keyed on that
        self.assertEqual(trace.make_bufid(self.packet(1, 0, 'INIT', init_tag=CTAG)), (CPORT, CTAG, SPORT, None))
        for packet in (self.packet(2, CTAG, 'INIT ACK', out=False, init_tag=STAG), self.packet(3, STAG, 'COOKIE ECHO'),
                       self.packet(4, CTAG, 'COOKIE ACK', out=False)):
            self.assertEqual(trace.trace(packet), label)
        trace.finish()
        flow, = trace.index
        self.assertEqual((flow.index, flow.forward, flow.reverse), ((1, 2, 3, 4), (1, 3), (2, 4)))
        self.assertEqual(flow.fpout, f'{self.root}/{label}.json')
        self.assertIsNone(flow.packet)

    def test_a_multi_homed_endpoints_addresses_are_one_flow(self) -> None:
        trace = self.tracer()
        self.handshake(trace)
        # the server's other address, on either side of the packet (RFC 9260 s6.4)
        trace(self.packet(5, STAG, 'DATA', dst=ALTERNATE))
        trace(self.packet(6, CTAG, 'SACK', out=False, src=ALTERNATE))
        trace.finish()
        flow, = trace.index
        self.assertEqual((flow.index, flow.forward, flow.reverse), ((1, 2, 3, 4, 5, 6), (1, 3, 5), (2, 4, 6)))

    def test_the_tags_not_the_addresses_tell_the_flow(self) -> None:
        trace = self.tracer()
        self.handshake(trace)
        # the same addresses and ports with another tag are another association's
        trace(self.packet(5, 0x0BADCAFE, 'DATA'))
        trace.finish()
        self.assertEqual([flow.index for flow in trace.index], [(1, 2, 3, 4), (5,)])

    def test_associations_sharing_both_ports_and_both_tags_are_one_flow(self) -> None:
        # the cost of keying without addresses, which Wireshark's sctp.assoc_index shares
        other, peer = '203.0.113.3', '203.0.113.4'
        trace = self.tracer()
        self.handshake(trace)
        trace(self.packet(5, 0, 'INIT', init_tag=CTAG, src=other, dst=peer))
        trace(self.packet(6, CTAG, 'INIT ACK', out=False, init_tag=STAG, src=peer, dst=other))
        trace(self.packet(7, STAG, 'DATA'))
        trace(self.packet(8, STAG, 'DATA', src=other, dst=peer))
        # one association's SHUTDOWN COMPLETE ends the flow both are in
        trace(self.packet(9, STAG, 'SHUTDOWN COMPLETE'))
        trace(self.packet(10, STAG, 'DATA', src=other, dst=peer))
        trace.finish()
        self.assertEqual([(flow.index, flow.forward, flow.reverse) for flow in trace.index],
                         [((1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 3, 5, 7, 8, 9), (2, 4, 6)), ((10,), (10,), ())])

    def test_make_bufid_finds_the_open_flow(self) -> None:
        trace = self.tracer()
        self.handshake(trace)
        opened = (CPORT, CTAG, SPORT, None)
        for packet in (self.packet(9, STAG, 'DATA', dst=ALTERNATE), self.packet(9, CTAG, 'SACK', out=False)):
            self.assertEqual(trace.make_bufid(packet), opened)
        # a packet no flow is found by names the flow it would open, a tag it does not show None
        self.assertEqual(trace.make_bufid(self.packet(9, 0x0BADCAFE, 'DATA')), (CPORT, None, SPORT, 0x0BADCAFE))
        self.assertEqual(trace.make_bufid(self.packet(9, 0x0BADCAFE, 'ABORT', out=False, reflected=True)),
                         (SPORT, 0x0BADCAFE, CPORT, None))

    def test_a_capture_starting_mid_association_traces_each_direction_apart(self) -> None:
        trace = self.tracer()
        # no INIT ACK ties the two tags together
        trace(self.packet(1, STAG, 'DATA'))
        trace(self.packet(2, CTAG, 'SACK', out=False))
        trace(self.packet(3, STAG, 'DATA'))
        trace.finish()
        self.assertEqual([(flow.index, flow.forward, flow.reverse) for flow in trace.index],
                         [((1, 3), (1, 3), ()), ((2,), (2,), ())])

    def test_an_init_collision_leaves_one_init_on_its_own(self) -> None:
        trace = self.tracer()
        # each endpoint sends an INIT, then answers the other's with an INIT ACK naming its own
        # INIT's Initiate Tag (RFC 9260 s5.2.1)
        trace(self.packet(1, 0, 'INIT', init_tag=CTAG))
        trace(self.packet(2, 0, 'INIT', out=False, init_tag=STAG))
        trace(self.packet(3, STAG, 'INIT ACK', init_tag=CTAG))
        trace(self.packet(4, CTAG, 'INIT ACK', out=False, init_tag=STAG))
        trace(self.packet(5, STAG, 'COOKIE ECHO'))
        trace(self.packet(6, CTAG, 'COOKIE ACK', out=False))
        trace.finish()
        self.assertEqual([(flow.index, flow.forward, flow.reverse) for flow in trace.index],
                         [((1,), (1,), ()), ((2, 3, 4, 5, 6), (2, 4, 6), (3, 5))])

    def test_an_init_too_short_for_its_initiate_tag_is_known_by_its_verification_tag(self) -> None:
        trace = self.tracer()
        trace(self.packet(1, 0, 'INIT'))
        # its retransmission shows the same, so joins it
        trace(self.packet(2, 0, 'INIT'))
        self.assertEqual(trace.make_bufid(self.packet(3, 0, 'INIT')), (CPORT, None, SPORT, 0))
        trace(self.packet(3, CTAG, 'INIT ACK', out=False, init_tag=STAG))
        trace.finish()
        self.assertEqual([flow.index for flow in trace.index], [(1, 2), (3,)])

    def test_the_index_round_trips(self) -> None:
        import copy
        import pickle

        from pcapkit.foundation.traceflow.sctp.data import Index

        trace = self.tracer()
        self.handshake(trace)
        trace.finish()
        flow, = trace.index
        for clone in (Index.from_dict(flow.to_dict()), copy.deepcopy(flow), pickle.loads(pickle.dumps(flow))):
            with self.subTest(clone=type(clone).__name__):
                self.assertEqual(clone, flow)

    def test_submit_is_cached_until_the_next_packet(self) -> None:
        trace = self.tracer()
        trace(self.packet(1, 0, 'INIT', init_tag=CTAG))
        first = trace.submit()
        self.assertIs(trace.submit(), first)
        trace(self.packet(2, CTAG, 'INIT ACK', out=False, init_tag=STAG))
        self.assertIsNot(trace.submit(), first)
        self.assertEqual(trace.submit()[0].index, (1, 2))


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class EndTests(TracerCase):
    """An ABORT or SHUTDOWN COMPLETE ends its flow (RFC 9260 s9); otherwise ``finish()`` does."""

    def test_shutdown_complete_ends_the_flow(self) -> None:
        finalised = self.finalised()
        trace = self.tracer()
        self.handshake(trace)
        trace(self.packet(5, STAG, 'SHUTDOWN'))
        trace(self.packet(6, CTAG, 'SHUTDOWN ACK', out=False))
        self.assertEqual(finalised, [])
        trace(self.packet(7, STAG, 'SHUTDOWN COMPLETE'))
        self.assertEqual([(flow.index, flow.forward, flow.reverse) for flow in finalised],
                         [((1, 2, 3, 4, 5, 6, 7), (1, 3, 5, 7), (2, 4, 6))])
        # the tags are unlearnt with it, so a later packet showing them opens a flow of its own
        self.assertEqual(trace._dirs, {})
        trace(self.packet(8, STAG, 'SHUTDOWN COMPLETE'))
        trace.finish()
        self.assertEqual([flow.index for flow in trace.index], [(1, 2, 3, 4, 5, 6, 7), (8,)])

    def test_a_shutdown_complete_reflecting_its_senders_tag_ends_the_flow(self) -> None:
        finalised = self.finalised()
        trace = self.tracer()
        self.handshake(trace)
        trace(self.packet(5, CTAG, 'SHUTDOWN ACK', out=False))
        # an endpoint holding no association answers a SHUTDOWN ACK with the T bit set, its
        # Verification Tag that of the SHUTDOWN ACK (RFC 9260 s8.4, s8.5.1)
        trace(self.packet(6, CTAG, 'SHUTDOWN COMPLETE', reflected=True))
        self.assertEqual([(flow.index, flow.forward) for flow in finalised], [((1, 2, 3, 4, 5, 6), (1, 3, 6))])

    def test_an_abort_refusing_an_init_carries_its_initiate_tag(self) -> None:
        finalised = self.finalised()
        trace = self.tracer()
        trace(self.packet(1, 0, 'INIT', init_tag=0x2B3C4D5E))
        # T bit clear, as the Initiate Tag is the tag it is sent with (RFC 9260 s5.1)
        trace(self.packet(2, 0x2B3C4D5E, 'ABORT', out=False))
        self.assertEqual([(flow.index, flow.forward, flow.reverse) for flow in finalised], [((1, 2), (1,), (2,))])

    def test_an_abort_with_the_t_bit_set_reflects_the_tag_it_answers(self) -> None:
        finalised = self.finalised()
        trace = self.tracer()
        # out of the blue: a stale association's DATA, which is answered by an ABORT whose
        # Verification Tag is the DATA's own (RFC 9260 s8.4)
        trace(self.packet(1, 0x0BADCAFE, 'DATA'))
        trace(self.packet(2, 0x0BADCAFE, 'ABORT', out=False, reflected=True))
        self.assertEqual([(flow.index, flow.forward, flow.reverse) for flow in finalised], [((1, 2), (1,), (2,))])

    def test_a_bundled_end_ends_the_flow(self) -> None:
        finalised = self.finalised()
        trace = self.tracer()
        self.handshake(trace)
        trace(self.packet(5, STAG, 'DATA', 'ABORT'))
        self.assertEqual([flow.index for flow in finalised], [(1, 2, 3, 4, 5)])

    def test_unidirectionally_an_end_ends_both_directions(self) -> None:
        finalised = self.finalised()
        trace = self.tracer(bidirectional=False)
        self.handshake(trace)
        trace(self.packet(5, CTAG, 'SHUTDOWN ACK', out=False))
        trace(self.packet(6, STAG, 'SHUTDOWN COMPLETE'))
        self.assertEqual([(flow.label, flow.index, flow.reverse) for flow in finalised],
                         [(f'{CLIENT}_{CPORT}-{SERVER}_{SPORT}-1.0', (1, 3, 6), ()),
                          (f'{SERVER}_{SPORT}-{CLIENT}_{CPORT}-2.0', (2, 4, 5), ())])
        self.assertEqual(trace._dirs, {})

    def test_unidirectionally_a_reflected_abort_ends_the_flow_it_answers(self) -> None:
        finalised = self.finalised()
        trace = self.tracer(bidirectional=False)
        trace(self.packet(1, 0x0BADCAFE, 'DATA'))
        trace(self.packet(2, 0x0BADCAFE, 'ABORT', out=False, reflected=True))
        self.assertEqual([flow.index for flow in finalised], [(2,), (1,)])

    def test_unidirectionally_an_end_with_no_other_direction_ends_its_own(self) -> None:
        finalised = self.finalised()
        trace = self.tracer(bidirectional=False)
        trace(self.packet(1, STAG, 'DATA'))
        trace(self.packet(2, STAG, 'ABORT'))
        self.assertEqual([flow.index for flow in finalised], [(1, 2)])

    def test_a_new_association_does_not_end_the_old_one(self) -> None:
        finalised = self.finalised()
        trace = self.tracer()
        self.handshake(trace)
        # a restart's INIT, with a new tag, opens a flow of its own; the old one ends at finish()
        trace(self.packet(5, 0, 'INIT', init_tag=0x2B3C4D5E))
        self.assertEqual(finalised, [])
        trace.finish()
        self.assertEqual([flow.index for flow in finalised], [(1, 2, 3, 4), (5,)])

    def test_an_idle_flow_times_out_and_is_unlearnt(self) -> None:
        finalised = self.finalised()
        trace = self.tracer(timeout=10.0)
        self.handshake(trace)
        trace(self.packet(5, STAG, 'DATA', timestamp=100.0))
        self.assertEqual([flow.index for flow in finalised], [(1, 2, 3, 4)])
        self.assertEqual(trace.make_bufid(self.packet(6, CTAG, 'SACK', out=False)), (SPORT, None, CPORT, CTAG))
        trace.finish()
        self.assertEqual([flow.index for flow in trace.index], [(1, 2, 3, 4), (5,)])

    def test_dump_writes_the_ending_frame_before_the_callbacks(self) -> None:
        import json
        import os

        seen = []  # type: list[list[str]]

        def read(flow: 'Any') -> None:
            with open(flow.fpout, encoding='utf-8') as file:
                seen.append(list(json.load(file)))

        from pcapkit.foundation.traceflow.sctp.traceflow import SCTP

        SCTP.register_callback(read)
        self.addCleanup(SCTP.__callback_fn__.remove, read)
        trace = self.tracer()
        trace(self.packet(1, 0, 'INIT', init_tag=0x2B3C4D5E))
        trace(self.packet(2, 0x2B3C4D5E, 'ABORT', out=False))
        self.assertEqual(seen, [['Frame 1', 'Frame 2']])
        flow, = trace.index
        self.assertEqual(os.listdir(self.root), [os.path.basename(flow.fpout)])

    def test_trace_returns_the_dumper_on_request(self) -> None:
        trace = self.tracer()
        dumper = trace.trace(self.packet(1, 0, 'INIT', init_tag=CTAG), output=True)
        self.assertIs(dumper, next(iter(trace._buffer.values())).fpout)
        # an ending packet hands back its flow's dumper too, closed
        self.assertIs(trace.trace(self.packet(2, CTAG, 'ABORT', out=False), output=True), dumper)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class AnalyzeTests(TracerCase):
    """With ``analyze=True``, a flow reassembles its user messages."""

    def chunk(self, num: int, tsn: int, payload: bytes, *, ssn: int, beginning: bool = True,
              ending: bool = True) -> 'Any':
        """A DATA chunk's record, as SCTP reassembly takes it, from the client on stream 1."""
        from pcapkit.const.sctp.chunk import Chunk
        from pcapkit.const.sctp.payload_protocol_identifier import PayloadProtocolIdentifier
        from pcapkit.foundation.reassembly.sctp.data import Packet

        return Packet(bufid=(CPORT, SPORT, STAG), src=ip_address(CLIENT), dst=ip_address(SERVER), num=num,
                      chunk=Chunk.Payload_Data, tsn=tsn, stream_id=1, unordered=False, beginning=beginning,
                      ending=ending, ssn=ssn, mid=None, fsn=None, ppid=PayloadProtocolIdentifier(0),
                      payload=payload, timestamp=float(num))

    def test_whole_and_fragmented_messages_are_reassembled(self) -> None:
        trace = self.tracer(analyze=True)
        self.handshake(trace)
        trace(self.packet(5, STAG, 'DATA', user_data=(self.chunk(5, 100, b'association up', ssn=0),)))
        trace(self.packet(6, STAG, 'DATA', user_data=(self.chunk(6, 101, b'first half, ', ssn=1, ending=False),)))
        # the second fragment, to the server's other address
        trace(self.packet(7, STAG, 'DATA', dst=ALTERNATE,
                          user_data=(self.chunk(7, 102, b'second half', ssn=1, beginning=False),)))
        trace.finish()
        flow, = trace.index
        self.assertEqual([(message.index, message.payload) for message in flow.packet],
                         [((5,), b'association up'), ((6, 7), b'first half, second half')])

    def test_each_flow_has_a_reassembler_of_its_own(self) -> None:
        trace = self.tracer(analyze=True)
        trace(self.packet(1, STAG, 'DATA', user_data=(self.chunk(1, 100, b'one', ssn=0),)))
        trace(self.packet(2, 0x0BADCAFE, 'DATA', user_data=(self.chunk(2, 100, b'two', ssn=0),)))
        first, second = (buffer.reassembly for buffer in trace._buffer.values())
        self.assertIsNot(first, second)
        self.assertFalse(first._flag_s)
        trace.finish()
        self.assertEqual([[message.payload for message in flow.packet] for flow in trace.index],
                         [[b'one'], [b'two']])

    def test_the_reassembler_takes_the_engines_stops(self) -> None:
        trace = self.tracer(analyze=True)
        trace._parse_keywords = {'layer': 'transport'}
        trace(self.packet(1, STAG, 'DATA', user_data=(self.chunk(1, 100, b'one', ssn=0),)))
        self.assertEqual(next(iter(trace._buffer.values())).reassembly._parse_keywords, {'layer': 'transport'})

    def test_analyze_off_buffers_no_reassembler(self) -> None:
        trace = self.tracer()
        trace(self.packet(1, STAG, 'DATA', user_data=(self.chunk(1, 100, b'one', ssn=0),)))
        self.assertIsNone(next(iter(trace._buffer.values())).reassembly)
        trace.finish()
        self.assertIsNone(trace.index[0].packet)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class RegistrationTests(TracerCase):
    """It is built in, registered and exported as the other tracers are."""

    def test_registered_and_exported(self) -> None:
        import pcapkit
        import pcapkit.all
        import pcapkit.foundation
        import pcapkit.foundation.traceflow
        from pcapkit.foundation.extraction import Extractor
        from pcapkit.foundation.traceflow.sctp import SCTP as Exported
        from pcapkit.foundation.traceflow.sctp.traceflow import SCTP
        from pcapkit.protocols.transport.sctp.protocol import SCTP as SCTP_Protocol

        self.assertIsInstance(Extractor.make_traceflow('sctp', fout=self.root, format='json'), SCTP)
        self.assertIs(Extractor.__traceflow__['sctp'], SCTP)
        self.assertIsInstance(pcapkit.trace(SCTP_Protocol, fout=self.root, format='json'), SCTP)
        for module in (pcapkit.all, pcapkit.foundation, pcapkit.foundation.traceflow):
            with self.subTest(module=module.__name__):
                self.assertIs(module.SCTP_TraceFlow, SCTP)
        self.assertIs(Exported, SCTP)
        self.assertIs(SCTP.protocol, SCTP_Protocol)

    def test_traceflow_data_has_an_sctp_field(self) -> None:
        from pcapkit.foundation.traceflow.data import TraceFlowData

        self.assertIsNone(TraceFlowData().sctp)
        self.assertEqual(TraceFlowData(sctp=('s',)).sctp, ('s',))
        self.assertEqual(TraceFlowData(None, None, None, ('s',)).sctp, ('s',))


if __name__ == '__main__':
    unittest.main()
