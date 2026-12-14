# -*- coding: utf-8 -*-
"""DDP over SCTP at payload protocol identifiers 16 and 17 (#3010).

A DDP Segment Chunk holds the DDP header of a Tagged or an Untagged Buffer (RFC 5041,
section 4), whose RsvdULP and ULP Payload are kept as octets; where a ``DDPContext``
names RDMAP, the RsvdULP is RDMAP's (RFC 5040, section 4.1), with an RDMA Read Request
or Terminate Header after it (RFC 5040, sections 4.4 and 4.8). A DDP Stream Session
Control message holds its Function Code and Private Data (RFC 5043, section 5.2.3).
Each rebuilds byte for byte. A chunk breaking a format or value rule warns on a parse
and on a rebuild and is refused on a construction, under every ``MIMIC``, as no engine
dissects DDP at a PPID; RDMAP's rules apply under the context alone. A chunk whose
structure breaks is refused, and kept as ``Raw`` behind SCTP.

"""
from __future__ import annotations

import re
import unittest

from tests._support import VALUES, collect_protocol_warnings, mimic

#: Test tier (#1958): hand-picked round-trip cases, not a sweep.
__tier__ = 'ALL'


def sctp(raw: bytes, ppid: int = 16, context: 'object' = None) -> 'object':
    """The layer SCTP dispatches a DATA chunk of ``raw`` to, given ``context``."""
    from pcapkit.protocols.transport.sctp.protocol import SCTP

    chunk = bytes([0, 3]) + (16 + len(raw)).to_bytes(2, 'big') + bytes(8) + ppid.to_bytes(4, 'big') + raw
    packet = bytes.fromhex('0d0d0d0d' '00000001' '00000000') + chunk + bytes(-len(chunk) % 4)
    return SCTP(packet, len(packet), context=context).payload


def rdmap() -> 'object':
    """A context naming RDMAP as the ULP."""
    from pcapkit.protocols.application.ddp.protocol import DDPContext

    return DDPContext('RDMAP')


#: An RDMA Write, last, to STag 0x1234 at offset 16.
WRITE = bytes.fromhex('0007' 'c1' '40' '00001234' '0000000000000010') + b'payload'

#: A Send, last, on queue 0, MSN 1, offset 0.
SEND = bytes.fromhex('0008' '41' '43' '00000000' '00000000' '00000001' '00000000') + b'hello'

#: An RDMA Read Request on queue 1, of its 28-octet header.
READ = bytes.fromhex('0009' '41' '41' '00000000' '00000001' '00000001' '00000000') + bytes(range(28))

#: A Terminate on queue 2, carrying the DDP header of the Send and an RDMA header.
TERMINATE = (bytes.fromhex('000a' '41' '47' '00000000' '00000002' '00000001' '00000000' '0013' '6000' '0012')
             + SEND[2:20] + bytes(range(28)))

#: A Terminate on queue 2 whose flags include neither a DDP nor an RDMA header.
BARE_TERMINATE = bytes.fromhex('000a' '41' '47' '00000000' '00000002' '00000001' '00000000' '00130000')


def bare_terminate(control: str) -> bytes:
    """A Terminate on queue 2 of the Terminate Control and Reserved ``control`` gives."""
    return BARE_TERMINATE[:20] + bytes.fromhex(control)


#: A DDP Stream Session Initiate with four octets of Private Data.
INITIATE = bytes.fromhex('0001' '0001') + b'priv'

#: Segment chunks breaking a rule of RDMAP, by what each warns under it.
NONCONFORMING = (
    (SEND[:3] + b'\x53' + SEND[4:], 'DDP: invalid RDMAP Rsv field: 0x1, not zero'),
    (SEND[:3] + b'\x40' + SEND[4:], 'DDP: invalid tagged flag: 0 of opcode 0'),
    (SEND[:8] + bytes.fromhex('00000001') + SEND[12:], 'DDP: invalid queue number: 1 of opcode 3, not 0'),
    (SEND[:4] + bytes.fromhex('00000005') + SEND[8:], 'DDP: invalid invalidate STag: 0x00000005 of opcode 3, not zero'),
    (READ + b'x', 'DDP: invalid ULP payload: 1 octet(s) of opcode 1'),
    (TERMINATE[:20] + bytes.fromhex('0013' '6001') + TERMINATE[24:], 'DDP: invalid terminate reserved field: 0x1, not zero'),
    (bare_terminate('01050000'), 'DDP: invalid terminate control: layer 0x0, error type 0x1, error code 0x05'),
    (bare_terminate('02040000'), 'DDP: invalid terminate control: layer 0x0, error type 0x2, error code 0x04'),
    (bare_terminate('03000000'), 'DDP: invalid terminate control: layer 0x0, error type 0x3, error code 0x00'),
    (bare_terminate('10010000'), 'DDP: invalid terminate control: layer 0x1, error type 0x0, error code 0x01'),
    (bare_terminate('11050000'), 'DDP: invalid terminate control: layer 0x1, error type 0x1, error code 0x05'),
    (bare_terminate('12000000'), 'DDP: invalid terminate control: layer 0x1, error type 0x2, error code 0x00'),
    (bare_terminate('14000000'), 'DDP: invalid terminate control: layer 0x1, error type 0x4, error code 0x00'),
    (bare_terminate('30000000'), 'DDP: invalid terminate control: layer 0x3, error type 0x0, error code 0x00'),
    (bare_terminate('ff130000'), 'DDP: invalid terminate control: layer 0xf, error type 0xf, error code 0x13'),
)

#: Terminate Controls of each Layer and EType Figure 9 of RFC 5040, section 4.8,
#: lists, the LLP's of any EType and Error Code, as SCTP's defines none.
CONTROLS = ('00ab0000', '01000000', '01090000', '01ff0000', '02050000', '02090000', '02ff0000', '10000000',
            '11000000', '11040000', '12010000', '12060000', '13ab0000', '20000000', '2fff0000')

#: Chunks breaking a rule of DDP, by what each warns, with or without RDMAP, and
#: the payload protocol identifier of each.
CONTROL = (
    (SEND[:2] + b'\x45' + SEND[3:], 'DDP: invalid Rsvd field: 0x1, not zero', 16),
    (bytes.fromhex('0001' '0004') + b'x', 'DDP: invalid private data: 1 octet(s) in a Terminate', 17),
    (bytes.fromhex('0001' '0001') + bytes(513), 'DDP: invalid private data: 513 octet(s), more than 512', 17),
)

#: Segment chunks RDMAP has no format for, which DDP reads alone.
NOT_RDMAP = (
    (SEND[:3] + b'\x83' + SEND[4:], 'DDP: unsupported RDMA version: 2'),
    (SEND[:3] + b'\x48' + SEND[4:], 'DDP: unsupported RDMA opcode: 0x8'),
    (READ[:30], 'DDP: invalid format: 10 octet(s) for the read request header'),
    (BARE_TERMINATE[:22], 'DDP: invalid format: 2 octet(s) for the terminate header'),
    (BARE_TERMINATE[:20] + bytes.fromhex('0013' '4000' '0012'),
     'DDP: invalid format: 2 octet(s) for the terminated DDP header'),
    (BARE_TERMINATE[:20] + bytes.fromhex('0013' '4000' '0012') + SEND[2:10],
     'DDP: invalid format: 10 octet(s) for the terminated DDP header'),
    (BARE_TERMINATE[:20] + bytes.fromhex('0013' '2000') + bytes(10),
     'DDP: invalid format: 10 octet(s) for the terminated RDMA header'),
)

#: Segment chunks whose structure breaks, with or without RDMAP, by what each
#: refusal reads.
MALFORMED = (
    (SEND[:2] + b'\x42' + SEND[3:], 'DDP: unsupported DDP version: 2'),
    (SEND[:17], 'DDP: invalid format: 17 octet(s) for the DDP header'),
    (SEND[:3], 'DDP: invalid format: 3 octet(s) for the DDP header'),
    (SEND[:1], 'DDP: invalid format: 1 octet(s) for the DDP-SSN'),
)


class DDPTests(unittest.TestCase):
    """DDP segments and control messages."""

    def assertRoundTrip(self, layer: 'object', raw: bytes,  # pylint: disable=invalid-name
                        context: 'object' = None) -> None:
        """``layer`` rebuilds ``raw`` from its data model and from its :obj:`dict`, given ``context``."""
        from pcapkit.protocols.application.ddp.protocol import DDP

        for data in (layer.info, layer.info.to_dict()):  # type: ignore[attr-defined]
            with self.subTest(data=type(data).__name__):
                self.assertEqual(DDP.from_data(data, context=context).data, raw)

    def test_each_segment_round_trips_under_rdmap(self) -> None:
        from pcapkit.protocols.application.ddp.protocol import DDP

        for raw, fields in ((WRITE, {'ssn': 7, 'tagged': True, 'last': True, 'opcode': 0, 'stag': 0x1234,
                                     'offset': 16, 'data': b'payload'}),
                            (SEND, {'ssn': 8, 'tagged': False, 'opcode': 3, 'queue': 0, 'msn': 1, 'offset': 0,
                                    'invalidate': 0, 'data': b'hello'}),
                            (READ, {'opcode': 1, 'queue': 1, 'data': b''}),
                            (TERMINATE, {'opcode': 7, 'queue': 2, 'data': b''})):
            with self.subTest(fields=fields):
                with collect_protocol_warnings() as caught:
                    layer = sctp(raw, context=rdmap())
                self.assertEqual(caught, [])
                self.assertIsInstance(layer, DDP)
                self.assertEqual({key: layer.info[key] for key in fields}, fields)
                self.assertNotIn('rsvdulp', layer.info)
                self.assertRoundTrip(layer, raw, rdmap())

    def test_without_rdmap_the_rsvdulp_and_payload_are_kept_as_octets(self) -> None:
        from pcapkit.protocols.application.ddp.protocol import DDP

        chunks = [(WRITE, {'ssn': 7, 'tagged': True, 'last': True, 'reserved': 0, 'version': 1, 'rsvdulp': b'\x40',
                           'stag': 0x1234, 'offset': 16, 'data': b'payload'}),
                  (SEND, {'ssn': 8, 'tagged': False, 'rsvdulp': bytes.fromhex('4300000000'), 'queue': 0, 'msn': 1,
                          'offset': 0, 'data': b'hello'}),
                  (READ, {'rsvdulp': bytes.fromhex('4100000000'), 'queue': 1, 'data': bytes(range(28))}),
                  (TERMINATE, {'queue': 2, 'data': TERMINATE[20:]})]
        chunks += [(raw, {'rsvdulp': raw[3:8]}) for raw, _ in NONCONFORMING + NOT_RDMAP]
        for raw, fields in chunks:
            with self.subTest(fields=fields):
                with collect_protocol_warnings() as caught:
                    layer = sctp(raw)
                    self.assertEqual(DDP.from_fields(**DDP._make_data(layer.info)).data, raw)
                self.assertEqual(caught, [])
                self.assertIsInstance(layer, DDP)
                self.assertEqual({key: layer.info[key] for key in fields}, fields)
                for name in ('opcode', 'rdmap_version', 'invalidate', 'read_request', 'terminate'):
                    self.assertNotIn(name, layer.info)
                self.assertRoundTrip(layer, raw)

    def test_a_construction_without_rdmap_takes_the_rsvdulp(self) -> None:
        from pcapkit.protocols.application.ddp.protocol import DDP
        from pcapkit.utilities.exceptions import ProtocolError

        self.assertEqual(DDP.from_fields(ssn=8, rsvdulp=SEND[3:8], data=b'hello').data, SEND)
        self.assertEqual(DDP.from_fields(ssn=7, tagged=True, rsvdulp=b'\x40', stag=0x1234, offset=16,
                                         data=b'payload').data, WRITE)
        self.assertEqual(DDP.from_fields(ssn=1).data, bytes.fromhex('0001' '41' '00' '00000000' '00000000'
                                                                    '00000001' '00000000'))
        for keywords, refused in (
                ({'rsvdulp': b'\x00'}, "invalid RsvdULP: b'\\x00'"),
                ({'tagged': True, 'rsvdulp': bytes(5)}, f'invalid RsvdULP: {bytes(5)!r}'),
                ({'rsvdulp': 'x' * 5}, "invalid RsvdULP: 'xxxxx'"),
                ({'opcode': 3}, 'invalid segment: opcode given, without a DDPContext naming RDMAP'),
                ({'invalidate': 1, 'rdmap_version': 1},
                 'invalid segment: rdmap_version, invalidate given, without a DDPContext naming RDMAP'),
        ):
            with self.subTest(refused=refused), self.assertRaisesRegex(ProtocolError, f'^DDP: {re.escape(refused)}$'):
                DDP.from_fields(**keywords)
        with self.assertRaisesRegex(ProtocolError, '^DDP: invalid segment: rsvdulp given, under a DDPContext '
                                                   'naming RDMAP$'):
            DDP.from_fields(context=rdmap(), opcode=3, rsvdulp=bytes(5))

    def test_a_context_names_rdmap(self) -> None:
        from pcapkit.protocols.application.ddp.protocol import DDPContext
        from pcapkit.utilities.exceptions import ProtocolError

        context = DDPContext('RDMAP')
        self.assertEqual((context.ulp, context.protocol(), repr(context)), ('RDMAP', ('DDP',), "DDPContext('RDMAP')"))
        for ulp in ('rdmap', 'MPA', None, 1):
            with self.subTest(ulp=ulp), self.assertRaisesRegex(ProtocolError, '^DDP: invalid ULP: '):
                DDPContext(ulp)  # type: ignore[arg-type]

    def test_the_rdmap_headers_are_read(self) -> None:
        from pcapkit.protocols.application.ddp.protocol import DDP

        request = DDP(READ, len(READ), context=rdmap()).info.read_request
        self.assertEqual((request.sink_stag, request.sink_offset, request.size, request.source_stag,
                          request.source_offset), (0x00010203, 0x0405060708090A0B, 0x0C0D0E0F, 0x10111213,
                                                   0x1415161718191A1B))
        terminate = DDP(TERMINATE, len(TERMINATE), context=rdmap()).info.terminate
        self.assertEqual((terminate.layer, terminate.etype, terminate.code), (0, 0, 0x13))
        self.assertEqual((terminate.segment_length_valid, terminate.ddp_header_included,
                          terminate.rdma_header_included), (False, True, True))
        self.assertEqual((terminate.segment_length, terminate.ddp_header, terminate.rdma_header),
                         (0x12, SEND[2:20], bytes(range(28))))

    def test_a_terminate_control_of_figure_9_reads_silently(self) -> None:
        from pcapkit.protocols.application.ddp.protocol import DDP

        for control in CONTROLS:
            raw = bare_terminate(control)
            with self.subTest(control=control):
                with collect_protocol_warnings() as caught:
                    layer = sctp(raw, context=rdmap())
                    fields = DDP._make_data(layer.info)
                    self.assertEqual(DDP.from_fields(context=rdmap(), **fields).data, raw)
                self.assertEqual(caught, [])
                info = layer.info.terminate
                self.assertEqual((info.layer, info.etype, info.code), (raw[20] >> 4, raw[20] & 0x0F, raw[21]))
                self.assertRoundTrip(layer, raw, rdmap())

    def test_a_terminate_holds_only_the_headers_its_flags_include(self) -> None:
        from pcapkit.protocols.application.ddp.protocol import DDP

        layer = sctp(BARE_TERMINATE, context=rdmap())
        self.assertEqual(layer.name, 'Direct Data Placement')
        terminate = layer.info.terminate
        self.assertEqual((terminate.code, terminate.ddp_header_included, terminate.rdma_header_included),
                         (0x13, False, False))
        self.assertNotIn('ddp_header', terminate)
        self.assertNotIn('rdma_header', terminate)
        self.assertRoundTrip(layer, BARE_TERMINATE, rdmap())
        self.assertEqual(DDP.from_fields(context=rdmap(), ssn=10, opcode=7, terminate={'code': 0x13}).data,
                         BARE_TERMINATE)

    def test_a_control_message_round_trips(self) -> None:
        from pcapkit.protocols.application.ddp.protocol import DDP
        from pcapkit.utilities.exceptions import ProtocolError

        for context in (None, rdmap()):
            with self.subTest(context=context):
                with collect_protocol_warnings() as caught:
                    layer = sctp(INITIATE, 17, context)
                self.assertEqual(caught, [])
                self.assertEqual((layer.info.ssn, layer.info.function, layer.info.data), (1, 1, b'priv'))
                self.assertNotIn('opcode', layer.info)
                self.assertNotIn('rsvdulp', layer.info)
                self.assertRoundTrip(layer, INITIATE, context)
                self.assertEqual(DDP.from_fields(context=context, ssn=1, function=1, data=b'priv').data, INITIATE)
        with self.assertRaisesRegex(ProtocolError, '^DDP: invalid session control: rsvdulp given$'):
            DDP.from_fields(ssn=1, function=1, rsvdulp=bytes(5))

    def test_a_construction_fills_what_its_opcode_takes(self) -> None:
        from pcapkit.protocols.application.ddp.protocol import DDP
        from pcapkit.utilities.exceptions import ProtocolError

        self.assertEqual(DDP.from_fields(context=rdmap(), ssn=8, opcode=3, data=b'hello').data, SEND)
        self.assertEqual(DDP.from_fields(context=rdmap(), ssn=7, opcode=0, stag=0x1234, offset=16,
                                         data=b'payload').data, WRITE)
        for keywords in ({}, {'function': 5}, {'function': 1, 'opcode': 3}, {'opcode': 1}, {'opcode': 8},
                         {'opcode': 3, 'stag': 1}, {'opcode': 3, 'read_request': {}}):
            with self.subTest(keywords=keywords), self.assertRaises(ProtocolError):
                DDP.from_fields(context=rdmap(), **keywords)

    def test_a_construction_is_refused_what_it_cannot_make(self) -> None:
        from pcapkit.protocols.application.ddp.protocol import DDP
        from pcapkit.utilities.exceptions import ProtocolError

        for keywords, refused in (
                ({'opcode': 3, 'data': 'x'}, "invalid data: 'x'"),
                ({'opcode': 0, 'queue': 1}, 'invalid tagged segment: untagged fields given'),
                ({'opcode': 3, 'terminate': {}}, 'invalid terminate: {} for opcode 3'),
                ({'opcode': 7}, 'invalid terminate: None for opcode 7'),
                ({'opcode': 1, 'read_request': 'x'}, "invalid read request: 'x'"),
                ({'opcode': 7, 'terminate': 'x'}, "invalid terminate: 'x'"),
                ({'opcode': 7, 'terminate': {'ddp_header_included': True}},
                 'invalid terminated DDP header: None, D bit 1'),
                ({'opcode': 7, 'terminate': {'ddp_header': bytes(5)}}, f'invalid terminated DDP header: {bytes(5)!r}'),
                ({'opcode': 7, 'terminate': {'segment_length': 4}},
                 'invalid terminate: DDP segment length given without the DDP header'),
                ({'opcode': 7, 'terminate': {'rdma_header_included': True}},
                 'invalid terminated RDMA header: None, R bit 1'),
        ):
            with self.subTest(refused=refused), self.assertRaisesRegex(ProtocolError, f'^DDP: {re.escape(refused)}$'):
                DDP.from_fields(context=rdmap(), **keywords)

    def test_a_rule_broken_warns_and_is_refused_on_a_construction(self) -> None:
        from pcapkit.protocols.application.ddp.protocol import DDP
        from pcapkit.utilities.exceptions import ProtocolError

        cases = [(raw, warned, 16, rdmap()) for raw, warned in NONCONFORMING]
        cases += [(raw, warned, ppid, context) for raw, warned, ppid in CONTROL for context in (None, rdmap())]
        for value in VALUES:
            for raw, warned, ppid, context in cases:
                with self.subTest(mimic=value, warned=warned, context=context), mimic(value):
                    with collect_protocol_warnings() as caught:
                        layer = sctp(raw, ppid, context)
                    self.assertEqual(caught, [warned])
                    with collect_protocol_warnings() as caught:
                        self.assertEqual(DDP.from_data(layer.info, context=context).data, raw)
                    self.assertEqual(caught, [warned])
                    with self.assertRaisesRegex(ProtocolError, '^DDP: invalid '):
                        DDP.from_fields(context=context, **DDP._make_data(layer.info))

    def test_a_broken_structure_is_refused(self) -> None:
        from pcapkit.protocols.application.ddp.protocol import DDP
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities.exceptions import ProtocolError

        cases = [(raw, refused, context) for raw, refused in MALFORMED for context in (None, rdmap())]
        cases += [(raw, refused, rdmap()) for raw, refused in NOT_RDMAP]
        for raw, refused, context in cases:
            with self.subTest(refused=refused, context=context):
                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(refused)}$'):
                    DDP(raw, len(raw), context=context)
                with collect_protocol_warnings() as caught:
                    self.assertIsInstance(sctp(raw, context=context), Raw)
                self.assertEqual(caught, [])
        for raw in (bytes.fromhex('0001' '0005'), b'\x00\x01\x00'):
            with self.subTest(control=raw.hex()):
                self.assertIsInstance(sctp(raw, 17), Raw)

    def test_ddp_has_no_registry_member(self) -> None:
        from pcapkit.protocols.application.ddp.protocol import DDP
        from pcapkit.utilities.exceptions import IntError

        self.assertEqual(DDP.id(), ('DDP',))
        with self.assertRaises(IntError):
            DDP.index_member()


if __name__ == '__main__':
    unittest.main()
