# -*- coding: utf-8 -*-
"""SCTP reads a chunk's parameters and error causes within its Length (GitHub issue #3221).

RFC 9260, section 3.2, leaves a chunk's padding out of its Chunk Length, and section
3.2.1 puts the parameters inside the chunk; section 3.3.10 gives error causes the same
shape. The readers of INIT, INIT ACK, HEARTBEAT, HEARTBEAT ACK, ABORT and ERROR parsed
the list on into the chunk's padding, so where the data ended inside the padding of a
last chunk whose value is no list of whole parameters, the over-read raised
``ProtocolError`` and the whole SCTP layer, its DATA chunks with it, fell back to
``Raw``. Each list is now read within its chunk's Length, and one that does not parse
there, or holds an item its reader refuses, is kept as the octets of its area.

Every case builds its own octets, so this belongs to the unit tier.

"""
from __future__ import annotations

import io
import struct
import unittest
import warnings
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a per-protocol field-by-field table.
__tier__ = 'LATEST'

#: SCTP common header: ports 2905 and 38412, verification tag 0x1234abcd, zero checksum.
COMMON = struct.pack('!HHII', 2905, 38412, 0x1234ABCD, 0)
#: INIT and INIT ACK fixed fields (RFC 9260, sections 3.3.2 and 3.3.3).
INIT_FIXED = struct.pack('!IIHHI', 0xAABBCCDD, 65536, 10, 10, 1)

#: The chunks carrying a nested list, by name: type, list field and fixed fields after
#: the four-octet chunk header.
NESTED = {
    'INIT': (1, 'parameters', INIT_FIXED),
    'INIT ACK': (2, 'parameters', INIT_FIXED),
    'HEARTBEAT': (4, 'parameters', b''),
    'HEARTBEAT ACK': (5, 'parameters', b''),
    'ABORT': (6, 'error', b''),
    'ERROR': (9, 'error', b''),
}

#: Areas no list of whole parameters or causes fills, by name: a parameter's and a
#: cause's, of a type or code with a schema reading other than the Length declared.
MALFORMED = {
    # the issue's HEARTBEAT value, a zero Length and then a header past the area
    'five zero octets': (bytes(5), bytes(5)),
    # too short for an item header, as a final INIT or an ABORT of Length 5 is
    'one octet': (b'\x01', b'\x01'),
    'a Length below the item header': (b'\x3f\xff\x00\x02', b'\x3f\xff\x00\x02'),
    'a Length into the chunk padding': (b'\x3f\xff\x00\x07z', b'\x3f\xff\x00\x07z'),
    'a Length past the chunk': (b'\x3f\xff\x00\x0cabcd', b'\x3f\xff\x00\x0cabcd'),
}

#: An IPv4 Address parameter (section 3.3.2.1.1) and a Stale Cookie cause (section
#: 3.3.10.3) each declaring 12 octets, of which the schema reads 8: read by the Length,
#: the surplus kept (#3259), rather than kept raw.
SURPLUS = (b'\x00\x05\x00\x0c' + bytes(8), b'\x00\x03\x00\x0c' + bytes(8))


def chunk(kind: int, value: bytes) -> bytes:
    """A chunk of type ``kind`` and value ``value``, zero-padded (RFC 9260, section 3.2)."""
    octets = struct.pack('!BBH', kind, 0, 4 + len(value)) + value
    return octets + bytes(-len(octets) % 4)


def data(tsn: int, payload: bytes) -> bytes:
    """A DATA chunk (RFC 9260, section 3.3.1) with B set, on stream 1, SSN 7 and PPID 60, padded."""
    octets = struct.pack('!BBHIHHI', 0, 0x02, 16 + len(payload), tsn, 1, 7, 60) + payload
    return octets + bytes(-len(octets) % 4)


def nested(name: str, area: bytes = bytes(5)) -> bytes:
    """The ``name`` chunk of :data:`NESTED`, its list area ``area``, padded."""
    code, _, fixed = NESTED[name]
    return chunk(code, fixed + area)


#: The issue's chunks: DATA with B set, TSN 3 and ``q``, then a HEARTBEAT whose
#: 5-octet value is all zeros, of Length 9 and three pad octets.
REPRO = COMMON + data(3, b'q') + chunk(4, bytes(5))


def cuts(whole: bytes, width: int) -> 'list[tuple[int, bytes]]':
    """Pad octets kept and octets, for ``whole`` and for every cut of its last ``width``."""
    return [(kept, whole[:len(whole) - width + kept]) for kept in range(width + 1)]


def parse(raw: bytes) -> 'Any':
    """``raw`` parsed as a whole SCTP packet, with no warning and nothing logged."""
    from pcapkit.protocols.transport.sctp.protocol import SCTP

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        proto = SCTP(raw, len(raw))
    assert not caught, [str(item.message) for item in caught]
    return proto


def chunks(proto: 'Any') -> 'list[Any]':
    """Every chunk of ``proto``, in order."""
    return [value for (_, value) in proto.info.chunks.items(multi=True)]


class SCTPParametersWithinChunkTests(unittest.TestCase):
    """Each nested list is read within its chunk's Length, and kept raw where it does not parse."""

    def assert_rebuilds(self, proto: 'Any', raw: bytes) -> None:
        """``proto`` rebuilds ``raw`` from its header, its data model and that model's dict."""
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        self.assertEqual(bytes(proto.__header__).hex(), raw.hex())
        self.assertEqual(proto.__header__.pack().hex(), raw.hex())
        self.assertEqual(SCTP.from_data(proto.info).data.hex(), raw.hex())
        self.assertEqual(SCTP.from_data(proto.info.to_dict()).data.hex(), raw.hex())

    def test_issue_3221_repro(self) -> None:
        from pcapkit.const.sctp.chunk import Chunk

        for (kept, raw) in cuts(REPRO, 3):
            with self.subTest(kept=kept):
                with self.assertNoLogs('pcapkit', level='DEBUG'):
                    proto = parse(raw)
                first, heartbeat = chunks(proto)
                self.assertEqual((first.type, first.tsn, first.flags.B, first.data),
                                 (Chunk.Payload_Data, 3, True, b'q'))
                self.assertEqual((heartbeat.type, heartbeat.length, heartbeat.parameters),
                                 (Chunk.Heartbeat_Request, 9, bytes(5)))
                # the padding is recorded only where the cut left it short (#1474)
                self.assertEqual(heartbeat.get('padding'), None if kept == 3 else bytes(kept))
                self.assertEqual(proto.ppid, 60)
                self.assert_rebuilds(proto, raw)

    def test_the_padding_after_a_raw_area_is_kept_as_captured(self) -> None:
        # the receiver ignores the padding (RFC 9260, section 3.2), and the rebuild keeps it (#1223)
        raw = COMMON + struct.pack('!BBH', 4, 0, 9) + bytes(5) + b'\xff\x00\xee' + data(3, b'q')
        proto = parse(raw)
        heartbeat, _ = chunks(proto)
        self.assertEqual((heartbeat.parameters, heartbeat.padding), (bytes(5), b'\xff\x00\xee'))
        self.assert_rebuilds(proto, raw)

    def test_a_whole_parameter_cut_the_same_way_still_parses(self) -> None:
        from pcapkit.const.sctp.parameter import Parameter

        raw = COMMON + data(3, b'q') + chunk(4, struct.pack('!HH', 1, 5) + b'z')
        for (kept, cut) in cuts(raw, 3):
            with self.subTest(kept=kept):
                proto = parse(cut)
                info = chunks(proto)[-1].parameters[Parameter.Heartbeat_Info]
                self.assertEqual(info.info, b'z')
                self.assertEqual(info.get('padding'), None if kept == 3 else bytes(kept))
                self.assert_rebuilds(proto, cut)

    def test_a_malformed_area_is_kept_raw_in_every_nested_chunk(self) -> None:
        from pcapkit.const.sctp.chunk import Chunk

        for name, (code, field, fixed) in NESTED.items():
            for case, areas in MALFORMED.items():
                area = areas[0 if field == 'parameters' else 1]
                last = chunk(code, fixed + area)
                width = -(4 + len(fixed) + len(area)) % 4
                for shape, ahead, behind in (('alone', b'', b''), ('after DATA', data(3, b'q'), b''),
                                             ('before DATA', b'', data(3, b'q'))):
                    whole = COMMON + ahead + last + behind
                    for (kept, raw) in cuts(whole, width) if not behind else [(width, whole)]:
                        with self.subTest(chunk=name, case=case, shape=shape, kept=kept):
                            with self.assertNoLogs('pcapkit', level='DEBUG'):
                                proto = parse(raw)
                            parsed = chunks(proto)
                            target = parsed[1 if ahead else 0]
                            self.assertEqual(target.type, Chunk(code))
                            self.assertEqual(target[field], area)
                            if ahead or behind:
                                self.assertEqual(len(parsed), 2)
                                self.assertEqual(proto.ppid, 60)
                            self.assert_rebuilds(proto, raw)

    def test_a_length_the_schema_reads_otherwise_is_read_by_it(self) -> None:
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        for name, (code, field, fixed) in NESTED.items():
            area = SURPLUS[0 if field == 'parameters' else 1]
            raw = COMMON + chunk(code, fixed + area)
            with self.subTest(chunk=name):
                with self.assertWarnsRegex(Warning, 'has an option whose Length disagrees with its fields'):
                    proto = SCTP(raw, len(raw))
                item, = chunks(proto)[0][field].values()
                self.assertEqual(item['__declared__'], area)
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    self.assert_rebuilds(proto, raw)

    def test_an_init_kept_raw_keeps_its_fixed_fields(self) -> None:
        for name in ('INIT', 'INIT ACK'):
            with self.subTest(chunk=name):
                init, = chunks(parse(COMMON + nested(name)))
                self.assertEqual((init.length, init.init_tag, init.a_rwnd, init.outbound_streams,
                                  init.inbound_streams, init.init_tsn, init.parameters),
                                 (25, 0xAABBCCDD, 65536, 10, 10, 1, bytes(5)))

    def test_an_item_its_reader_refuses_keeps_the_list_raw(self) -> None:
        from pcapkit.corekit.schema.short_read import cut_at

        # a Missing Mandatory Parameter cause (RFC 9260, section 3.3.10.2) counting five
        # missing parameters, of which its Length of 10 holds one
        area = struct.pack('!HHIH', 2, 10, 5, 7)
        for name in ('ABORT', 'ERROR'):
            last = nested(name, area)
            for shape, ahead, behind in (('alone', b'', b''), ('before DATA', b'', data(3, b'q'))):
                whole = COMMON + ahead + last + behind
                for (kept, raw) in cuts(whole, 2) if not behind else [(2, whole)]:
                    with self.subTest(chunk=name, shape=shape, kept=kept):
                        with self.assertNoLogs('pcapkit', level='DEBUG'):
                            proto = parse(raw)
                        target = chunks(proto)[0]
                        self.assertEqual(target.error, area)
                        self.assertEqual(target.get('padding'), None if kept == 2 else bytes(kept))
                        # keep_raw records the short padding as a capture cut (#3890)
                        record = cut_at(proto.__header__.chunks[0])
                        self.assertEqual(None if record is None else (*record, record.cause),
                                         None if kept == 2 else ('padding', kept, 'capture'))
                        self.assert_rebuilds(proto, raw)

    def test_make_takes_the_raw_octets(self) -> None:
        from pcapkit.const.sctp.chunk import Chunk
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        for name, (code, field, fixed) in NESTED.items():
            for area in (b'', b'\x01', bytes(5), b'\x3f\xff\x00\x02'):
                with self.subTest(chunk=name, area=area):
                    made = SCTP.from_fields(srcport=2905, dstport=38412, vtag=0x1234ABCD, chksum=bytes(4),
                                            chunks=[(Chunk(code), {field: area})]).data
                    self.assertEqual(made[12 + 4 + len(fixed):].hex(), (area + bytes(-len(area) % 4)).hex())
                    self.assertEqual(int.from_bytes(made[14:16], 'big'), 4 + len(fixed) + len(area))
                    again = SCTP.from_data(parse(made).info).data
                    self.assertEqual(again.hex(), made.hex())

    def test_a_short_raw_chunk_ahead_of_another_pads_in_full(self) -> None:
        # only the end of a packet may be short of its padding (#1474)
        from pcapkit.corekit.multidict import OrderedMultiDict
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        short = parse(REPRO[:-2]).info.chunks
        kept = OrderedMultiDict()  # type: OrderedMultiDict
        for (code, value) in list(short.items(multi=True))[::-1]:
            kept.add(code, value)
        made = SCTP.from_fields(srcport=2905, dstport=38412, vtag=0x1234ABCD, chksum=bytes(4),
                                chunks=kept).data
        self.assertEqual(made.hex(), (COMMON + chunk(4, bytes(5)) + data(3, b'q')).hex())

    def test_the_list_field_on_its_own(self) -> None:
        from pcapkit.protocols.transport.sctp.schema import HeartbeatChunk

        packet = {'length': 9, '__length__': 8}
        field = HeartbeatChunk.__fields__['parameters'](packet)
        self.assertEqual(field.base, 4)
        for via in ('bytes', 'stream'):
            with self.subTest(via=via):
                buffer = bytes(8) if via == 'bytes' else io.BytesIO(bytes(8) + b'tail')
                self.assertEqual(field.unpack(buffer, dict(packet)), [bytes(5)])
                self.assertEqual(field.option_padding, 3)
                if isinstance(buffer, io.BytesIO):
                    self.assertEqual(buffer.tell(), 0)


if __name__ == '__main__':
    unittest.main()
