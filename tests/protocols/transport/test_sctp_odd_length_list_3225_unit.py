# -*- coding: utf-8 -*-
"""SCTP refuses a Length leaving part of a two- or four-octet list value with
``ProtocolError`` (GitHub issue #3225).

A Supported Address Types parameter (RFC 9260, section 3.3.2.1.5) lists two-octet address
types after its four-octet header, and a Missing Mandatory Parameter cause (section
3.3.10.2) lists two-octet parameter types after its eight; a SACK chunk (section 3.3.4)
lists four-octet duplicate TSNs after its gap ack blocks. Where the Length leaves part of
a value, each list refuses it with ``ProtocolError``, so a parameter or cause keeps its
chunk's list raw through #3221's fallback and the packet parses, and a SACK chunk is
refused, as its reader refuses a Length its counts do not give.

Every case builds its own octets, so this belongs to the unit tier.

"""
from __future__ import annotations

import struct
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import reimport_once_per_class
from tests.foundation import _roundtrip as wire

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a per-protocol field-by-field table.
__tier__ = 'LATEST'

#: SCTP common header: ports 2905 and 38412, verification tag 0x1234abcd, zero checksum.
COMMON = struct.pack('!HHII', 2905, 38412, 0x1234ABCD, 0)
#: INIT and INIT ACK fixed fields (RFC 9260, sections 3.3.2 and 3.3.3).
INIT_FIXED = struct.pack('!IIHHI', 0xAABBCCDD, 65536, 10, 10, 1)

#: The issue's parameter: Supported Address Types of Length 7, IPv6 Address (6) and one
#: octet of a second type.
ODD_TYPES = bytes.fromhex('000c0007000600')

#: Parameter areas holding a Supported Address Types parameter whose Length leaves part of
#: a type, by name: the Length declared, then the octets after its header.
PARAMETERS = {
    'Length 5': bytes.fromhex('000c0005') + b'\x00',
    'Length 7': ODD_TYPES,
    'Length 9': bytes.fromhex('000c0009') + bytes.fromhex('0005000600'),
    # an IPv4 Address parameter ahead of it, whole
    'Length 7 after IPv4 Address': bytes.fromhex('00050008c0000201') + ODD_TYPES,
}

#: Cause areas holding a Missing Mandatory Parameter cause whose Length leaves part of a
#: type, by name: the count is at least the halves its Length holds.
CAUSES = {
    'Length 9, one counted': struct.pack('!HHI', 2, 9, 1) + b'\x00',
    'Length 11, two counted': struct.pack('!HHI', 2, 11, 2) + bytes.fromhex('000600'),
    'Length 13, a hundred counted': struct.pack('!HHI', 2, 13, 100) + bytes.fromhex('0005000600'),
}

#: The chunks carrying a parameter or cause list, by name: type, list field, fixed fields
#: after the four-octet chunk header, and the areas.
NESTED = {
    'INIT': (1, 'parameters', INIT_FIXED, PARAMETERS),
    'INIT ACK': (2, 'parameters', INIT_FIXED, PARAMETERS),
    'ABORT': (6, 'error', b'', CAUSES),
    'ERROR': (9, 'error', b'', CAUSES),
}


def chunk(kind: int, value: bytes, flags: int = 0) -> bytes:
    """A chunk of type ``kind`` and value ``value``, zero-padded (RFC 9260, section 3.2)."""
    octets = struct.pack('!BBH', kind, flags, 4 + len(value)) + value
    return octets + bytes(-len(octets) % 4)


def data(tsn: int, payload: bytes) -> bytes:
    """A DATA chunk (RFC 9260, section 3.3.1) with B set, on stream 1, SSN 7 and PPID 60, padded."""
    octets = struct.pack('!BBHIHHI', 0, 0x02, 16 + len(payload), tsn, 1, 7, 60) + payload
    return octets + bytes(-len(octets) % 4)


def sack(gaps: int, dups: int, tail: bytes) -> bytes:
    """A SACK chunk (RFC 9260, section 3.3.4) counting ``gaps`` and ``dups``, ``tail`` after
    its fixed fields."""
    return chunk(3, struct.pack('!IIHH', 7, 65536, gaps, dups) + tail)


#: The issue's chunk: an INIT whose only parameter is :data:`ODD_TYPES`, of Length 27 and
#: one pad octet.
REPRO = COMMON + chunk(1, INIT_FIXED + ODD_TYPES)


def cuts(whole: bytes, width: int) -> 'list[tuple[int, bytes]]':
    """Pad octets kept and octets, for ``whole`` and for every cut of its last ``width``."""
    return [(kept, whole[:len(whole) - width + kept]) for kept in range(width + 1)]


def parse(raw: bytes) -> 'Any':
    """``raw`` parsed as a whole SCTP packet, with no warning."""
    from pcapkit.protocols.transport.sctp.protocol import SCTP

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        proto = SCTP(raw, len(raw))
    assert not caught, [str(item.message) for item in caught]
    return proto


def chunks(proto: 'Any') -> 'list[Any]':
    """Every chunk of ``proto``, in order."""
    return [value for (_, value) in proto.info.chunks.items(multi=True)]


class SCTPOddLengthListTests(unittest.TestCase):
    """A Length leaving part of a list value is refused with ``ProtocolError``."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def assert_rebuilds(self, proto: 'Any', raw: bytes) -> None:
        """``proto`` rebuilds ``raw`` from its header, its data model and that model's dict."""
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        self.assertEqual(bytes(proto.__header__).hex(), raw.hex())
        self.assertEqual(proto.__header__.pack().hex(), raw.hex())
        self.assertEqual(SCTP.from_data(proto.info).data.hex(), raw.hex())
        self.assertEqual(SCTP.from_data(proto.info.to_dict()).data.hex(), raw.hex())

    def test_issue_3225_repro(self) -> None:
        from pcapkit.const.sctp.chunk import Chunk

        for (kept, raw) in cuts(REPRO, 1):
            with self.subTest(kept=kept):
                with self.assertNoLogs('pcapkit', level='DEBUG'):
                    proto = parse(raw)
                init, = chunks(proto)
                self.assertEqual((init.type, init.length, init.init_tag, init.init_tsn, init.parameters),
                                 (Chunk.Initiation, 27, 0xAABBCCDD, 1, ODD_TYPES))
                # the padding is recorded only where the cut left it short (#1474)
                self.assertEqual(init.get('padding'), None if kept == 1 else b'')
                self.assert_rebuilds(proto, raw)

    def test_a_malformed_list_is_kept_raw_in_every_nested_chunk(self) -> None:
        from pcapkit.const.sctp.chunk import Chunk

        for name, (code, field, fixed, areas) in NESTED.items():
            for case, area in areas.items():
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
                            self.assertEqual((target.type, target.length),
                                             (Chunk(code), 4 + len(fixed) + len(area)))
                            self.assertEqual(target[field], area)
                            if ahead or behind:
                                self.assertEqual(len(parsed), 2)
                                self.assertEqual(proto.ppid, 60)
                            self.assert_rebuilds(proto, raw)

    def test_a_list_past_a_cut_pad_is_kept_raw(self) -> None:
        # a parameter or cause whose Length runs past its chunk's, which holds an odd part of
        # its list, so the data ends inside a value where the chunk's pad is cut
        for name, area in (('INIT', bytes.fromhex('000c0008000600')),
                           ('ERROR', struct.pack('!HHI', 2, 12, 2) + bytes.fromhex('000600'))):
            code, field, fixed, _ = NESTED[name]
            for (kept, raw) in cuts(COMMON + chunk(code, fixed + area), 1):
                with self.subTest(chunk=name, kept=kept):
                    with self.assertNoLogs('pcapkit', level='DEBUG'):
                        proto = parse(raw)
                    target, = chunks(proto)
                    self.assertEqual(target[field], area)
                    self.assert_rebuilds(proto, raw)

    def test_whole_lists_are_the_control(self) -> None:
        from pcapkit.const.sctp.cause_code import CauseCode
        from pcapkit.const.sctp.parameter import Parameter

        init, = chunks(parse(COMMON + chunk(1, INIT_FIXED + bytes.fromhex('000c000800050006'))))
        types = init.parameters[Parameter.Supported_Address_Types]
        self.assertEqual((types.length, types.types), (8, (Parameter.IPv4_Address, Parameter.IPv6_Address)))
        error, = chunks(parse(COMMON + chunk(9, struct.pack('!HHI', 2, 10, 1) + b'\x00\x07')))
        missing = error.error[CauseCode.Missing_Mandatory_Parameter]
        self.assertEqual((missing.length, missing.num, missing.types), (10, 1, (Parameter.State_Cookie,)))
        ack, = chunks(parse(COMMON + sack(1, 1, struct.pack('!HHI', 2, 3, 9))))
        self.assertEqual((ack.length, [(block.start, block.end) for block in ack.gap_blocks], ack.dup_tsn),
                         (24, [(2, 3)], (9,)))

    def test_make_takes_the_raw_octets_back(self) -> None:
        from pcapkit.const.sctp.chunk import Chunk
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        init = {'init_tag': 0xAABBCCDD, 'a_rwnd': 65536, 'outbound_streams': 10,
                'inbound_streams': 10, 'init_tsn': 1}
        for name, (code, field, fixed, areas) in NESTED.items():
            for case, area in areas.items():
                with self.subTest(chunk=name, case=case):
                    fields = dict(init if fixed else {}, **{field: area})
                    made = SCTP.from_fields(srcport=2905, dstport=38412, vtag=0x1234ABCD, chksum=bytes(4),
                                            chunks=[(Chunk(code), fields)]).data
                    self.assertEqual(made.hex(), (COMMON + chunk(code, fixed + area)).hex())
                    proto = parse(made)
                    self.assertEqual(chunks(proto)[0][field], area)
                    self.assertEqual(SCTP.from_data(proto.info).data.hex(), made.hex())

    def test_a_sack_leaving_part_of_a_duplicate_tsn_is_refused(self) -> None:
        # its Length gives no whole number of duplicate TSNs, which the list refuses ahead
        # of its reader's check of 16 + 4N + 4M
        from pcapkit.utilities.exceptions import ProtocolError

        for gaps, dups, tail in ((0, 1, b'\x00\x02'), (0, 1, b'\x00\x02\x00'), (1, 1, bytes(6)),
                                 (1, 2, bytes(7)), (0, 3, bytes(9))):
            raw = COMMON + sack(gaps, dups, tail)
            length = 16 + len(tail)
            with self.subTest(gaps=gaps, dups=dups, length=length):
                with self.assertLogs('pcapkit', level='DEBUG') as logs:
                    with self.assertRaises(ProtocolError) as context:
                        parse(raw)
                self.assertEqual(str(context.exception),
                                 f'SCTP: [Chunk 3] invalid length: {length}, '
                                 'not a whole number of 4-octet entries')
                self.assertEqual([line for line in logs.output if 'FieldValueError' in line], [])

    def test_a_sack_refused_under_ipv4_is_quiet(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.misc.raw.protocol import Raw

        # control: part of a gap ack block, which its reader refuses
        for case, gaps, dups in (('part of a duplicate TSN', 0, 1), ('part of a gap ack block', 1, 0)):
            raw = wire.ipv4(COMMON + sack(gaps, dups, b'\x00\x02\x00') + data(3, b'q'), proto=132)
            with self.subTest(case=case):
                with self.assertNoLogs('pcapkit', level='DEBUG'):
                    ipv4 = IPv4(raw, len(raw))
                self.assertIsInstance(ipv4.payload, Raw)
                self.assertEqual(IPv4.from_data(ipv4.info).data.hex(), raw.hex())

    def test_each_list_names_itself_in_the_refusal(self) -> None:
        # the shared ``pcapkit.corekit.schema.entries.whole_entries`` refuses the length, and
        # each list names its parameter or cause as SCTP's other refusals do (#3238)
        from pcapkit.protocols.transport.sctp.schema import (MissingMandatoryParameterCause,
                                                             SupportedAddressTypesParameter)
        from pcapkit.utilities.exceptions import ProtocolError

        for schema, octets, error in (
            (SupportedAddressTypesParameter, ODD_TYPES + b'\x00',
             'SCTP: [Param 12] invalid length: 7, not a whole number of 2-octet entries'),
            (MissingMandatoryParameterCause, CAUSES['Length 11, two counted'] + b'\x00',
             'SCTP: [Cause 2] invalid length: 11, not a whole number of 2-octet entries'),
        ):
            with self.subTest(schema=schema.__name__):
                with self.assertRaises(ProtocolError) as context:
                    schema.unpack(octets, len(octets), {})
                self.assertEqual(str(context.exception), error)

    def test_the_schema_on_its_own_refuses_the_length(self) -> None:
        from pcapkit.protocols.transport.sctp.schema import (MissingMandatoryParameterCause,
                                                             SupportedAddressTypesParameter)
        from pcapkit.utilities.exceptions import FieldValueError, ProtocolError

        for schema, octets in ((SupportedAddressTypesParameter, ODD_TYPES + b'\x00'),
                               (MissingMandatoryParameterCause, CAUSES['Length 11, two counted'] + b'\x00')):
            with self.subTest(schema=schema.__name__):
                with self.assertRaises(ProtocolError) as context:
                    schema.unpack(octets, len(octets), {})
                self.assertNotIsInstance(context.exception, FieldValueError)


if __name__ == '__main__':
    unittest.main()
