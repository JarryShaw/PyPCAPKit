# -*- coding: utf-8 -*-
"""A fresh IGMPv3 group record with Auxiliary Data is refused, and builds as its Aux Data Len says (GitHub issue #3487).

RFC 3376 section 4.2.10 has a sender set a group record's Aux Data Len to zero and include no
Auxiliary Data, and a receiver ignore any. A construction is a sender, so a fresh one with a
non-zero ``aux_data_len`` or any ``aux_data`` is refused unset and under ``dpkt``, as the owner
ruled on #3453 for an MLDv2 Report's Additional Data, while a parse, its rebuild and a layer
parsed inside a construction stay silent and byte-exact. ``dissect_v3_group_record``
(``epan/dissectors/packet-igmp.c``) reads ``adl*4`` octets of Auxiliary Data unflagged, as
tshark 5.0.0 does here, so ``wireshark`` builds it: ``aux_data`` filled out with zeros to the
words ``aux_data_len`` counts and refused past them, so the octets built are those its data
model holds and a parse reads back. ``scapy`` builds it as given (#3459). The Aux Data Len is one
octet, so every value refuses a count past 255 on every build, given or of ``aux_data``'s whole
words, as Scapy 2.8.0 refuses such an ``auxdlen``, and one that is no ``int`` or is a ``bool``.
Every case builds its own octets, so this is the unit tier.

"""
from __future__ import annotations

import importlib.util
import io
import re
import unittest
from typing import TYPE_CHECKING

from tests._support import reimport_once_per_class, skip_unless_pinned
from tests.foundation import _roundtrip as wire
from tests.protocols._rebuild import reported
from tests.protocols.internet.test_igmpv3_report_additional_data_3452_unit import (VALUES, mimic, query, record,
                                                                                   report)
from tests.protocols.internet.test_igmpv3_scapy_aux_data_3459_unit import built

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): one rule of one protocol, case by case, under a process variable.
__tier__ = 'LATEST'

HAS_SCAPY = importlib.util.find_spec('scapy') is not None

#: The values a fresh construction with Auxiliary Data is refused under.
REFUSED = (None, 'dpkt')

#: A record's fields but its Auxiliary Data: 239.0.0.9 from 10.0.0.3, as ``record(1, 9, (3,))``.
FIELDS = {'record_type': 1, 'multicast_address': '239.0.0.9', 'sources': ['10.0.0.3']}

#: Auxiliary Data ``wireshark`` builds, as ``_make_group_record`` takes it, and the octets it
#: builds: the issue's Aux Data Len alone, fewer octets than it counts, as many, and its maximum,
#: given and of ``aux_data``'s whole words.
BUILT = (
    ({'aux_data_len': 1}, bytes(4)),
    ({'aux_data_len': 1, 'aux_data': b'AU'}, b'AU\x00\x00'),
    ({'aux_data_len': 2, 'aux_data': b'AUX!'}, b'AUX!' + bytes(4)),
    ({'aux_data': b'AUX!'}, b'AUX!'),
    ({'aux_data_len': 255}, bytes(1020)),
    ({'aux_data': b'A' * 1020}, b'A' * 1020),
)

#: The maximum of :data:`BUILT`, given and of ``aux_data``'s whole words, and one past it each.
MOST = ({'aux_data_len': 255}, {'aux_data': b'A' * 1020})
PAST_MOST = ({'aux_data_len': 256}, {'aux_data': b'A' * 1024})

#: An Aux Data Len its octet cannot hold, or no ``int``, and the value refused: past 255, given, of
#: ``aux_data``'s whole words, and with octets given, below zero, and not an ``int`` or a ``bool``.
WIDE = (
    ({'aux_data_len': 256}, 256),
    ({'aux_data': b'A' * 1024}, 256),
    ({'aux_data_len': 256, 'aux_data': b'AUX!'}, 256),
    ({'aux_data_len': -1}, -1),
    ({'aux_data_len': 'x'}, 'x'),
    ({'aux_data_len': 1.0}, 1.0),
    ({'aux_data_len': True}, True),
)

#: Auxiliary Data past the words counted, and those words: the issue's eight octets for one word,
#: octets for none, and the issue's three octets alone, of no whole word.
PAST = (
    ({'aux_data_len': 1, 'aux_data': b'AUXDATA!'}, 1),
    ({'aux_data_len': 0, 'aux_data': b'AUX!'}, 0),
    ({'aux_data': b'AUX'}, 0),
)

#: Records with no Auxiliary Data, which every value builds.
NONE = ({}, {'aux_data_len': 0}, {'aux_data': b''}, {'aux_data_len': 0, 'aux_data': b''})


def refused(words: int, octets: int) -> str:
    """What a fresh construction with Auxiliary Data is refused with, unset and under ``dpkt``."""
    return f'IGMPv3: auxiliary data: {words} word(s) counted and {octets} octet(s) given in a group record'


def invalid(value: 'Any') -> str:
    """What an Aux Data Len of :data:`WIDE` is refused with, under every value."""
    return f'IGMPv3: invalid aux_data_len: {value!r}'


def counted(given: 'dict[str, Any]') -> int:
    """The words of Auxiliary Data a record of :data:`BUILT` or :data:`PAST` counts."""
    return given.get('aux_data_len', len(given.get('aux_data', b'')) // 4)


class AuxDataConstructionTests(unittest.TestCase):
    """A group record's Auxiliary Data on a construction, a parse and a rebuild, under each value."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def read(self, raw: bytes, *, framed: bool = True) -> 'tuple[Any, Any, list[str]]':
        """``raw`` read as IGMP, behind IPv4 or on its own, and its reports."""
        from pcapkit.protocols.internet.igmp.protocol import IGMP
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        packet = None
        with reported() as messages:
            if framed:
                frame = wire.ipv4(raw, proto=2)
                packet = IPv4(io.BytesIO(frame), len(frame))
                layer = packet.payload
            else:
                layer = IGMP(io.BytesIO(raw), len(raw))
        self.assertIsInstance(layer, IGMPv3)
        return packet, layer, messages

    def test_a_fresh_construction_with_any_is_refused_unset_and_under_dpkt(self) -> None:
        from pcapkit.protocols.internet.igmp.protocol import IGMP
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.utilities.exceptions import ProtocolError

        for value in REFUSED:
            for given in (*(each for each, _ in BUILT), *(each for each, _ in PAST)):
                message = refused(counted(given), len(given.get('aux_data', b'')))
                for cls, extra in ((IGMPv3, {}), (IGMP, {'version': 3})):
                    with self.subTest(mimic=value, given=given, via=cls.__name__), mimic(value), reported():
                        with self.assertRaisesRegex(ProtocolError, f'^{re.escape(message)}$'):
                            cls.from_fields(type=0x22, records=[{**FIELDS, **given}], **extra)
        # a record with no Auxiliary Data builds, under every value
        for value in (*REFUSED, 'wireshark', 'scapy'):
            for given in NONE:
                with self.subTest(mimic=value, given=given, via=None), mimic(value):
                    with reported() as messages:
                        made = IGMPv3.from_fields(type=0x22, records=[{**FIELDS, **given}])
                    self.assertEqual((bytes(made).hex(), messages), (report(record(1, 9, (3,))).hex(), []))

    def test_parsed_records_given_to_a_construction_hold_to_it(self) -> None:
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.utilities.exceptions import ProtocolError

        raw = report(record(4, 3, (2,), b'AUX!'), record(1, 5, (1,)))
        for value in (*REFUSED, 'wireshark'):
            with self.subTest(mimic=value), mimic(value):
                info = self.read(raw)[1].info
                if value in REFUSED:
                    with reported(), self.assertRaisesRegex(ProtocolError, f'^{re.escape(refused(1, 4))}$'):
                        IGMPv3.from_fields(type=0x22, records=info.records)
                    continue
                with reported() as messages:
                    made = IGMPv3.from_fields(type=0x22, records=info.records)
                self.assertEqual((bytes(made).hex(), messages), (raw.hex(), []))

    def test_a_parse_and_its_rebuild_stay_silent_and_byte_exact(self) -> None:
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        # RFC 3376 section 4.2.10: a receiver ignores Auxiliary Data, so a parse reads it and a rebuild keeps it
        for value in (*REFUSED, 'wireshark'):
            for aux in (b'AUX!', b'AUX!' * 2, bytes(4)):
                raw = report(record(4, 3, (2,), aux), record(1, 5, (1,)))
                for framed in (True, False):
                    with self.subTest(mimic=value, aux=aux.hex(), framed=framed), mimic(value):
                        packet, layer, messages = self.read(raw, framed=framed)
                        self.assertEqual(messages, [])
                        first = layer.info.records[0]
                        self.assertEqual((first.aux_data_len, first.aux_data), (len(aux) // 4, aux))
                        for data in (layer.info, layer.info.to_dict()):
                            with reported() as messages:
                                again = IGMPv3.from_data(data)
                            self.assertEqual((bytes(again).hex(), messages), (raw.hex(), []))
                        if packet is not None:
                            with reported() as messages:
                                again = IPv4.from_data(packet.info)
                            self.assertEqual((bytes(again).hex(), messages), (bytes(packet).hex(), []))
                # and a layer parsed inside a construction reads as a parse
                with self.subTest(mimic=value, aux=aux.hex(), via='IPv4'), mimic(value):
                    with reported() as messages:
                        made = IPv4.from_fields(protocol=2, src='10.0.0.1', dst='224.0.0.22', payload=raw)
                    self.assertEqual((made.payload.info.records[0].aux_data, messages), (aux, []))

    def test_wireshark_builds_the_words_aux_data_len_counts(self) -> None:
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        for given, aux in BUILT:
            raw = report(record(1, 9, (3,), aux))
            with self.subTest(given=given), mimic('wireshark'):
                with reported() as messages:
                    made = IGMPv3.from_fields(type=0x22, records=[{**FIELDS, **given}])
                self.assertEqual((bytes(made).hex(), messages), (raw.hex(), []))
                # its data model holds the octets built, so a parse reads it back and a rebuild is byte-exact
                ours = made.info.records[0]
                self.assertEqual((ours.aux_data_len, ours.aux_data), (len(aux) // 4, aux))
                _, layer, messages = self.read(bytes(made))
                theirs = layer.info.records[0]
                self.assertEqual((theirs.aux_data_len, theirs.aux_data, layer.payload.data, messages),
                                 (ours.aux_data_len, ours.aux_data, b'', []))
                with reported() as messages:
                    again = IGMPv3.from_data(made.info)
                self.assertEqual((bytes(again).hex(), messages), (raw.hex(), []))

    def test_wireshark_refuses_aux_data_past_the_words_counted(self) -> None:
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.utilities.exceptions import ProtocolError

        for given, words in PAST:
            octets = len(given['aux_data'])
            message = f'IGMPv3: invalid aux_data: {octets} octets for {words} word(s)'
            with self.subTest(given=given), mimic('wireshark'), reported():
                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(message)}$'):
                    IGMPv3.from_fields(type=0x22, records=[{**FIELDS, **given}])

    def test_an_aux_data_len_its_octet_cannot_hold_is_refused_under_every_value(self) -> None:
        from pcapkit.protocols.internet.igmpv3.data import GroupRecord
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.utilities.exceptions import ProtocolError

        raw = report(record(1, 5, (1,)), record(4, 3, (2,), b'AUX!'))
        for value in VALUES:
            for given, count in WIDE:
                with self.subTest(mimic=value, given=given), mimic(value), reported():
                    with self.assertRaisesRegex(ProtocolError, f'^{re.escape(invalid(count))}$'):
                        IGMPv3.from_fields(type=0x22, records=[{**FIELDS, **given}])
            # a rebuild too, of a data model edited past it, its record a dict or a GroupRecord
            for kind in (dict, GroupRecord.from_dict):
                with self.subTest(mimic=value, rebuilt=kind.__name__), mimic(value):
                    info = self.read(raw)[1].info.to_dict()
                    info['records'] = (info['records'][0], kind({**info['records'][1].to_dict(), 'aux_data_len': 256}))
                    with reported(), self.assertRaisesRegex(ProtocolError, f'^{re.escape(invalid(256))}$'):
                        IGMPv3.from_data(info)
        # while ``scapy`` builds 255, as Scapy does, given or of ``aux_data``'s whole words (#3459)
        for given in MOST:
            with self.subTest(mimic='scapy', given=given), mimic('scapy'):
                with reported() as messages:
                    made = IGMPv3.from_fields(type=0x22, records=[{**FIELDS, **given}])
                self.assertEqual((bytes(made).hex(), bytes(made)[9], messages), (built(given).hex(), 255, []))

    def test_only_the_last_record_carrying_it(self) -> None:
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.utilities.exceptions import ProtocolError

        raw = report(record(1, 5, (1,)), record(4, 3, (2,), b'AUX!'))
        fields = [{'record_type': 1, 'multicast_address': '239.0.0.5', 'sources': ['10.0.0.1']},
                  {'record_type': 4, 'multicast_address': '239.0.0.3', 'sources': ['10.0.0.2'], 'aux_data': b'AUX!'}]
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                # a parse reads it on the last record alone, and rebuilds it as read; Scapy 2.8.0 reads it
                # past the last record as the Report's payload (#3459)
                _, layer, messages = self.read(raw)
                aux, payload = (b'', b'AUX!') if value == 'scapy' else (b'AUX!', b'')
                self.assertEqual(([each.aux_data for each in layer.info.records], layer.payload.data, messages),
                                 ([b'', aux], payload, []))
                with reported() as messages:
                    again = IGMPv3.from_data(layer.info)
                self.assertEqual((bytes(again).hex(), messages), (raw.hex(), []))
                if value in REFUSED:
                    with reported(), self.assertRaisesRegex(ProtocolError, f'^{re.escape(refused(1, 4))}$'):
                        IGMPv3.from_fields(type=0x22, records=fields)
                    continue
                with reported() as messages:
                    made = IGMPv3.from_fields(type=0x22, records=fields)
                self.assertEqual((bytes(made).hex(), messages), (raw.hex(), []))

    def test_a_query_takes_no_group_records(self) -> None:
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        # ``records`` is a Report's alone (RFC 3376 section 4.1), so a Query builds as without them
        fields = {'type': 0x11, 'max_resp_code': 0x64, 'qrv': 2, 'qqic': 125, 'sources': ['10.0.0.1']}
        for value in VALUES:
            for records in (None, [{**FIELDS, 'aux_data': b'AUX!'}], [{**FIELDS, 'aux_data_len': 256}]):
                with self.subTest(mimic=value, records=records), mimic(value):
                    with reported() as messages:
                        made = IGMPv3.from_fields(**fields, records=records)
                    self.assertEqual((bytes(made).hex(), messages), (query(1).hex(), []))


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(unittest.TestCase):
    """Scapy itself builds an ``auxdlen`` of 255 and refuses one past it, as the ``scapy`` row has it."""

    def setUp(self) -> None:
        from scapy import VERSION

        reimport_once_per_class(self)
        skip_unless_pinned(self, 'scapy', VERSION)

    def test_scapy_refuses_an_auxdlen_past_255(self) -> None:
        from scapy.layers.igmp import IGMPv3_MR, IGMPv3_MR_Group
        from scapy.packet import Raw

        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.utilities.exceptions import ProtocolError

        for given in (*MOST, *PAST_MOST):
            aux = given.get('aux_data', b'')
            group = IGMPv3_MR_Group(rtype=1, auxdlen=counted(given), maddr='239.0.0.9', srcaddrs=['10.0.0.3'])
            theirs = IGMPv3_MR(records=[group / Raw(aux) if aux else group])
            with self.subTest(given=given), mimic('scapy'), reported():
                if given in MOST:
                    made = IGMPv3.from_fields(type=0x22, records=[{**FIELDS, **given}])
                    self.assertEqual(bytes(made).hex(), bytes(theirs).hex())
                    continue
                # its ``ByteField`` packs no more, nor pcapkit's under ``scapy``
                with self.assertRaisesRegex(ValueError, "'B' format requires 0 <= number <= 255"):
                    bytes(theirs)
                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(invalid(256))}$'):
                    IGMPv3.from_fields(type=0x22, records=[{**FIELDS, **given}])


if __name__ == '__main__':
    unittest.main()
