# -*- coding: utf-8 -*-
"""A fresh MLDv2 Report construction with Additional Data is refused, as RFC 9777 has a sender include none (GitHub issue #3453).

RFC 9777 section 5.2.12 has a sender include no octets past a Report's last Multicast
Address Record, and a receiver ignore them. So, as the owner ruled on #3453, a fresh
construction holding them is refused unset and under ``dpkt``, whether it is given a
``data``, the octets of the message body or a parsed data model, and under ``wireshark``
where they are no whole number of records, as ``dissect_mldrv2`` (``epan/dissectors/
packet-icmpv6.c``) reads records to the end of the message and tshark 5.0.0 ends each case
``TAILS`` marks "Malformed Packet": a value its RFC refuses and its engine flags is refused
on a fresh construction (#3316). Whole records ``wireshark`` builds, as tshark reads them
unflagged as further records, and ``scapy`` builds them all, as ``TheInstalledScapyTests``
checks Scapy 2.8.0 does. A parse, a rebuild of a parsed Report and a layer parsed inside a
construction stay byte-exact, and silent unset and under ``dpkt``. A ``data`` holding
records Number of Records counts past those given holds no Additional Data, and builds.
Every case builds its own octets, so this is the unit tier.

"""
from __future__ import annotations

import io
import ipaddress
import re
import unittest
from typing import TYPE_CHECKING

from tests._support import reimport_once_per_class, skip_unless_pinned
from tests.protocols._rebuild import reported
from tests.protocols.internet.test_icmpv6_mld_2812_unit import SOURCE_1, SOURCE_2
from tests.protocols.internet.test_icmpv6_mld_2812_unit import ipv6 as mld_ipv6
from tests.protocols.internet.test_icmpv6_mldv2_report_additional_data_3434_unit import (TAILS, additional,
                                                                                          once)
from tests.protocols.internet.test_icmpv6_scapy_address_lists_3407_unit import HAS_SCAPY, mimic
from tests.protocols.internet.test_icmpv6_scapy_report_sources_3414_unit import leading, record, report

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): one rule of one protocol, case by case, under a process variable.
__tier__ = 'LATEST'

#: Every value of ``PCAPKIT_MIMIC``.
VALUES = (None, 'dpkt', 'wireshark', 'scapy')

#: The values a fresh construction with Additional Data is refused under, whatever it holds.
REFUSED = (None, 'dpkt')

#: The records ahead of it, as fields: none, one, and two, the first with a word of
#: Auxiliary Data.
FIELDS = (
    [],
    [{'multicast_address': 'ff02::1:3', 'sources': [SOURCE_1]}],
    [{'record_type': 4, 'aux_data': b'AUX!', 'multicast_address': 'ff02::1:3', 'sources': [SOURCE_2]},
     {'multicast_address': 'ff02::1:3', 'sources': [SOURCE_1]}],
)


def octets(fields: 'list[dict[str, Any]]', value: 'Optional[str]') -> 'tuple[bytes, ...]':
    """The records ``fields`` builds, the first of two as ``value`` counts its Aux Data Len (#3435)."""
    return ((), (record(1, SOURCE_1),), (leading(value), record(1, SOURCE_1)))[len(fields)]


def refused(tail: int, records: int) -> str:
    """What a fresh construction with ``tail`` octets past ``records`` records is refused with."""
    return f'ICMPv6: [TypeNo 143] additional data: {tail} octet(s) past the {records} record(s)'


def refusal(value: 'Optional[str]', tail: bytes, malformed: bool, records: int) -> 'Optional[str]':
    """What a fresh construction under ``value`` is refused with, if it is, ``malformed`` as :data:`TAILS` has it."""
    if value in REFUSED:
        return refused(len(tail), records)
    # tshark 5.0.0 ends the frame "Malformed Packet" past the records it reads from them (#3316)
    return additional(len(tail), records) if value == 'wireshark' and malformed else None


class SenderTests(unittest.TestCase):
    """A fresh construction with Additional Data, and a parse and a rebuild of one, under each value."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_a_fresh_construction_is_refused_unless_its_engine_reads_it_unflagged(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for value in VALUES:
            for fields in FIELDS:
                for tail, malformed in TAILS:
                    raw = report(*octets(fields, value)) + tail
                    with mimic(value), reported() as parsed:
                        info = ICMPv6(io.BytesIO(raw), len(raw)).info
                    refusing = refusal(value, tail, malformed, len(fields))
                    # ``from_fields`` given the data model a parse read is a fresh construction, and
                    # ``from_data`` the rebuild, which stays byte-exact, reporting what the parse did
                    bodies = {'fields': {'flags': 0x8000, 'records': fields, 'data': tail},
                              'octets': raw[4:], 'parsed': info}
                    for given, body in bodies.items():
                        with self.subTest(mimic=value, records=len(fields), tail=tail.hex(), given=given), \
                                mimic(value):
                            if refusing is not None:
                                message = f'^{re.escape(refusing)}$'
                                with self.assertRaisesRegex(ProtocolError, message), reported():
                                    ICMPv6.from_fields(type=143, checksum=b'\xab\xcd', body=body)
                                if given == 'fields':
                                    with self.assertRaisesRegex(ProtocolError, message), reported():
                                        object.__new__(ICMPv6).make(type=143, checksum=b'\xab\xcd', body=body)
                                continue
                            with reported() as messages:
                                made = ICMPv6.from_fields(type=143, checksum=b'\xab\xcd', body=body)
                            self.assertEqual((bytes(made).hex(), messages), (raw.hex(), []))
                    with self.subTest(mimic=value, records=len(fields), tail=tail.hex(), given='rebuild'), \
                            mimic(value), reported() as messages:
                        again = ICMPv6.from_data(info)
                    self.assertEqual((bytes(again).hex(), messages), (raw.hex(), parsed))
                    warned = value == 'wireshark' and malformed
                    self.assertEqual(parsed, once(additional(len(tail), len(fields))) if warned else [])
                    # without them it builds
                    with self.subTest(mimic=value, records=len(fields), tail=None), mimic(value), \
                            reported() as messages:
                        made = ICMPv6.from_fields(type=143, checksum=b'\xab\xcd',
                                                  body={'flags': 0x8000, 'records': fields})
                    self.assertEqual((bytes(made).hex(), messages), (report(*octets(fields, value)).hex(), []))

    def test_a_parse_and_a_rebuild_stay_silent_and_exact(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for value in REFUSED:
            for fields in FIELDS:
                for tail, _ in TAILS:
                    raw = report(*octets(fields, value)) + tail
                    with self.subTest(mimic=value, records=len(fields), tail=tail.hex()), mimic(value):
                        with reported() as messages:
                            layer = ICMPv6(io.BytesIO(raw), len(raw))
                            frame = mld_ipv6(raw, len(raw))
                            packet = IPv6(io.BytesIO(frame), len(frame))
                        # RFC 9777 section 5.2.12: a receiver ignores them
                        self.assertEqual(messages, [])
                        self.assertEqual((layer.info.data, packet.payload.info.data), (tail, tail))
                        for data in (layer.info, layer.info.to_dict()):
                            with reported() as messages:
                                again = ICMPv6.from_data(data)
                            self.assertEqual((bytes(again).hex(), messages), (raw.hex(), []))
                        with reported() as messages:
                            again = IPv6.from_data(packet.info)
                        self.assertEqual((bytes(again).hex(), messages), (frame.hex(), []))
                        # a layer parsed inside a construction reads as a parse
                        with reported() as messages:
                            made = IPv6.from_fields(next=58, hop_limit=1, src='fe80::1', dst='ff02::16', payload=raw)
                        self.assertEqual((made.payload.info.data, messages), (tail, []))

    def test_records_counted_past_those_given_are_no_additional_data(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        given = [{'multicast_address': 'ff02::1:3', 'sources': [SOURCE_1]}]
        cases = (
            # the records given, their octets, and a ``data`` holding the records counted past them
            (2, given, record(1, SOURCE_1), record(1, SOURCE_2)),
            (3, given, record(1, SOURCE_1), record(1, SOURCE_2) + record(0, b'', 1) + b'AUX!'),
            (1, [], b'', record(1, SOURCE_2)),
            # the four sources of the record given, then the second record, of the unspecified address
            (2, [{'num_sources': 4}], bytes([1, 0, 0, 4]) + bytes(16), bytes(84)),
        )
        for count, fields, built, data in cases:
            raw = report(built, count=count) + data
            for value in VALUES:
                with self.subTest(mimic=value, count=count, data=data.hex()), mimic(value):
                    with reported() as messages:
                        made = ICMPv6.from_fields(type=143, checksum=b'\xab\xcd', body={
                            'flags': 0x8000, 'num_records': count, 'records': fields, 'data': data})
                    self.assertEqual((bytes(made).hex(), messages), (raw.hex(), []))
            # the octets past them are Additional Data, of which ``wireshark`` reads 20 as a record
            for tail, malformed in ((b'X', True), (bytes(20), False)):
                body = {'flags': 0x8000, 'num_records': count, 'records': fields, 'data': data + tail}
                for value in VALUES:
                    refusing = refusal(value, tail, malformed, count)
                    with self.subTest(mimic=value, count=count, data=data.hex(), tail=tail.hex()), mimic(value):
                        if refusing is not None:
                            with self.assertRaisesRegex(ProtocolError, f'^{re.escape(refusing)}$'), reported():
                                ICMPv6.from_fields(type=143, checksum=b'\xab\xcd', body=body)
                            continue
                        with reported() as messages:
                            made = ICMPv6.from_fields(type=143, checksum=b'\xab\xcd', body=body)
                        self.assertEqual((bytes(made).hex(), messages), ((raw + tail).hex(), []))


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(unittest.TestCase):
    """Scapy itself builds the octets past the records, as the ``scapy`` row has it."""

    def setUp(self) -> None:
        from scapy import VERSION

        reimport_once_per_class(self)
        skip_unless_pinned(self, 'scapy', VERSION)

    def test_scapy_builds_a_raw_past_the_records(self) -> None:
        from scapy.layers.inet6 import ICMPv6MLDMultAddrRec, ICMPv6MLReport2
        from scapy.packet import Raw

        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for fields in FIELDS[:2]:
            for tail, _ in TAILS:
                records = [ICMPv6MLDMultAddrRec(rtype=1, dst=each['multicast_address'],
                                                sources=[str(ipaddress.IPv6Address(item)) for item in each['sources']])
                           for each in fields]
                theirs = ICMPv6MLReport2(cksum=0xabcd, reserved=0x8000, records=records) / Raw(tail)
                with self.subTest(records=len(fields), tail=tail.hex()), mimic('scapy'), reported() as messages:
                    ours = ICMPv6.from_fields(type=143, checksum=b'\xab\xcd',
                                              body={'flags': 0x8000, 'records': fields, 'data': tail})
                self.assertEqual((bytes(ours).hex(), messages), (bytes(theirs).hex(), []))


if __name__ == '__main__':
    unittest.main()
