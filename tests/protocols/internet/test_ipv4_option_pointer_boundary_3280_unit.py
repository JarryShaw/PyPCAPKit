# -*- coding: utf-8 -*-
"""GitHub issue #3280: an IPv4 option pointer off its boundary is reported as an anomaly.

RFC 791, section 3.1, moves a Record Route, Loose or Strict Source Route pointer by an
address, and a Timestamp pointer by an entry: a 32-bit slot, or an address and
timestamp pair under flags 1 and 3. It is silent on a pointer that misses that
boundary, so, as ruled on #3234, through :func:`pcapkit.utilities.conformance.anomalous`:

* a parse warns once per such option and reads on as before, its slots split by
  whole addresses or entries, and the datagram's payload as its next layer;
* a rebuild from the data model or its dict gives the octets back and reports what the
  parse did;
* a construction from fields builds, the option given as octets, as a schema or in the
  container a parse hands back, and warns as the parse did;
* under ``PCAPKIT_MIMIC=wireshark`` a route pointer is reported, as
  ``dissect_ipopt_record_route`` and ``dissect_ipopt_route`` flag it, and a Timestamp
  pointer is not, as ``dissect_ipopt_timestamp`` only labels it; under ``dpkt`` and
  ``scapy``, which read it silently, nothing is;
* a pointer on its boundary, the full one past the Length included, is never reported;
* parsed on its own, a pointer the cut left as zero is the short read's (#2880).

Each frame is extracted with :func:`pcapkit.extract` from a PCAP savefile built here.
The value is patched where the readers look it up, as ``config.MIMIC``.

"""
from __future__ import annotations

import contextlib
import io
import struct
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import close_extractor, reimport_once_per_class
from tests.foundation import _roundtrip as wire

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): one protocol's option pointers under a process variable, pure Python.
__tier__ = 'LATEST'

#: Every value of ``PCAPKIT_MIMIC``, unset first.
VALUES = (None, 'wireshark', 'dpkt', 'scapy')

#: The values a route pointer off an address boundary is reported under.
ROUTE = (None, 'wireshark')

#: The values a Timestamp pointer off an entry boundary is reported under.
UNSET = (None,)

#: Two route slots.
SLOTS = bytes([10, 0, 0, 1, 10, 0, 0, 2])

#: Four Timestamp slots: two address and timestamp pairs under flags 1 and 3.
STAMPS = bytes([10, 0, 0, 1]) + struct.pack('!I', 1) + bytes([10, 0, 0, 2]) + struct.pack('!I', 2)


def ts(pointer: int, flag: int) -> bytes:
    """A Timestamp option of :data:`STAMPS`, under ``flag``, its pointer ``pointer``."""
    return bytes([68, 4 + len(STAMPS), pointer, flag]) + STAMPS


#: Each option, by label: its octets, its code, its pointer, the values it is reported
#: under, and what its parse reads before the pointer and from it: the addresses of a
#: route, or how many Timestamp slots are entries and the raw slots left.
OPTIONS = {
    'RR, pointer 5': (bytes([7, 11, 5]) + SLOTS, 7, 5, ROUTE, (), ('10.0.0.1', '10.0.0.2')),
    'LSR, pointer 10': (bytes([131, 11, 10]) + SLOTS, 131, 10, ROUTE, ('10.0.0.1',), ('10.0.0.2',)),
    'SSR, pointer 15, past the Length': (bytes([137, 11, 15]) + SLOTS, 137, 15, ROUTE,
                                         ('10.0.0.1', '10.0.0.2'), ()),
    'RR, pointer 8': (bytes([7, 11, 8]) + SLOTS, 7, 8, (), ('10.0.0.1',), ('10.0.0.2',)),
    'SSR, pointer 12, full': (bytes([137, 11, 12]) + SLOTS, 137, 12, (), ('10.0.0.1', '10.0.0.2'), ()),
    'TS flag 0, pointer 7': (ts(7, 0), 68, 7, UNSET, 0, (0x0a000001, 1, 0x0a000002, 2)),
    'TS flag 0, pointer 13': (ts(13, 0), 68, 13, (), 2, (0x0a000002, 2)),
    'TS flag 1, pointer 9': (ts(9, 1), 68, 9, UNSET, 0, (0x0a000001, 1, 0x0a000002, 2)),
    'TS flag 1, pointer 15': (ts(15, 1), 68, 15, UNSET, 2, (0x0a000002, 2)),
    'TS flag 1, pointer 21, full': (ts(21, 1), 68, 21, (), 4, ()),
    'TS flag 3, pointer 17': (ts(17, 3), 68, 17, UNSET, 4, ()),
}


def message(code: int, pointer: int) -> str:
    """What the parse of option ``code`` reports of ``pointer``."""
    boundary = 'an entry' if code == 68 else 'an address'
    return f'IPv4: [OptNo {code}] pointer misses {boundary} boundary: {pointer}'


def datagram(options: bytes) -> bytes:
    """An IPv4 datagram whose header carries ``options``, padded with EOOL, then a UDP datagram."""
    options += b'\x00' * (-len(options) % 4)
    payload = wire.udp(b'3280')
    ihl = 5 + len(options) // 4
    header = bytearray(bytes([0x40 | ihl, 0]) + (ihl * 4 + len(payload)).to_bytes(2, 'big')
                       + b'\x32\x80\x00\x00' + bytes([64, 17]) + b'\x00\x00'
                       + bytes([192, 0, 2, 1, 192, 0, 2, 2]) + options)
    header[10:12] = wire.checksum(bytes(header)).to_bytes(2, 'big')
    return bytes(header) + payload


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


@contextlib.contextmanager
def reported() -> 'Iterator[list[str]]':
    """Collect the :class:`~pcapkit.utilities.warnings.ProtocolWarning` messages the block issues."""
    from pcapkit.utilities.warnings import ProtocolWarning

    messages = []  # type: list[str]
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        yield messages
    messages.extend(str(item.message) for item in caught if issubclass(item.category, ProtocolWarning))


class TestIPv4OptionPointerBoundary(unittest.TestCase):
    """Extraction, rebuild, construction and a cut, at each option pointer under each value."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def extract(self, options: bytes) -> 'tuple[Any, list[str]]':
        """The IPv4 layer of a frame carrying ``options``, extracted, and what it reported."""
        import pcapkit
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        savefile = wire.pcap([(0, 0, wire.ethernet(datagram(options), 0x0800))])
        with reported() as messages:
            extraction = pcapkit.extract(fin=io.BytesIO(savefile), store=True)
        try:
            frame = extraction.frame[0]
        finally:
            close_extractor(extraction)
        self.assertIn(IPv4, frame)
        return frame[IPv4], messages

    def construct(self, options: 'Any') -> 'Any':
        """An IPv4 header made from its fields, carrying ``options``."""
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        return IPv4.from_fields(src='192.0.2.1', dst='192.0.2.2', options=options)

    def test_an_extraction_reads_on(self) -> None:
        from ipaddress import ip_address

        for label, (octets, code, pointer, under, before, after) in OPTIONS.items():
            for value in VALUES:
                with self.subTest(option=label, mimic=value), mimic(value):
                    ipv4, messages = self.extract(octets)
                    self.assertEqual(messages, [message(code, pointer)] if value in under else [])
                    self.assertEqual(type(ipv4.payload).__name__, 'UDP')
                    self.assertEqual(ipv4.payload.info.dstport, 9)

                    option = ipv4.info.options[code]
                    self.assertEqual(option.pointer, pointer)
                    if code == 68:
                        entries = len(option.timestamp) * (2 if option.flag else 1)
                        self.assertEqual((entries, option.remaining), (before, after))
                    else:
                        self.assertEqual((option.route, option.remaining),
                                         (tuple(ip_address(addr) for addr in before),
                                          tuple(ip_address(addr) for addr in after)))

    def test_each_option_warns_once(self) -> None:
        rr, stamp = OPTIONS['RR, pointer 5'][0], OPTIONS['TS flag 1, pointer 15'][0]
        ipv4, messages = self.extract(rr + stamp)
        self.assertEqual(messages, [message(7, 5), message(68, 15)])
        self.assertEqual(type(ipv4.payload).__name__, 'UDP')

    def test_an_unassigned_timestamp_flag_has_slots_for_entries(self) -> None:
        unknown = 'IPv4: [OptNo 68] invalid format: unknown timestamp flag: '
        for pointer, expected in ((9, []), (11, [message(68, 11)])):
            with self.subTest(pointer=pointer):
                _, messages = self.extract(ts(pointer, 2))
                self.assertEqual([item for item in messages if not item.startswith(unknown)], expected)

    def test_a_rebuild_is_byte_exact(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        for label, (octets, code, pointer, under, _, _) in OPTIONS.items():
            for value in VALUES:
                with mimic(value):
                    ipv4, _ = self.extract(octets)
                    for path, data in (('model', ipv4.info), ('dict', ipv4.info.to_dict())):
                        with self.subTest(option=label, mimic=value, path=path):
                            with reported() as messages:
                                rebuilt = IPv4.from_data(data)
                            self.assertEqual((rebuilt.data.hex(), rebuilt.info, messages),
                                             (ipv4.data.hex(), ipv4.info,
                                              [message(code, pointer)] if value in under else []))

    def test_a_construction_builds_and_warns(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        for label, (octets, code, pointer, under, _, _) in OPTIONS.items():
            with reported():
                ipv4, _ = self.extract(octets)
            given = {
                'octets': [octets],
                'schema': [ipv4.__header__.options[0]],
                'container': ipv4.info.options,
            }
            for value in VALUES:
                for form, options in given.items():
                    with self.subTest(option=label, mimic=value, given=form), mimic(value):
                        with reported() as messages:
                            made = self.construct(options)
                        self.assertEqual(made.data[20:20 + len(octets)], octets)
                        self.assertEqual(messages, [message(code, pointer)] if value in under else [])
                        with reported():
                            parsed = IPv4(made.data, len(made.data))
                        self.assertEqual(parsed.info.options, ipv4.info.options)

    def test_a_cut_pointer_on_its_own(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.utilities.exceptions import ProtocolError

        for label in ('RR, pointer 5', 'LSR, pointer 10', 'TS flag 0, pointer 7'):
            octets, code, pointer, _, _, _ = OPTIONS[label]
            data = datagram(octets)
            # The data ends before the pointer, which reads as the cut's zero, then after it.
            for cut, expected in ((22, []), (23, [message(code, pointer)])):
                with self.subTest(option=label, cut=cut):
                    with reported() as messages, self.assertRaises(ProtocolError):
                        IPv4(data[:cut], cut)
                    self.assertEqual(messages, expected)


if __name__ == '__main__':
    unittest.main()
