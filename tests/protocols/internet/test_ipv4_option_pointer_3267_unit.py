# -*- coding: utf-8 -*-
"""GitHub issue #3267: an IPv4 option pointer below its RFC 791 minimum warns on a parse.

RFC 791, section 3.1, makes 4 the smallest legal pointer of the Record Route, Loose
Source Route and Strict Source Route options, and 5 that of the Internet Timestamp
option. As ruled on #3234, through :func:`pcapkit.utilities.conformance.nonconforming`:

* a parse warns once per such option and reads on, its slots read as for the smallest
  legal pointer, and the datagram's payload as its next layer;
* a rebuild from the data model or its dict gives the octets back and reports what the
  parse did;
* a construction from fields is refused, the option given as octets, as a schema or in
  the container a parse hands back;
* under ``PCAPKIT_MIMIC``, whose every engine reads such a pointer on, nothing is
  reported and a construction builds, but for a route pointer under ``wireshark``, which
  ``dissect_ipopt_record_route`` and ``dissect_ipopt_route`` flag as
  ``ei_ip_opt_ptr_before_address``, so it is as unset (#3316); ``dissect_ipopt_timestamp``
  only labels a Timestamp pointer;
* parsed on its own, a pointer the cut left as zero is the short read's (#2880).

Each frame is extracted with :func:`pcapkit.extract` from a PCAP savefile built here.
The value is patched where the readers look it up, as ``config.MIMIC``.

"""
from __future__ import annotations

import contextlib
import io
import re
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

#: Two route slots.
SLOTS = bytes([10, 0, 0, 1, 10, 0, 0, 2])

#: Each option, by label: its octets, its code, its pointer, and the slots its parse
#: reads before the pointer and from it, as for the smallest legal pointer.
OPTIONS = {
    'RR, pointer 3': (bytes([7, 11, 3]) + SLOTS, 7, 3, (), ('10.0.0.1', '10.0.0.2')),
    'LSR, pointer 3': (bytes([131, 11, 3]) + SLOTS, 131, 3, (), ('10.0.0.1', '10.0.0.2')),
    'SSR, pointer 0': (bytes([137, 11, 0]) + SLOTS, 137, 0, (), ('10.0.0.1', '10.0.0.2')),
    'TS, pointer 1': (bytes([68, 12, 1, 0x00]) + struct.pack('!II', 1, 2), 68, 1, (), (1, 2)),
    'TS, pointer 4': (bytes([68, 12, 4, 0x00]) + struct.pack('!II', 1, 2), 68, 4, (), (1, 2)),
}


def message(code: int, pointer: int) -> str:
    """What the parse of option ``code`` reports of ``pointer``."""
    return f'IPv4: [OptNo {code}] invalid format: pointer too small: {pointer}'


def as_unset(value: 'Optional[str]', code: int) -> bool:
    """Whether option ``code``'s pointer is reported under ``value``: unset, or a route's under Wireshark."""
    return value is None or (value == 'wireshark' and code != 68)


def datagram(options: bytes) -> bytes:
    """An IPv4 datagram whose header carries ``options``, padded with EOOL, then a UDP datagram."""
    options += b'\x00' * (-len(options) % 4)
    payload = wire.udp(b'3267')
    ihl = 5 + len(options) // 4
    header = bytearray(bytes([0x40 | ihl, 0]) + (ihl * 4 + len(payload)).to_bytes(2, 'big')
                       + b'\x32\x67\x00\x00' + bytes([64, 17]) + b'\x00\x00'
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


class TestIPv4OptionPointer(unittest.TestCase):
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

        for label, (octets, code, pointer, before, after) in OPTIONS.items():
            for value in VALUES:
                with self.subTest(option=label, mimic=value), mimic(value):
                    ipv4, messages = self.extract(octets)
                    self.assertEqual(messages, [message(code, pointer)] if as_unset(value, code) else [])
                    self.assertEqual(type(ipv4.payload).__name__, 'UDP')
                    self.assertEqual(ipv4.payload.info.dstport, 9)

                    option = ipv4.info.options[code]
                    self.assertEqual(option.pointer, pointer)
                    if code == 68:
                        self.assertEqual((option.timestamp, option.remaining), (before, after))
                    else:
                        self.assertEqual((option.route, option.remaining),
                                         (before, tuple(ip_address(addr) for addr in after)))

    def test_each_option_warns_once(self) -> None:
        rr, ts = OPTIONS['RR, pointer 3'][0], OPTIONS['TS, pointer 1'][0]
        ipv4, messages = self.extract(rr + ts)
        self.assertEqual(messages, [message(7, 3), message(68, 1)])
        self.assertEqual(type(ipv4.payload).__name__, 'UDP')

    def test_a_rebuild_is_byte_exact(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        for label, (octets, code, pointer, _, _) in OPTIONS.items():
            for value in VALUES:
                with mimic(value):
                    ipv4, _ = self.extract(octets)
                    for path, data in (('model', ipv4.info), ('dict', ipv4.info.to_dict())):
                        with self.subTest(option=label, mimic=value, path=path):
                            with reported() as messages:
                                rebuilt = IPv4.from_data(data)
                            self.assertEqual((rebuilt.data.hex(), rebuilt.info, messages),
                                             (ipv4.data.hex(), ipv4.info,
                                              [message(code, pointer)] if as_unset(value, code) else []))

    def test_a_construction_is_refused(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for label, (octets, code, pointer, _, _) in OPTIONS.items():
            with reported():
                ipv4, _ = self.extract(octets)
            given = {
                'octets': [octets],
                'schema': [ipv4.__header__.options[0]],
                'container': ipv4.info.options,
            }
            for value in VALUES[:2]:
                if not as_unset(value, code):
                    continue
                for form, options in given.items():
                    with self.subTest(option=label, mimic=value, given=form), mimic(value), \
                            self.assertRaisesRegex(ProtocolError, re.escape(message(code, pointer)) + '$'):
                        self.construct(options)

    def test_under_a_mimic_value_a_construction_builds(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        for label, (octets, code, _, _, _) in OPTIONS.items():
            with reported():
                ipv4, _ = self.extract(octets)
            given = {
                'octets': [octets],
                'schema': [ipv4.__header__.options[0]],
                'container': ipv4.info.options,
            }
            for value in VALUES[1:]:
                if as_unset(value, code):
                    continue
                for form, options in given.items():
                    with self.subTest(option=label, mimic=value, given=form), mimic(value):
                        with reported() as messages:
                            made = self.construct(options)
                            parsed = IPv4(made.data, len(made.data))
                        self.assertEqual(made.data[20:20 + len(octets)], octets)
                        self.assertEqual((parsed.info.options, messages), (ipv4.info.options, []))

    def test_a_cut_pointer_on_its_own(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.utilities.exceptions import ProtocolError

        for label, (octets, code, pointer, _, _) in OPTIONS.items():
            data = datagram(octets)
            # The data ends before the pointer, which reads as the cut's zero, then after it.
            for cut, expected in ((22, []), (23, [message(code, pointer)])):
                with self.subTest(option=label, cut=cut):
                    with reported() as messages, self.assertRaises(ProtocolError):
                        IPv4(data[:cut], cut)
                    self.assertEqual(messages, expected)


if __name__ == '__main__':
    unittest.main()
