# -*- coding: utf-8 -*-
"""An IPv4 construction refuses a Total Length short of its header and payload (GitHub issue #4138).

``IPv4.from_fields(payload=b'payload!', total_length=24)`` built 28 octets whose own rebuild gave
back 24: the parse reads the payload only to the Total Length (RFC 791 section 3.1), so
``from_data`` dropped the octets past it. A fresh construction now refuses it under every
``PCAPKIT_MIMIC`` value, as IPv6's ``make`` refuses a short Payload Length (#3525), saying to pass
the octets past it as ``trailer``. Where ``read`` takes the rest of the data as the payload -- after
a zero Total Length, TSO's, and under ``scapy`` after one below the header (#3361) -- nothing is
dropped, so it still builds; and a rebuild of a parsed packet passes, its trailer and cut included.
Every octet string is built here.

"""
from __future__ import annotations

import unittest
from typing import TYPE_CHECKING

from tests._support import VALUES, collect_protocol_warnings, mimic
from tests.foundation import _roundtrip as wire

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): one process variable's switch at one site.
__tier__ = 'LATEST'

#: The issue's payload, behind a protocol number no dissector claims, so it stays octets.
PAYLOAD = b'payload!'
PROTO = 253

#: A NOP, an End of Option List and two octets of padding after it, for a 24-octet header.
OPTIONS = b'\x01\x00\xa5\x5a'


def datagram(total: int, payload: bytes = PAYLOAD, options: bytes = b'') -> bytes:
    """An IPv4 header carrying ``options`` and Total Length ``total``, then ``payload``."""
    header = bytearray(bytes([0x45 + len(options) // 4, 0]) + total.to_bytes(2, 'big') + bytes(4)
                       + bytes([64, PROTO]) + bytes(2) + bytes([192, 0, 2, 1, 192, 0, 2, 2]) + options)
    header[10:12] = wire.checksum(bytes(header)).to_bytes(2, 'big')
    return bytes(header) + payload


def message(total: int, size: int) -> str:
    """What a construction of Total Length ``total`` over a ``size``-octet header and payload raises."""
    return (f'IPv4: Total Length {total} is shorter than the {size}-octet header and payload; '
            'pass the octets past it as trailer')


def make(total: int, options: bytes = b'', **fields: 'Any') -> 'Any':
    """``IPv4.from_fields`` as :func:`datagram` builds, ``options`` given as a parse hands them back."""
    from pcapkit.protocols.internet.ipv4.protocol import IPv4

    if options:
        info = IPv4(datagram(20 + len(options), b'', options), 20 + len(options)).info
        fields.update(options=info.options, padding=info.padding)
    fields.setdefault('payload', PAYLOAD)
    return IPv4.from_fields(total_length=total, ttl=64, protocol=PROTO, src='192.0.2.1', dst='192.0.2.2',
                            **fields)


class ShortTotalLengthTests(unittest.TestCase):
    """A fresh construction refuses a Total Length its rebuild would drop octets past."""

    def test_the_issues_construction_is_refused(self) -> None:
        from pcapkit.protocols.internet.ipv4 import IPv4
        from pcapkit.utilities.exceptions import ProtocolError

        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                with self.assertRaises(ProtocolError) as caught:
                    IPv4.from_fields(payload=b'payload!', total_length=24)
                self.assertEqual(str(caught.exception), message(24, 28))

    def test_the_bounds(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.utilities.exceptions import ProtocolError

        for options in (b'', OPTIONS):
            header = 20 + len(options)
            size = header + len(PAYLOAD)
            for value in VALUES:
                with self.subTest(header=header, mimic=value), mimic(value):
                    # at the exact length, it builds and rebuilds to its own octets
                    made = make(size, options)
                    self.assertEqual(made.data, datagram(size, PAYLOAD, options))
                    self.assertEqual(IPv4.from_data(made.info).data, made.data)
                    # one short, down to the header alone, is refused
                    for total in (size - 1, header + 1, header):
                        with self.assertRaises(ProtocolError) as caught:
                            make(total, options)
                        self.assertEqual(str(caught.exception), message(total, size))

    def test_the_trailer_takes_the_octets_past_it(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        for options in (b'', OPTIONS):
            header = 20 + len(options)
            for kept in (0, 4, len(PAYLOAD) - 1):
                octets = datagram(header + kept, PAYLOAD, options)
                for value in VALUES:
                    with self.subTest(header=header, kept=kept, mimic=value), mimic(value):
                        made = make(header + kept, options, payload=PAYLOAD[:kept], trailer=PAYLOAD[kept:])
                        self.assertEqual((made.data, made.info.trailer), (octets, PAYLOAD[kept:]))
                        self.assertEqual(IPv4.from_data(made.info).data, octets)
                        self.assertEqual(IPv4.from_data(IPv4(octets, len(octets)).info).data, octets)

    def test_what_read_takes_as_the_payload_builds(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.utilities.exceptions import ProtocolError

        for options in (b'', OPTIONS):
            header = 20 + len(options)
            for total in (0, 10):
                octets = datagram(total, PAYLOAD, options)
                for value in VALUES:
                    with self.subTest(header=header, total=total, mimic=value), mimic(value):
                        with collect_protocol_warnings():
                            # a zero is TSO's, and Scapy reads the rest after one below the header as payload
                            if total and value != 'scapy':
                                with self.assertRaises(ProtocolError) as caught:
                                    make(total, options)
                                self.assertEqual(str(caught.exception), message(total, header + len(PAYLOAD)))
                                continue
                            made = make(total, options)
                            rebuilt = IPv4.from_data(made.info)
                        self.assertEqual((made.data, rebuilt.data), (octets, octets))

    def test_a_rebuild_of_a_parsed_packet_passes(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        # past the Total Length is its trailer, and one past the data is a cut capture
        for options in (b'', OPTIONS):
            header = 20 + len(options)
            for total in (header, header + 4, header + len(PAYLOAD) + 12):
                octets = datagram(total, PAYLOAD, options)
                for value in VALUES:
                    with self.subTest(header=header, total=total, mimic=value), mimic(value):
                        with collect_protocol_warnings():
                            parsed = IPv4(octets, len(octets))
                            rebuilt = [IPv4.from_data(data).data for data in (parsed.info, parsed.info.to_dict())]
                        self.assertEqual(rebuilt, [octets, octets])

    def test_a_rebuild_under_another_value_passes(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        # Scapy reads the rest after a Total Length below the header as payload, which another value rebuilds
        for options in (b'', OPTIONS):
            octets = datagram(10, PAYLOAD, options)
            with mimic('scapy'), collect_protocol_warnings():
                parsed = IPv4(octets, len(octets))
            for value in VALUES:
                with self.subTest(header=20 + len(options), mimic=value), mimic(value):
                    with collect_protocol_warnings():
                        rebuilt = IPv4.from_data(parsed.info)
                    self.assertEqual(rebuilt.data, octets)


if __name__ == '__main__':
    unittest.main()
