# -*- coding: utf-8 -*-
"""GitHub issue #3895: a DCCP, SCTP, ICMPv6 or MH header refused raises its ``ProtocolError`` alone.

A refusal is its own signal (#2588, #3234), so each header holds the warnings of its
options until it is kept, as HIP does (#3828): a header refused takes them with it, and
one kept reports them, or hands them to an enclosing
:class:`~pcapkit.utilities.warnings.hold_warnings` block that holds. SCTP's parameter
lists hand theirs on to it, so behind IPv4 or IPv6 an SCTP refused is a quiet ``Raw``.

Every case builds its own octets, so this belongs to the unit tier.

"""
from __future__ import annotations

import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import VALUES, mimic

if TYPE_CHECKING:
    from typing import Optional, Type

    from pcapkit.protocols.protocol import Protocol

#: Test tier (#1958): exercises the warning machinery, which free-threaded builds make
#: context-aware.
__tier__ = 'ALL'

#: An SCTP INIT whose IPv4 Address parameter declares 12 octets of its 10 (#3259).
SCTP_INIT = '0050005100000001000000000100001e000000010000ffff00010001000000010005000a7f00000100000000'
#: What that parameter warns.
SCTP_DISAGREES = ('Field parameters has an option whose Length disagrees with its fields: <Parameter.IPv4_Address: 5> '
                  'at offset 0 of 12 declares 12 octet(s), more than its fields take (10)')
#: An ICMPv6 Router Advertisement's fixed part.
RA = '86000000400000000000000000000000'
#: A Route Information option of Length 4, past the 3 RFC 4191 s2.3 allows.
ROUTE_INFORMATION = '1804' + '40' + '00' * 29
#: MH's Binding Refresh Request, then a Care-of Test option of Length 3, short of its fields.
BRR = '3b01000000000000' '1003000000'
#: What that option warns.
MH_DISAGREES = ('Field options has an option whose Length disagrees with its fields: <Option.Care_of_Test: 16> '
                'at offset 0 of 8 declares 5 octet(s), fewer than its fields take')

#: Each header refused after an option warned: its class's name, its octets, and its
#: refusal under each ``PCAPKIT_MIMIC`` value where the option warned first.
REFUSED = (
    # NDP Count of Length 9, read on, then one of Length 2, which tshark refuses.
    ('DCCP', '00500051070000002000000000000001250900000000000000250200', {
        'wireshark': 'ProtocolError: DCCP: [Opt 37] invalid length: 2, not 3 to 8',
    }),
    # SCTP_INIT, then a SACK whose Length is short of the Gap Ack Block it counts.
    ('SCTP', SCTP_INIT + '03000010000000010000010000010000', dict.fromkeys(
        (None, 'dpkt'), 'ProtocolError: SCTP: [Chunk 3] invalid format')),
    # An MTU option of Length 2, read on.
    ('ICMPv6', RA + '05020000000000000000000000000000' + ROUTE_INFORMATION, dict.fromkeys(
        (None, 'wireshark', 'dpkt'), 'ProtocolError: ICMPv6: [OptNo 24] invalid Route Information option length: 4')),
    # An RDNSS option of Length 1, read on.
    ('ICMPv6', RA + '1901000000000000' + ROUTE_INFORMATION, dict.fromkeys(
        (None, 'dpkt'), 'ProtocolError: ICMPv6: [OptNo 24] invalid Route Information option length: 4')),
    # BRR, then CGA Parameters of Length 1.
    ('MH', BRR + '0c01d1', dict.fromkeys(
        (None, 'wireshark', 'dpkt'),
        'ProtocolError: MH: [OptNo 12] CGA parameters of 1 octet(s) cannot hold their fixed fields')),
    # A HoTI whose options warn first, then an LMA User-Plane Address of Length 2, which
    # ``MH._read_opt_lma_up`` refuses; tshark refuses a Mobile Network Prefix of Length 2 first.
    ('MH', '3b030100000000001c12000300009a0000003c000000003b0006000016000000', dict(dict.fromkeys(
        (None, 'dpkt', 'scapy'), 'ProtocolError: MH: [Opt 59] invalid format'), wireshark=(
            'ProtocolError: Field options has an option whose Length disagrees with its fields: '
            '<Option.Mobile_Network_Prefix_Option: 6> at offset 9 of 16 declares 2 octet(s), fewer than its fields take'))),
)

#: Each header kept unset, with what it warns.
KEPT = (
    ('DCCP', REFUSED[0][1], ['DCCP: [Opt 37] invalid length: 9, not 3 to 8',
                             'DCCP: [Opt 37] invalid length: 2, not 3 to 8']),
    ('SCTP', SCTP_INIT, [SCTP_DISAGREES]),
    ('ICMPv6', RA + '05020000000000000000000000000000', [
        'Field options has an option whose Length disagrees with its fields: <NDOption.MTU: 5> '
        'at offset 0 of 16 declares 16 octet(s), more than its fields take (8)']),
    ('ICMPv6', RA + '1901000000000000', ['ICMPv6: [OptNo 25] invalid RDNSS option length: 1, below 3']),
    # BRR, then a PadN of Length 1.
    ('MH', BRR + '010100', [MH_DISAGREES]),
)


def protocols() -> 'dict[str, Type[Protocol]]':
    """DCCP, SCTP, ICMPv6 and MH, by name."""
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
    from pcapkit.protocols.internet.mh.protocol import MH
    from pcapkit.protocols.transport.dccp.protocol import DCCP
    from pcapkit.protocols.transport.sctp.protocol import SCTP

    return {'DCCP': DCCP, 'SCTP': SCTP, 'ICMPv6': ICMPv6, 'MH': MH}


def parse(protocol: 'Type[Protocol]', octets: str) -> 'tuple[Optional[str], list[str]]':
    """Parse ``octets`` on its own as ``protocol``, with what it raises and the messages it warns."""
    data = bytes.fromhex(octets)
    error = None
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        try:
            protocol(data, len(data))
        except Exception as exc:  # pylint: disable=broad-except
            error = f'{type(exc).__name__}: {exc}'
    return error, [str(item.message) for item in caught]


class RefusalTests(unittest.TestCase):
    """Each header on its own, inside a block that holds, and SCTP behind IPv4 and IPv6."""

    def test_a_refused_header_is_quiet(self) -> None:
        for name, octets, refusals in REFUSED:
            for value, error in refusals.items():
                with self.subTest(header=name, octets=octets, mimic=value), mimic(value):
                    self.assertEqual(parse(protocols()[name], octets), (error, []))

    def test_a_kept_header_still_warns(self) -> None:
        with mimic(None):
            for name, octets, messages in KEPT:
                with self.subTest(header=name, octets=octets):
                    self.assertEqual(parse(protocols()[name], octets), (None, messages))

    def test_a_block_that_holds_is_handed_a_kept_headers_warnings(self) -> None:
        """A kept header's warnings are the enclosing block's to report or drop."""
        from pcapkit.utilities.warnings import hold_warnings

        with mimic(None):
            for name, octets, messages in KEPT:
                for discard in (False, True):
                    with self.subTest(header=name, octets=octets, discard=discard):
                        with warnings.catch_warnings(record=True) as caught:
                            warnings.simplefilter('always')
                            with hold_warnings() as outer:
                                self.assertEqual(parse(protocols()[name], octets), (None, []))
                                outer.discard = discard
                        self.assertEqual([str(item.message) for item in caught], [] if discard else messages)

    def test_sctp_behind_ip_is_a_quiet_raw_when_refused(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        cases = [(REFUSED[1][1], value, Raw, []) for value in VALUES]
        cases.append((SCTP_INIT, None, SCTP, [SCTP_DISAGREES]))
        for octets, value, layer, messages in cases:
            data = bytes.fromhex(octets)
            frames = {
                'IPv4': (IPv4, bytes.fromhex('4500') + (20 + len(data)).to_bytes(2, 'big') + bytes.fromhex('000040004084')
                         + bytes(2) + bytes((10, 0, 0, 1, 10, 0, 0, 2)) + data),
                'IPv6': (IPv6, bytes.fromhex('60000000') + len(data).to_bytes(2, 'big') + bytes((132, 64))
                         + bytes(15) + b'\x01' + bytes(15) + b'\x02' + data),
            }
            for behind, (protocol, frame) in frames.items():
                with self.subTest(behind=behind, octets=octets, mimic=value), mimic(value):
                    with warnings.catch_warnings(record=True) as caught:
                        warnings.simplefilter('always')
                        payload = protocol(frame, len(frame)).payload
                    self.assertIs(type(payload), layer)
                    self.assertEqual([str(item.message) for item in caught], messages)


if __name__ == '__main__':
    unittest.main()
