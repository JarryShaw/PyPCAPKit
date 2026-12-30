# -*- coding: utf-8 -*-
"""A Payload Length of 0 beside a Hop-by-Hop Options header the data ends inside reads quietly (#3870).

Parsed on its own, an IPv6 packet of Payload Length 0 whose Hop-by-Hop Options header
the data ends inside warned that the header holds no Jumbo Payload option (RFC 2675
section 3), though a cut is a short read (#2880): ``jumbo_payload_length`` scans the
octets captured alone, so an option the cut hides read as missing. ``jumbogram_errors``
takes ``cut``, with which such a header is not taken to lack the option. A whole header
holding none warns as before (#3270), and so does one a frame ends inside, since the
frame says where the packet ends; a construction, whose data is whole, is refused as
before. Under ``PCAPKIT_MIMIC=wireshark`` a cut warns still, as tshark 5.0.1 flags a
frame the capture cuts inside the option.

Every case builds its own octets and reads no capture. Classes are imported inside
each test.

"""

import unittest
from typing import TYPE_CHECKING

from tests._support import collect_logs_and_warnings, mimic, time_limit
from tests.protocols.internet.test_icmpv6_nd_declared_short_3516_unit import trailer

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): one rule of IPv6 over a handful of headers.
__tier__ = 'LATEST'

#: An IPv6 header of Payload Length 0 and Next Header 0, a Hop-by-Hop Options header.
HEADER = bytes.fromhex('6000000000000040') + bytes(32)

#: Destination and source MAC addresses, then the IPv6 EtherType.
ETHER = bytes.fromhex('001122334455' '66778899aabb' '86dd')

#: The error RFC 2675 section 3 has a receiver detect in such a packet holding no
#: Jumbo Payload option, and what IPv6 reports of it.
RULE = 'Payload Length 0 and a Hop-by-Hop Options header with no Jumbo Payload option'
ERROR = f'IPv6: {RULE}'
WARNED = [f'WARNING: {ERROR}', f'warned: {ERROR}']

#: Hop-by-Hop Options headers the data ends inside: before it, before its Hdr Ext Len,
#: before and inside a Jumbo Payload option, and inside one of 16 octets past a PadN.
CUTS = ('', '3b', '3b00', '3b00c2', '3b00c204', '3b00c204000100', '3b01010400000000', '3b0101040000000001')

#: Whole Hop-by-Hop Options headers holding no Jumbo Payload option, of 8 octets and 16.
WHOLE = ('3b00010400000000', '3b01010c' + '00' * 12)


def kept(hbh: str, expected: 'list[str]') -> 'list[str]':
    """``expected``, after IPv6's warning of the octets ``hbh`` past its Payload Length of 0, of each kind (#4323)."""
    count = len(bytes.fromhex(hbh))
    if not count:
        return expected
    return [f'WARNING: {trailer(count)}', *(m for m in expected if m.startswith('WARNING: ')),
            f'warned: {trailer(count)}', *(m for m in expected if m.startswith('warned: '))]


class JumboPayloadCutTests(unittest.TestCase):
    """Pin a Payload Length of 0 beside a Hop-by-Hop Options header the data ends inside."""

    def read(self, data: bytes) -> 'tuple[list[str], list[list[str]]]':
        """What ``data`` parsed as IPv6 on its own reported, and what each rebuild of
        it reported, each rebuild giving ``data`` back."""
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        with time_limit(), collect_logs_and_warnings() as messages:
            ip6 = IPv6(data)
        rebuilt = []  # type: list[list[str]]
        for path, info in (('info', ip6.info), ('dict', ip6.info.to_dict())):
            with self.subTest(path=path), collect_logs_and_warnings() as again:
                self.assertEqual(IPv6.from_data(info).data.hex(), data.hex())
            rebuilt.append(again)
        return messages, rebuilt

    def test_a_cut_header_reads_quietly(self) -> None:
        for hbh in CUTS:
            with self.subTest(hbh=hbh):
                # NOTE: Quiet of the RFC 2675 error, though not of its octets past the Payload Length (#4323).
                self.assertEqual(self.read(HEADER + bytes.fromhex(hbh)), (kept(hbh, []), [kept(hbh, [])] * 2))

    def test_a_whole_header_with_no_option_warns_as_before(self) -> None:
        for hbh in WHOLE:
            with self.subTest(hbh=hbh):
                self.assertEqual(self.read(HEADER + bytes.fromhex(hbh)), (kept(hbh, WARNED), [kept(hbh, WARNED)] * 2))

    def test_wireshark_flags_a_cut_header(self) -> None:
        for hbh in CUTS:
            with self.subTest(hbh=hbh), mimic('wireshark'):
                self.assertEqual(self.read(HEADER + bytes.fromhex(hbh)), (kept(hbh, WARNED), [kept(hbh, WARNED)] * 2))

    def test_inside_a_frame_its_end_is_no_cut(self) -> None:
        # behind Ethernet the frame says where the packet ends, as ``cut_on_its_own`` has
        # it, so a header the frame ends inside, or before, is taken to lack the option,
        # warned of on a parse and a rebuild as before (#1687)
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        for hbh in CUTS:
            frame = ETHER + HEADER + bytes.fromhex(hbh)
            with self.subTest(hbh=hbh):
                with time_limit(), collect_logs_and_warnings() as messages:
                    eth = Ethernet(frame)
                with collect_logs_and_warnings() as again:
                    self.assertEqual(Ethernet.from_data(eth.info).data.hex(), frame.hex())
                self.assertEqual((messages, again), (kept(hbh, WARNED), kept(hbh, WARNED)))

    def test_a_construction_is_refused(self) -> None:
        # the octets a construction is given are whole, so a header they end inside
        # holds no Jumbo Payload option
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for hbh in CUTS + WHOLE:
            with self.subTest(hbh=hbh), collect_logs_and_warnings():
                with self.assertRaises(ProtocolError) as caught:
                    IPv6.from_fields(next=0, payload=bytes.fromhex(hbh), payload_length=0)
                self.assertEqual(str(caught.exception), ERROR)

    def test_the_helper_takes_the_cut(self) -> None:
        from pcapkit.protocols.internet.ipv6.schema import jumbogram_errors

        for hbh in CUTS:
            data = bytes.fromhex(hbh)
            with self.subTest(hbh=hbh):
                self.assertEqual((jumbogram_errors(0, 0, data, cut=True), jumbogram_errors(0, 0, data)),
                                 ((), (RULE,)))
        for hbh in WHOLE:
            with self.subTest(hbh=hbh):
                self.assertEqual(jumbogram_errors(0, 0, bytes.fromhex(hbh), cut=True), (RULE,))


if __name__ == '__main__':
    unittest.main()
