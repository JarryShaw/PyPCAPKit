# -*- coding: utf-8 -*-
"""GitHub issues #3799 and #3800: DCCP's options and PPPoE's tags on a cut.

#3799: DCCP clamped the length of its ``options`` to the octets present, a length callable
``utilities-or-corekit.rst`` rules out for a capture cut (#2680, #2694), so the options never
met the end of the data and ``DCCP.read`` refused a header the data ends inside the options
of. Parsed on its own, that header reads short, with the cut in ``__short_read__``, and
rebuilds as captured (#2880). Behind IPv4, the datagram's lengths still decide.

#3800: ``PPPoE.read`` skipped its tag-length check whenever a short read was recorded, so a
tag whose captured header declares a length past the packet's Length was read through with
a ``SchemaWarning``. It is refused, as when nothing is cut; tags falling short of the Length
only as the capture cuts them still read short.

Each site is parsed in a fresh interpreter per ``PCAPKIT_MIMIC`` value, since the value is
read at import; the rest import :mod:`pcapkit` inside each test.

"""

import struct
import unittest
import warnings

from tests._support import VALUES
from tests.protocols.test_body_overrun_refusal_quiet_3798_unit import parse_under

#: Test tier (#1958): exercises the warning machinery, which free-threaded builds make
#: context-aware.
__tier__ = 'ALL'

#: A DCCP-Request without extended sequence numbers whose Data Offset of 6 leaves 8
#: octets of options, all of them cut.
HEAD = '0001' '0002' '06' '00' '0000' '00' '000001' '00000000'

#: A PADI whose Length of 17 holds a Service-Name of 3, a Host-Uniq of 0 and an AC-Cookie of 2.
PADI = '1109' '0000' '0011' '01010003' '616263' '01020000' '01030002' 'aabb'
#: The same, its Host-Uniq declaring 20 octets, past the Length.
OVERRUN = PADI[:26] + '01020014' + PADI[34:]

#: Each layer parsed on its own that the data ends inside: its module, its class, its
#: octets, and its short read.
SHORT = {
    # The issue's header, cut at an option boundary.
    'DCCP cut at an option boundary': ('transport.dccp', 'DCCP', HEAD + '0101', ['options', 2]),
    'DCCP cut inside a Change L': ('transport.dccp', 'DCCP', HEAD + '200402', ['options', 3]),
    'DCCP cut inside an option after another': ('transport.dccp', 'DCCP', HEAD + '01' '200402', ['options', 4]),
    # The issue's genuine cut, whose captured tag fits the Length.
    'PPPoE cut inside a tag that fits': ('link.pppoe', 'PPPoE', '1109' '0000' '000c' '01010008' '6162',
                                         ['tags', 6]),
    'PPPoE cut at a tag boundary': ('link.pppoe', 'PPPoE', '1109' '0000' '000c' '01010000', ['tags', 4]),
}

#: Each layer parsed on its own that is refused: its module, its class, its octets, and
#: the refusal.
REFUSED = {
    # The issue's packets: a Service-Name of 30 in a Length of 12, cut, and of 10 in one of 6.
    'PPPoE tag past the Length, cut': ('link.pppoe', 'PPPoE', '1109' '0000' '000c' '0101001e' '6162',
                                       'PPPoE: length 12 ends inside a tag'),
    'PPPoE tag past the Length': ('link.pppoe', 'PPPoE', '1109' '0000' '0006' '0101000a' '6162',
                                  'PPPoE: length 6 ends inside a tag'),
    'PPPoE second tag header the Length ends inside, cut': ('link.pppoe', 'PPPoE', '1109' '0000' '0006'
                                                            '01010000' '01', 'PPPoE: length 6 ends inside a tag'),
}

#: ``OVERRUN`` cut after each octet from its header on, where the cut lands before the
#: overrunning Length is captured, and after.
SWEEP = {f'PPPoE overrun cut at {keep}': ('link.pppoe', 'PPPoE', OVERRUN[:keep * 2]) for keep in range(6, 24)}


class MimicProcessTests(unittest.TestCase):
    """Each site, parsed on its own under every ``PCAPKIT_MIMIC`` value."""

    @classmethod
    def setUpClass(cls) -> None:
        sites = {label: (*site[:3], None) for table in (SHORT, REFUSED, SWEEP) for label, site in table.items()}
        cls.runs = {value: parse_under(value, sites) for value in VALUES}

    def test_a_cut_reads_short_and_rebuilds_as_captured(self) -> None:
        for value, run in self.runs.items():
            self.assertEqual(run['mimic'], value)
            for label, (*_, record) in SHORT.items():
                with self.subTest(site=label, mimic=value):
                    self.assertEqual(run['results'][label], [None, [], record, [True, True]])

    def test_a_tag_past_the_length_is_refused_cut_or_not(self) -> None:
        for value, run in self.runs.items():
            self.assertEqual(run['mimic'], value)
            for label, (*_, refusal) in REFUSED.items():
                with self.subTest(site=label, mimic=value):
                    self.assertEqual(run['results'][label], [refusal, [], None, None])

    def test_a_cut_decides_only_before_the_overrunning_length(self) -> None:
        """The Host-Uniq's Length is whole from the 17th octet on; before, the cut zero-fills it."""
        for value, run in self.runs.items():
            self.assertEqual(run['mimic'], value)
            for label in SWEEP:
                keep = int(label.rsplit(' ', 1)[1])
                with self.subTest(site=label, mimic=value):
                    if keep < 17:
                        self.assertEqual(run['results'][label], [None, [], ['tags', keep - 6], [True, True]])
                    else:
                        self.assertEqual(run['results'][label], ['PPPoE: length 17 ends inside a tag', [], None, None])


class InProcessTests(unittest.TestCase):
    """The issues' sites here, and behind IPv4."""

    def test_the_issue_header_reads_short(self) -> None:
        from pcapkit.const.dccp.option import Option
        from pcapkit.protocols.transport.dccp.protocol import DCCP

        data = bytes.fromhex(SHORT['DCCP cut at an option boundary'][2])
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            parsed = DCCP(data)
        self.assertEqual(parsed.info.__short_read__, ('options', 2))  # type: ignore[attr-defined]
        self.assertEqual([code for code, _ in parsed.info.options.items(multi=True)],  # type: ignore[attr-defined]
                         [Option.Mandatory, Option.Mandatory])
        self.assertEqual(DCCP.from_data(parsed.info).data, data)
        self.assertEqual([str(item.message) for item in caught], [])

    def test_the_issue_tag_is_refused(self) -> None:
        from pcapkit.protocols.link.pppoe.protocol import PPPoE
        from pcapkit.utilities.exceptions import ProtocolError

        *_, octets, refusal = REFUSED['PPPoE tag past the Length, cut']
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('error')
            with self.assertRaises(ProtocolError) as context:
                PPPoE(bytes.fromhex(octets))
        self.assertEqual(str(context.exception), refusal)
        self.assertEqual(caught, [])

    def test_behind_ipv4_the_datagram_decides(self) -> None:
        """A datagram ending inside the options, by its Total Length or by the capture, holds a
        DCCP header its lengths leave short, which is ``Raw``."""
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.misc.raw.protocol import Raw

        dccp = bytes.fromhex(SHORT['DCCP cut at an option boundary'][2])
        for total in (20 + len(dccp), 20 + 26):
            with self.subTest(total=total):
                data = (bytes([0x45, 0]) + struct.pack('>H', total) + bytes.fromhex('00000000') + bytes([64, 33])
                        + bytes(2) + bytes.fromhex('0a000001' '0a000002') + dccp)
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    parsed = IPv4(data, len(data))
                self.assertIs(type(parsed.payload), Raw)  # type: ignore[attr-defined]
                self.assertEqual(parsed.payload.info.error,  # type: ignore[attr-defined]
                                 'DCCP: header length 24 runs past the end of the data (18 octets)')
                self.assertEqual(IPv4.from_data(parsed.info).data, data)
                self.assertEqual([str(item.message) for item in caught], [])


if __name__ == '__main__':
    unittest.main()
