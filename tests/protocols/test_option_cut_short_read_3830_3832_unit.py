# -*- coding: utf-8 -*-
"""GitHub issues #3830 and #3832: a TCP, IPv4 or DCCP header cut inside an option reads short.

#3830: parsed on its own, a TCP or IPv4 header the data ends inside an option of was
refused: after the option's type octet as cut before its Length, by a body callback's
negative length or by the option list, and after its Length as a header length running
past the data. On its own the end of the data is a cut (#2880), so the header reads
short, with the cut in ``__short_read__``, and rebuilds as captured, the option the data
ends inside written as the octets captured. A Multipath TCP option the data ends inside
warns nothing past the cut either, nor does an IPv4 Security option, whose reader read the
zeros the cut left as a field ending early.

#3832: DCCP read a header the data ends right after an option's type octet with a Length
of zero, which its body callbacks refused as a negative length. That zero is the short
read's (#2727).

A Length read from the data that contradicts itself is still refused, and behind IPv4 or
Ethernet the frame's lengths still decide, the layer kept as ``Raw``. Each site is parsed
in a fresh interpreter per ``PCAPKIT_MIMIC`` value, since the value is read at import;
the rest import :mod:`pcapkit` inside each test, setting the value through
:func:`~tests._support.mimic` where they need one.

"""

import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import VALUES, collect_warnings, mimic
from tests.protocols.test_body_overrun_refusal_quiet_3798_unit import parse_under

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): exercises the warning machinery, which free-threaded builds make
#: context-aware.
__tier__ = 'ALL'

#: An ACK whose Data Offset of 8 leaves 12 octets of options, all of them cut.
TCP8 = '0050' 'c350' '00000001' '00000000' '8010' 'ffff' '0000' '0000'
#: The same, of Data Offset 6.
TCP6 = TCP8[:24] + '6010' + TCP8[28:]
#: An IPv4 header whose IHL of 8 leaves 12 octets of options, all of them cut.
IPV4 = '48000020' '00004000' '403b0000' '0a000001' '0a000002'
#: The same, of IHL 6.
IPV4_6 = '46000018' + IPV4[8:]
#: A DCCP-Request without extended sequence numbers whose Data Offset of 6 leaves 8
#: octets of options, all of them cut.
DCCP = '0001' '0002' '06' '00' '0000' '00' '000001' '00000000'
#: An IPv4 header whose IHL of 7 leaves 8 octets of options: a Security option of Length
#: 5, its second protection authority octet ending the field, then End of Option List.
SECURITY = '4700001c' '00004000' '40060000' '7f000001' '7f000002' '8205ab81' '00000000'

#: Each layer parsed on its own that the data ends inside an option of: its module, its
#: class, its octets, and its short read.
SHORT = {
    'TCP MSS cut after its kind': ('transport.tcp', 'TCP', TCP8 + '02', ['options', 1]),
    'TCP MSS cut after its Length': ('transport.tcp', 'TCP', TCP8 + '0204', ['options', 2]),
    # Its maker writes its Length from the blocks it holds, none.
    'TCP SACK cut after its Length': ('transport.tcp', 'TCP', TCP8 + '050a', ['options', 2]),
    # The ``mac`` callback read a negative length from the zero the cut left.
    'TCP-AO cut after its kind': ('transport.tcp', 'TCP', TCP8 + '1d', ['options', 1]),
    'TCP Multipath TCP cut after its kind': ('transport.tcp', 'TCP', TCP8 + '1e', ['options', 1]),
    # The issue's last call, which warned ``packet length < 0``.
    'TCP MP_CAPABLE of Length 3 cut after it': ('transport.tcp', 'TCP', TCP6 + '1e03', ['options', 2]),
    'TCP MP_CAPABLE cut inside its key': ('transport.tcp', 'TCP', TCP8 + '1e0c0081', ['options', 4]),
    'IPv4 Router Alert cut after its type': ('internet.ipv4', 'IPv4', IPV4 + '94', ['options', 1]),
    # Its ``data`` callback read a negative length from the zero the cut left, as TCP-AO's did.
    'IPv4 unassigned option cut after its type': ('internet.ipv4', 'IPv4', IPV4 + '96', ['options', 1]),
    'IPv4 MTU Probe cut after its Length': ('internet.ipv4', 'IPv4', IPV4 + '0b04', ['options', 2]),
    # Its rebuild ran past the data, and the Timestamp's was refused as ``invalid format``.
    'IPv4 Record Route cut after its Length': ('internet.ipv4', 'IPv4', IPV4 + '0707', ['options', 2]),
    'IPv4 Timestamp cut after its Length': ('internet.ipv4', 'IPv4', IPV4 + '4408', ['options', 2]),
    'DCCP Change L cut after its type': ('transport.dccp', 'DCCP', DCCP + '20', ['options', 1]),
    'DCCP Timestamp cut after its type': ('transport.dccp', 'DCCP', DCCP + '29', ['options', 1]),
    'DCCP Data Checksum cut after its type, after another': ('transport.dccp', 'DCCP', DCCP + '012c',
                                                             ['options', 2]),
}

#: Each layer parsed on its own whose option Length contradicts itself: its module, its
#: class, its octets, and the refusal.
REFUSED = {
    'TCP MSS of Length 1': ('transport.tcp', 'TCP', TCP6 + '0201',
                            'Field options has an option whose Length ends inside its own header: '
                            '<Option.Maximum_Segment_Size: 2> at offset 0 of 4 declares 1 octet(s)'),
    'TCP MSS of Length 0': ('transport.tcp', 'TCP', TCP6 + '0200',
                            'Field options has an option whose Length declares no octet: '
                            '<Option.Maximum_Segment_Size: 2> at offset 0 of 4'),
    'TCP MSS past the area': ('transport.tcp', 'TCP', TCP6 + '0208', 'TCP: invalid format'),
    'TCP Multipath TCP of Length 1': ('transport.tcp', 'TCP', TCP6 + '1e01',
                                      'TCP: [OptNo 30] Length 1 ends inside its own header'),
    'IPv4 Router Alert of Length 1': ('internet.ipv4', 'IPv4', IPV4_6 + '9401',
                                      'Field options has an option whose Length ends inside its own header: '
                                      '<OptionNumber.RTRALT: 148> at offset 0 of 4 declares 1 octet(s)'),
    'IPv4 Router Alert past the area': ('internet.ipv4', 'IPv4', IPV4_6 + '940c', 'IPv4: invalid format'),
    'IPv4 unassigned option of Length 1': ('internet.ipv4', 'IPv4', IPV4_6 + '9601',
                                           "Field data resolved to a negative length; template='-1s'"),
    # RFC 4340, section 5.8: a Length under 2 is refused.
    'DCCP Change L of Length 1': ('transport.dccp', 'DCCP', DCCP + '2001',
                                  "Field value resolved to a negative length; template='-1s'"),
    'DCCP Data Checksum of Length 0': ('transport.dccp', 'DCCP', DCCP + '2c00',
                                       "Field checksum resolved to a negative length; template='-2s'"),
    'DCCP Change L past the area': ('transport.dccp', 'DCCP', DCCP + '2010',
                                    'Field options has an option that runs past the end of the data: '
                                    '<Option.Change_L: 32> at offset 0 of 8, with only 2 octet(s) of it present'),
}

#: The result of a site under a ``PCAPKIT_MIMIC`` value where it differs from the unset
#: value's: Scapy frames an IPv4 option by its fields, so this cut one is kept.
MIMICKED = {
    ('scapy', 'IPv4 Router Alert of Length 1'): [None, [], ['options', 2], [True, True]],
}


def expected(value: 'Optional[str]', label: 'str') -> 'list[Any]':
    """The refusal, ``SchemaWarning`` messages, short read and rebuilds of the site ``label``
    under ``PCAPKIT_MIMIC`` ``value``."""
    if (value, label) in MIMICKED:
        return MIMICKED[value, label]
    if label in SHORT:
        return [None, [], SHORT[label][3], [True, True]]
    return [REFUSED[label][3], [], None, None]


def parse(label: 'str') -> 'Any':
    """The layer of the site ``label`` of :data:`SHORT`, parsed on its own."""
    import importlib

    path, name, octets, _ = SHORT[label]
    data = bytes.fromhex(octets)
    return getattr(importlib.import_module('pcapkit.protocols.' + path), name)(data, len(data))


class MimicProcessTests(unittest.TestCase):
    """Each site, parsed on its own under every ``PCAPKIT_MIMIC`` value."""

    @classmethod
    def setUpClass(cls) -> None:
        sites = {label: (*site[:3], None) for table in (SHORT, REFUSED) for label, site in table.items()}
        cls.runs = {value: parse_under(value, sites) for value in VALUES}

    def test_a_cut_reads_short_and_rebuilds_as_captured(self) -> None:
        for value, run in self.runs.items():
            self.assertEqual(run['mimic'], value)
            for label in SHORT:
                with self.subTest(site=label, mimic=value):
                    self.assertEqual(run['results'][label], expected(value, label))

    def test_a_length_contradicting_itself_is_refused_quietly(self) -> None:
        for value, run in self.runs.items():
            self.assertEqual(run['mimic'], value)
            for label in REFUSED:
                with self.subTest(site=label, mimic=value):
                    self.assertEqual(run['results'][label], expected(value, label))


class InProcessTests(unittest.TestCase):
    """The cuts here: what they warn, behind a frame, and as a construction."""

    def test_a_cut_warns_nothing_and_its_rebuild_reads_the_same(self) -> None:
        for label in SHORT:
            with self.subTest(site=label):
                with collect_warnings() as messages:
                    layer = parse(label)
                    rebuilt = [type(layer).from_data(data).info for data in (layer.info, layer.info.to_dict())]
                self.assertEqual(rebuilt, [layer.info] * 2)
                self.assertEqual(messages, [])

    def test_a_security_option_cut_inside_its_fields_warns_nothing(self) -> None:
        """Whole, and cut after its Length or its classification level, under every value."""
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        for value in VALUES:
            for octets, short in ((SECURITY, None), (SECURITY[:44], ('options', 2)), (SECURITY[:46], ('options', 3))):
                data = bytes.fromhex(octets)
                with self.subTest(octets=len(data), mimic=value), mimic(value):
                    with collect_warnings() as messages:
                        layer = IPv4(data, len(data))
                    self.assertEqual((layer.info.get('__short_read__'), messages), (short, []))
                    with warnings.catch_warnings():
                        warnings.simplefilter('error')
                        IPv4(data, len(data))

    def test_behind_a_frame_the_layer_stays_raw(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.link.ethernet.protocol import Ethernet
        from pcapkit.protocols.misc.raw.protocol import Raw

        def ipv4(proto: 'int', octets: 'str') -> 'bytes':
            """An IPv4 header carrying ``octets`` as ``proto``, its Total Length ending with them."""
            payload = bytes.fromhex(octets)
            return (bytes.fromhex('4500') + (20 + len(payload)).to_bytes(2, 'big') + bytes.fromhex('00004000')
                    + bytes([64, proto]) + bytes(2) + bytes.fromhex('0a000001' '0a000002') + payload)

        frames = [(label, IPv4, ipv4(proto, SHORT[label][2]))
                  for proto, label in ((6, 'TCP MSS cut after its kind'), (6, 'TCP MSS cut after its Length'),
                                       (6, 'TCP MP_CAPABLE cut inside its key'),
                                       (33, 'DCCP Change L cut after its type'))]
        frames.extend((label, Ethernet, bytes(12) + b'\x08\x00' + bytes.fromhex(SHORT[label][2]))
                      for label in ('IPv4 Router Alert cut after its type', 'IPv4 MTU Probe cut after its Length'))
        for label, carrier, data in frames:
            with self.subTest(site=label):
                with collect_warnings() as messages:
                    layer = carrier(data).payload
                self.assertIs(type(layer), Raw)
                self.assertEqual(messages, [])

    def test_a_construction_from_a_cut_option_is_refused(self) -> None:
        """The octets captured of the option are no whole option to build from its data (#3519)."""
        from pcapkit.utilities.exceptions import ProtocolError

        for label, keywords in (('TCP MSS cut after its kind', {}),
                                ('IPv4 Router Alert cut after its type', {'src': '10.0.0.1', 'dst': '10.0.0.2'}),
                                ('DCCP Change L cut after its type', {'type': 0, 'x': False})):
            with self.subTest(site=label), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                layer = parse(label)
                with self.assertRaisesRegex(ProtocolError, r'\] __declared__ [0-9a-f]+ fails to read: '):
                    type(layer).from_fields(options=layer.info.options, **keywords)


if __name__ == '__main__':
    unittest.main()
