# -*- coding: utf-8 -*-
"""A HOPOPT or IPv6-Opts option cut after a Length its fields disagree with reads short (#3871).

Parsed on its own, a header the data ends inside an option whose Opt Data Len, or a
Line Identification option's LineIDLen, disagrees with its fields was refused, while
the whole option is kept with the Length warning (#3259). A cut is a short read
(#2880), so ``OptionField`` reads such an option within the Length it read, as it does
a whole one (#3258): the header is kept, warns of the Length as the whole one does,
and rebuilds as captured. A cut before the octets sizing the fields leaves nothing
known to disagree, and reads quietly (#2727). A Length past the area is refused as in
the whole option. Under each ``PCAPKIT_MIMIC`` value the cut reads as the whole
option does (#3296). Read within its Length, the whole Line Identification option
warns of the Length alone, not that its line ID read past the header
(``packet length < 0``), on its own or before a payload.

Every case builds its own octets and reads no capture. Classes are imported inside
each test.

"""

import struct
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import collect_logs_and_warnings, mimic, time_limit

if TYPE_CHECKING:
    from typing import Any, Callable

#: Test tier (#1958): four options cut at every offset inside them.
__tier__ = 'LATEST'

#: The octets of a HOPOPT or IPv6-Opts header IPv6 keeps as its own layer: its
#: ``__length_hint__``, under which it is kept as raw octets (#1170).
OPTIONS_HINT = 8

#: A PadN of six octets, behind which an option starts past :data:`OPTIONS_HINT`.
PADN = bytes.fromhex('010400000000')

#: A payload after a header, which a field reading past the header reads into.
PAYLOAD = bytes.fromhex('deadbeef')

#: Each option whole, the octets of it a cut must hold for its fields to be sized, and
#: how its Length disagrees with them: the issue's three, and #3856's Line
#: Identification option whose LineIDLen leaves its Opt Data Len an octet.
OPTIONS = {
    'Router Alert': (bytes.fromhex('0503000000'), 2, 'more than its fields take (4)'),
    'Jumbo Payload': (bytes.fromhex('c2050000000000'), 2, 'more than its fields take (6)'),
    'Line Identification past it': (bytes.fromhex('8c0405aabbcc'), 3, 'fewer than its fields take'),
    'Line Identification short of it': (bytes.fromhex('8c0402aabb00'), 3, 'more than its fields take (5)'),
}

#: The SchemaWarning a layer kept with its header cut short gives (#2526), and the
#: RFC 2675 errors IPv6 warns of for a Jumbo Payload option it reads (#3270).
FRAME_WARNINGS = ('packet length < 0', 'IPv6: Jumbo Payload')


def header(options: bytes) -> bytes:
    """A whole header of next header 59 holding ``options``, a Pad1 or PadN filling it."""
    gap = -(len(options) + 2) % 8
    pad = bytes(gap) if gap < 2 else bytes([1, gap - 2]) + bytes(gap - 2)
    return bytes([59, (len(options) + gap + 2) // 8 - 1]) + options + pad


def ipv6(code: int, body: bytes, length: int) -> bytes:
    """An IPv6 packet carrying ``body`` as next header ``code``, its Payload Length ``length``."""
    return struct.pack('!IHBB', 6 << 28, length, code, 64) + bytes(32) + body


def warning(option: bytes, lead: bytes, whole: bytes, how: str) -> 'list[str]':
    """What reading ``option`` behind ``lead`` in the header ``whole`` reports of its
    Length, which disagrees with its fields ``how``."""
    from pcapkit.const.ipv6.option import Option

    text = (f'Field options has an option whose Length disagrees with its fields: {Option(option[0])!r} '
            f'at offset {len(lead)} of {len(whole) - 2} declares {len(option)} octet(s), {how}')
    return [f'WARNING: {text}', f'warned: {text}']


def lengths(messages: 'list[str]') -> 'list[str]':
    """``messages`` but those of :data:`FRAME_WARNINGS`."""
    return [text for text in messages if not any(each in text for each in FRAME_WARNINGS)]


class OptionCutLengthDisagreesTests(unittest.TestCase):
    """Pin an option cut after a Length its fields disagree with as its whole form."""

    def headers(self) -> 'list[tuple[Any, int]]':
        """HOPOPT and IPv6-Opts, with the next header code IPv6 gives each."""
        from pcapkit.protocols.internet.hopopt.protocol import HOPOPT
        from pcapkit.protocols.internet.ipv6_opts.protocol import IPv6_Opts

        return [(HOPOPT, 0), (IPv6_Opts, 60)]

    def parse(self, build: 'Callable[[], Any]') -> 'tuple[Any, list[str]]':
        """What ``build`` returns, and what it reported."""
        with time_limit(), collect_logs_and_warnings() as messages:
            layer = build()
        return layer, messages

    def assertRebuilds(self, cls: 'Any', layer: 'Any', raw: bytes,  # pylint: disable=invalid-name
                       reported: 'list[str]') -> None:
        """``cls`` rebuilt from ``layer``'s info and its dict gives ``raw``, reporting
        ``reported`` but :data:`FRAME_WARNINGS`."""
        for path, data in (('info', layer.info), ('dict', layer.info.to_dict())):
            with self.subTest(path=path):
                with collect_logs_and_warnings() as messages:
                    rebuilt = cls.from_data(data)
                self.assertEqual((rebuilt.data.hex(), lengths(messages)), (raw.hex(), reported))

    def test_the_whole_options_warn_of_their_length_alone(self) -> None:
        # on its own, and before a payload a field read past the header reads into
        for cls, _ in self.headers():
            for name, (option, _, how) in OPTIONS.items():
                for lead in (b'', PADN):
                    whole = header(lead + option)
                    for raw in (whole, whole + PAYLOAD):
                        with self.subTest(header=cls.__name__, option=name, raw=raw.hex()):
                            layer, messages = self.parse(lambda: cls(raw))  # pylint: disable=cell-var-from-loop
                            self.assertEqual((layer.data, messages), (raw, warning(option, lead, whole, how)))

    def test_a_cut_warns_as_the_whole_option_does(self) -> None:
        # each option, first in its header and behind a PadN, cut at every offset inside
        # it: a short read within its Length, which rebuilds as captured, warning as the
        # whole option does once the cut holds the octets sizing its fields, on its own
        # and inside IPv6, where a header of OPTIONS_HINT octets or more is kept as a layer
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for cls, next_header in self.headers():
            for name, (option, sized, how) in OPTIONS.items():
                for lead in (b'', PADN):
                    whole = header(lead + option)
                    start = 2 + len(lead)
                    for cut in range(start + 1, start + len(option)):
                        raw = whole[:cut]
                        reported = warning(option, lead, whole, how) if cut - start >= sized else []
                        with self.subTest(header=cls.__name__, option=name, raw=raw.hex()):
                            layer, messages = self.parse(lambda: cls(raw))  # pylint: disable=cell-var-from-loop
                            self.assertEqual((layer.data, messages), (raw, reported))
                            self.assertEqual(layer.info.get('__short_read__'), ('options', cut - 2))
                            # a cut before the Opt Data Len leaves it as zero
                            self.assertEqual(layer.info.options[option[0]].length,
                                             len(option) if cut > start + 1 else 2)
                            self.assertRebuilds(cls, layer, raw, [])

                            packet = ipv6(next_header, raw, len(whole))
                            kept = reported if cut >= OPTIONS_HINT else []
                            ip6, messages = self.parse(lambda: IPv6(packet))  # pylint: disable=cell-var-from-loop
                            self.assertEqual((ip6.data, lengths(messages)), (packet, kept))
                            self.assertRebuilds(IPv6, ip6, packet, kept)

    def test_a_cut_reads_as_the_whole_option_does_under_each_mimic(self) -> None:
        # under each PCAPKIT_MIMIC value a cut is kept, and once it holds the octets sizing
        # the fields, warns of its Length as the whole option does: Wireshark refuses no
        # fields running past the area, which the whole packet holds, and Scapy frames
        # the Router Alert and Jumbo Payload options by their fields, the cut as the whole
        for value in ('wireshark', 'dpkt', 'scapy'):
            for cls, _ in self.headers():
                for name, (option, sized, _) in OPTIONS.items():
                    for lead in (b'', PADN):
                        whole = header(lead + option)
                        start = 2 + len(lead)
                        with mimic(value):
                            _, expected = self.parse(lambda: cls(whole))  # pylint: disable=cell-var-from-loop
                        for cut in range(start + 1, start + len(option)):
                            raw = whole[:cut]
                            with self.subTest(mimic=value, header=cls.__name__, option=name, raw=raw.hex()), \
                                    mimic(value):
                                layer, messages = self.parse(lambda: cls(raw))  # pylint: disable=cell-var-from-loop
                                self.assertEqual((layer.data, messages),
                                                 (raw, expected if cut - start >= sized else []))
                                self.assertRebuilds(cls, layer, raw, [])

    def test_a_cut_option_whose_length_runs_past_the_area_is_refused_quietly(self) -> None:
        # behind a PadN in a header of 16 octets, an Opt Data Len past the 8 octets left,
        # the cut leaving the fields sized or not, is refused as in the whole option, and
        # kept as Raw inside IPv6, quietly
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities.exceptions import ProtocolError

        for cls, next_header in self.headers():
            for option in ('0507', '050700', '8c07', '8c0702', '8cff'):
                raw = bytes([59, 1]) + PADN + bytes.fromhex(option)
                with self.subTest(header=cls.__name__, raw=raw.hex()):
                    errors = []
                    for octets in (raw + bytes(16 - len(raw)), raw):
                        with collect_logs_and_warnings(), self.assertRaises(ProtocolError) as refusal:
                            cls(octets)
                        errors.append(str(refusal.exception))
                    self.assertIn('has an option whose Length runs past its area', errors[0])
                    self.assertEqual(errors[1], errors[0])

                    packet = ipv6(next_header, raw, 16)
                    ip6, messages = self.parse(lambda: IPv6(packet))  # pylint: disable=cell-var-from-loop
                    self.assertEqual((ip6.data, messages), (packet, []))
                    self.assertIs(type(ip6.payload), Raw)
                    self.assertRebuilds(IPv6, ip6, packet, [])


class HoldWarningsClearTests(unittest.TestCase):
    """Pin :meth:`hold_warnings.clear <pcapkit.utilities.warnings.hold_warnings.clear>`,
    with which the option list drops what an option's fields warned of."""

    def test_what_is_held_before_it_is_dropped(self) -> None:
        from pcapkit.utilities.warnings import SchemaWarning, hold_warnings, warn

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            with hold_warnings() as held:
                warn('dropped', SchemaWarning)
                held.clear()
                warn('held after', SchemaWarning)
                self.assertEqual(caught, [])
        self.assertEqual([str(item.message) for item in caught], ['held after'])


if __name__ == '__main__':
    unittest.main()
