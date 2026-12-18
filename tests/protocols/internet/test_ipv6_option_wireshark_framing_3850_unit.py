# -*- coding: utf-8 -*-
"""Under ``PCAPKIT_MIMIC=wireshark``, a short HOPOPT or IPv6-Opts option is framed as tshark 5.0.1 frames it (#3850).

``option_length_mimic`` followed ``dissect_opts`` as of Wireshark commit
``db604f140fd1``, which goes on at a short option's Opt Data Len. Wireshark 5.0.1's
``dissect_opts`` goes on where the option's dissector stops, past the Length, which
that dissector flags as ``ei_ipv6_opt_invalid_len``. Such an option is now framed by
its fields, the next option read where they end, and is warned of on a parse and
refused on a construction, as a value Wireshark flags is (#3316). One whose fields
run past the header ends at its Length, as before, since the octets past it are the
next header's, and a Line Identification option of Opt Data Len 0 ending the data is
as unset, not refused, as ``dissect_opt_lio`` reads nothing of it. Each case below but
the cut is one tshark 5.0.1 read, its output quoted; the cut reads as the whole option
does (#3871).

Every octet string is built here. Classes are imported inside each test.

"""
from __future__ import annotations

import unittest
from typing import TYPE_CHECKING

from tests._support import mimic
from tests.protocols._rebuild import reported
from tests.protocols.test_option_length_mimic_3296_unit import MimicTestCase, ipv6_opts
from tests.protocols.test_option_length_remaining_lists_3259_unit import hopopt

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a handful of options, under one engine.
__tier__ = 'LATEST'


def parse(raw: bytes) -> 'Any':
    """``raw`` read as a Destination Options header."""
    from pcapkit.protocols.internet.ipv6_opts.protocol import IPv6_Opts
    return IPv6_Opts(raw, len(raw), extension=True)


def parse_hopopt(raw: bytes) -> 'Any':
    """``raw`` read as a Hop-by-Hop Options header."""
    from pcapkit.protocols.internet.hopopt.protocol import HOPOPT
    return HOPOPT(raw, len(raw), extension=True)


class ShortOptionTests(MimicTestCase):
    """A short option, framed and reported as tshark 5.0.1 does."""

    def framing(self, layer: 'Any') -> 'list[tuple[Any, int]]':
        """Each option of ``layer``, with the octets its Length declares."""
        return [(option.type, option.length) for option in layer.info.options.values()]

    def test_a_short_router_alert(self) -> None:
        from pcapkit.const.ipv6.option import Option as Enum_Option
        from pcapkit.protocols.internet.ipv6_opts.protocol import IPv6_Opts

        # A Router Alert of Opt Data Len 1, then ``01 00``. tshark: "Router alert: Invalid
        # Length (1 bytes)", "Router Alert: RSVP (1)", then "PadN", "Length: 0".
        options = bytes.fromhex('050100010100')
        for read, raw in ((parse, ipv6_opts(options)), (parse_hopopt, hopopt(options))):
            with self.subTest(header=raw.hex()):
                layer = self.read(read, raw, 'wireshark', warned=1)
                self.assertEqual(self.framing(layer), [(Enum_Option.Router_Alert, 3), (Enum_Option.PadN, 2)])
                self.assertEqual(list(layer.info.options.values())[0]['__declared__'], options[:4])
        build = lambda: IPv6_Opts.from_fields(next=59, options=[options], extension=True)  # noqa: E731
        self.refused(build, 'wireshark')

    def test_a_short_jumbo_payload(self) -> None:
        from pcapkit.const.ipv6.option import Option as Enum_Option

        # A Jumbo Payload of Opt Data Len 2, then two zeros. tshark: "Jumbo Payload: Invalid
        # length (2 bytes)", "Payload Length: 65536", and no option after it.
        layer = self.read(parse, ipv6_opts(bytes.fromhex('c20200010000')), 'wireshark', warned=1)
        self.assertEqual(self.framing(layer), [(Enum_Option.Jumbo_Payload, 4)])

    def test_fields_past_the_header(self) -> None:
        from pcapkit.const.ipv6.option import Option as Enum_Option
        from pcapkit.protocols.internet.ipv6_opts.protocol import IPv6_Opts

        # A PadN, a Router Alert of Opt Data Len 0 at the header's sixth octet, a Pad1, then
        # what follows the header. tshark reads "Router Alert: RSVP (1)" from the Pad1 and the
        # octet after the header, and no Pad1; pcapkit ends the Router Alert at its Length.
        raw = ipv6_opts(bytes.fromhex('0101000500' + '00')) + bytes(range(1, 9))
        with mimic('wireshark'), reported() as messages:
            layer = parse(raw)
            self.assertEqual(bytes(IPv6_Opts.from_data(layer.info, extension=True)).hex(), raw[:8].hex())
        self.assertEqual(len(self.warnings(messages)), 2, messages)
        self.assertEqual(self.framing(layer), [(Enum_Option.PadN, 3), (Enum_Option.Router_Alert, 2),
                                               (Enum_Option.Pad1, 1)])

    def test_a_line_identification_option_of_no_data(self) -> None:
        # A Line Identification option of Opt Data Len 0, ending the data. tshark:
        # "Line-Identification Option: Invalid length (0 bytes)", and no "Malformed Packet",
        # as ``dissect_opt_lio`` reads nothing of it.
        layer = self.read(parse, ipv6_opts(bytes.fromhex('010200008c00')), 'wireshark', warned=1)
        self.assertEqual(len(layer.info.options), 2)

    def test_a_cut_after_the_length(self) -> None:
        # A Jumbo Payload of Opt Data Len 3, the data ending after its fourth octet: read as
        # the whole option is (#3871), by its fields, and warned of.
        raw = ipv6_opts(bytes.fromhex('c2030000'))
        layer = self.read(parse, raw, 'wireshark', warned=1)
        self.assertTrue(layer.__header__.options[0].__dict__.get('__fields_framed__'))
        self.assertEqual(list(layer.info.options.values())[0]['__declared__'], raw[2:])


if __name__ == '__main__':
    unittest.main()
