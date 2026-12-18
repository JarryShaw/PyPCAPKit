# -*- coding: utf-8 -*-
"""A short MPL, SMF DPD or CALIPSO option is framed as each ``PCAPKIT_MIMIC`` row frames a short option (#3911).

``mpl_opt_pad_len``, ``smf_i_dpd_id_len``, ``calipso_pad_len`` and
``smf_dpd_data_selector`` raised on an ``Opt Data Len`` too short for the fields, so
the whole HOPOPT or IPv6-Opts header was kept as ``Raw`` under every value, before
``OptionField`` compared the Length with the fields. They now leave the fields to run
past it, so each value frames the option as its row has it: unset, at its Length,
warned of; ``dpkt`` and ``scapy``, at its Length, silently; ``wireshark``, by its
fields, the next option read where they end, flagged only for a CALIPSO option below
an ``Opt Data Len`` of 8, but for an SMF H-DPD option of no data, which it ends at its
Length silently. Each header below is one tshark 5.0.1 read, its output quoted.

Every octet string is built here. Classes are imported inside each test.

"""
from __future__ import annotations

import unittest
from typing import TYPE_CHECKING

from tests.protocols.test_option_length_mimic_3296_unit import MimicTestCase

if TYPE_CHECKING:
    from typing import Any, Callable

#: Test tier (#1958): a handful of options, under each engine.
__tier__ = 'LATEST'

#: Each engine but Wireshark, which frames the option at its Length.
LENGTH_ENGINES = (None, 'dpkt', 'scapy')


def header(options: bytes) -> bytes:
    """A HOPOPT or IPv6-Opts header carrying ``options``, a multiple of 8 octets with the two before them."""
    return bytes([59, (2 + len(options)) // 8 - 1]) + options


def readers() -> 'dict[str, Callable[[bytes], Any]]':
    """Each header's reader of ``raw``, by its name."""
    from pcapkit.protocols.internet.hopopt.protocol import HOPOPT
    from pcapkit.protocols.internet.ipv6_opts.protocol import IPv6_Opts
    return {'HOPOPT': lambda raw: HOPOPT(raw, len(raw), extension=True),
            'IPv6-Opts': lambda raw: IPv6_Opts(raw, len(raw), extension=True)}


class ShortFieldsTests(MimicTestCase):
    """An option whose fields run past its ``Opt Data Len``, then the PadN tshark reads after them."""

    def check(self, option: str, padding: str, by_length: 'list[tuple[str, int]]',
              by_fields: 'list[tuple[str, int]]', flagged: bool) -> None:
        """``option`` then ``padding`` read in each header, under each value, as its row frames them."""
        from pcapkit.protocols.internet.ipv6_opts.protocol import IPv6_Opts

        raw = header(bytes.fromhex(option + padding))
        build = lambda: IPv6_Opts.from_fields(next=59, options=[bytes.fromhex(option)],  # noqa: E731
                                              extension=True)
        for name, read in readers().items():
            for engine in LENGTH_ENGINES + ('wireshark',):
                with self.subTest(engine=engine, header=name):
                    warned = int(engine is None or engine == 'wireshark' and flagged)
                    layer = self.read(read, raw, engine, warned=warned)
                    self.assertEqual([(value.type.name, value.length) for _, value in
                                      layer.info.options.items(multi=True)],
                                     by_fields if engine == 'wireshark' else by_length)
        for engine in LENGTH_ENGINES + ('wireshark',):
            with self.subTest(engine=engine, build=True):
                if engine is None or engine == 'wireshark' and flagged:
                    self.refused(build, engine)
                else:
                    self.built(build, engine)

    def test_an_mpl_option(self) -> None:
        # Opt Data Len 2, its 16-bit Seed ID past it. tshark: "Sequence: 0x01", "Seed ID: 0000",
        # then "PadN", "Length: 6", with no expert info.
        self.check('6d0240010000', '0106000000000000',
                   [('MPL_Option', 4), ('Pad1', 1), ('Pad1', 1), ('PadN', 8)],
                   [('MPL_Option', 4), ('PadN', 8)], flagged=False)

    def test_an_smf_i_dpd_option(self) -> None:
        # Opt Data Len 1, its 4-octet TaggerID past it. tshark: "TaggerID Type: IPv4 (2)",
        # "TaggerID: 00000000", then "PadN", "Length: 5", with no expert info.
        self.check('08012300000000', '01050000000000',
                   [('SMF_DPD', 3)] + [('Pad1', 1)] * 4 + [('PadN', 7)],
                   [('SMF_DPD', 3), ('PadN', 7)], flagged=False)

    def test_an_smf_i_dpd_option_of_no_data(self) -> None:
        # Opt Data Len 0, its NULL TaggerID's octet past it. tshark: "H-bit: False",
        # "TaggerID Type: NULL (0)", then "PadN", "Length: 9", with no expert info.
        self.check('080000', '0109' + '00' * 9,
                   [('SMF_DPD', 2), ('Pad1', 1), ('PadN', 11)],
                   [('SMF_DPD', 2), ('PadN', 11)], flagged=False)

    def test_an_smf_h_dpd_option_of_no_data(self) -> None:
        # Opt Data Len 0, its H-bit's octet past it. tshark: "H-bit: True", "Hash Assist
        # Value: <MISSING>", then "Unknown IPv6 Option (163)" from that octet, "Length: 0",
        # and "PadN", "Length: 8", with no expert info for the SMF option.
        by_length = [('SMF_DPD', 2), ('Unassigned', 2), ('PadN', 10)]
        self.check('0800a300', '0108' + '00' * 8, by_length, by_length, flagged=False)

    def test_a_calipso_option(self) -> None:
        # Opt Data Len 4, its fixed fields past it. tshark: "CALIPSO: Invalid Length (4 bytes)",
        # "Checksum: 0x0000", then "PadN", "Length: 2".
        self.check('07040000000100010000', '01020000',
                   [('CALIPSO', 6), ('Pad1', 1), ('PadN', 2), ('Pad1', 1), ('PadN', 4)],
                   [('CALIPSO', 6), ('PadN', 4)], flagged=True)

    def test_a_calipso_option_short_of_its_checksum(self) -> None:
        # Read within an Opt Data Len of 4, the option holds no checksum, which
        # ``PCAPKIT_CHECKSUM_VERIFY`` reports as truncated.
        from unittest import mock

        from pcapkit.const.ipv6.option import Option as Enum_Option
        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.utilities import config

        raw = header(bytes.fromhex('07040000000100010000' '01020000'))
        for name, read in readers().items():
            with self.subTest(header=name), mock.patch.object(config, 'CHECKSUM_VERIFY', True):
                layer = self.read(read, raw, None, warned=1)
                status = layer.info.options[Enum_Option.CALIPSO].checksum_status
                self.assertIs(status, ChecksumStatus.TRUNCATED)

    def test_a_calipso_option_of_8(self) -> None:
        # Opt Data Len 8, its compartment bitmap past it. tshark: "Compartment Bitmap: 00000000",
        # then "PadN", "Length: 6", with no expert info.
        self.check('0708000000010100abcd00000000', '0106000000000000',
                   [('CALIPSO', 10)] + [('Pad1', 1)] * 4 + [('PadN', 8)],
                   [('CALIPSO', 10), ('PadN', 8)], flagged=False)


if __name__ == '__main__':
    unittest.main()
