# -*- coding: utf-8 -*-
"""A HOPOPT or IPv6-Opts header cut after an option's type octet reads short, quietly (#3829).

Parsed on its own, a header the data ends right after an SMF_DPD option's type octet
read short, as #2727 has it, but warned ``SchemaWarning: packet length < 0`` twice
first: ``smf_dpd_data_selector`` reads the option again behind its forward match, as a
``SchemaField`` of ``Opt Data Len`` plus two octets, and the identification-based
schema's fields ran past the two octets the cut's zero leaves it. That schema is now
read as ending with the data, so its fields past the cut are the short read (#2880).
Inside IPv6, the same cut behind a PadN warned as often, and again on the rebuild.

The #2880 sweep cuts each header built with no options, so it never reached the option.
Here every option type, registered or not, is carried alone in the header ``make()``
builds and cut after its type octet, so a sibling selector of the same shape is caught
too. Under each ``PCAPKIT_MIMIC`` value nothing is reported: the header reads short on
its own and is kept as that short read inside IPv6, an MPL option's too (#3836); each
rebuilds quietly to the octets and values parsed.

Every case builds its own octets and reads no capture. Classes are imported inside each
test.

"""

import struct
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import VALUES, collect_logs_and_warnings, mimic, time_limit

if TYPE_CHECKING:
    from typing import Any, Iterator

#: Test tier (#1958): a sweep that cuts a header after every option type octet.
__tier__ = 'LATEST'

#: A PadN of six octets. Behind it, a cut after the option's type octet leaves nine
#: octets of the header, past the eight under which IPv6 keeps it as raw octets (#1170).
PADN = bytes.fromhex('010400000000')


def codes(header: 'Any') -> 'list[int]':
    """The option types ``header`` holds, in order."""
    return [int(code) for code, _ in header.info.options.items(multi=True)]


class OptionTypeCutTests(unittest.TestCase):
    """Pin a header cut after each option type octet as a quiet short read."""

    def cuts(self) -> 'Iterator[tuple[Any, Any, int, bytes, bytes]]':
        """Each header class, its key in IPv6, an option type, the header carrying
        the option alone cut after its type octet, and an IPv6 packet carrying the
        option behind a PadN, in a header one 8-octet unit longer, cut there, its
        Payload Length the whole header's."""
        from pcapkit.const.ipv6.extension_header import ExtensionHeader
        from pcapkit.protocols.internet.hopopt.protocol import HOPOPT
        from pcapkit.protocols.internet.ipv6_opts.protocol import IPv6_Opts

        for cls, key in ((HOPOPT, ExtensionHeader.HOPOPT), (IPv6_Opts, ExtensionHeader.IPv6_Opts)):
            for code in range(256):
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    whole = cls.from_fields(next=59, options=[(code, {})], payload=b'').data
                # NOTE: The type octet is the code's, as ``make()`` writes a lone Pad1 as padding.
                alone = whole[:2] + bytes([code])
                behind = bytes([59, whole[1] + 1]) + PADN + bytes([code])
                packet = (struct.pack('!IHBB', 6 << 28, len(whole) + 8, int(key), 64)
                          + bytes(32) + behind)
                yield cls, key, code, alone, packet

    def test_a_cut_after_each_type_octet_reads_short_quietly(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for cls, key, code, alone, packet in self.cuts():
            for value in VALUES:
                with self.subTest(header=cls.__name__, code=code, mimic=value), mimic(value):
                    with time_limit(), collect_logs_and_warnings() as messages:
                        header = cls(alone)
                        ip6 = IPv6(packet)
                    self.assertEqual(messages, [])
                    kept = ip6.extension_headers.get(key)
                    self.assertEqual(header.data, alone)
                    self.assertEqual(header.info.get('__short_read__'), ('options', 1))
                    self.assertEqual(codes(header), [code])
                    self.assertEqual(kept.info.get('__short_read__'), ('options', 7))
                    self.assertEqual(codes(kept), [1, code])

                    for owner, layer, raw in ((IPv6, ip6, packet), (cls, header, alone)):
                        with collect_logs_and_warnings() as messages:
                            rebuilt = owner.from_data(layer.info)
                        self.assertEqual((rebuilt.data.hex(), messages), (raw.hex(), []))
                        self.assertEqual(rebuilt.info, layer.info)


if __name__ == '__main__':
    unittest.main()
