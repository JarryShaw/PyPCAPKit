# -*- coding: utf-8 -*-
"""The Mobility Header reads on past a status or code its RFC leaves unassigned, and
warns (GitHub issue #3238).

RFC 5568 defines the FBack status (section 6.2.3) and the IPv6 Address/Prefix option code
(section 6.4.2) inline, RFC 6705 the LRA status (section 10.2) and RFC 5949 the LMA Address
option code (section 6.2.2), with no IANA registry behind any. A value none assigns is a
value rule the reader can read past: a parse keeps it as an ``int`` and warns once, a
rebuild gives the octets back and reports what its parse did, and a construction refuses
it, as #3234 rules. Wireshark reads each silently, so under ``PCAPKIT_MIMIC=wireshark``
neither warns nor refuses; dpkt and Scapy dissect none of them, so their values are as
unset. The parse raised ``EnumValueError``, which a next-layer fallback keeps loud
(#2588), while ``make`` took any code.

Every case builds its own octets, so this belongs to the unit tier.

"""
from __future__ import annotations

import contextlib
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class
from tests.foundation import _roundtrip as wire

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): a per-protocol field-by-field table.
__tier__ = 'LATEST'

#: An FBack message, next header 59: status, then K set, sequence number and lifetime,
#: then a PadN of two octets (RFC 5568, section 6.2.3).
FBACK = '3b010900' '0000' '{:02x}80' '1234' '000a' '0102' '0000'
#: An LRA message, next header 59: sequence number, U set, status and lifetime, then a
#: PadN of two octets (RFC 6705, section 10.2).
LRA = '3b011200' '0000' '0004' '80' '{:02x}' '0258' '0102' '0000'
#: A Handover Initiate message, next header 59, carrying an IPv6 Address/Prefix option
#: of the code (RFC 5568, sections 6.2.5 and 6.4.2), then a PadN of ten octets.
HI = ('3b040e00' '0000' '0102' 'c0' '01' '2212' '{:02x}' '40' '20010db8000200000000000000000000'
      '0108' '0000000000000000')
#: A Binding Update, next header 59, carrying an LMA Address option of the code with an
#: IPv4 address (RFC 5949, section 6.2.2), then a PadN of four octets.
BU = '3b020500' '0000' '0001' '0000' '0001' '2906' '{:02x}' '00' 'c0000201' '0102' '0000'

#: Each closed enumeration, by name: its octets, an assigned code, unassigned codes, and
#: where the parsed value is found.
CASES = {
    'FastBindingAcknowledgmentStatus': (FBACK, 128, (2, 77, 127, 132, 255), ('status',)),
    'LocalizedRoutingStatus': (LRA, 129, (1, 50, 130, 255), ('status',)),
    'IPv6AddressPrefixCode': (HI, 2, (0, 5, 255), ('options', 'Mobility_Header_IPv6_Address_Prefix', 'code')),
    'LMAAddressCode': (BU, 2, (3, 50, 255), ('options', 'Local_Mobility_Anchor_Address_Option', 'code')),
}


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


def octets(template: str, code: int) -> bytes:
    """``template`` with ``code`` in it."""
    return bytes.fromhex(template.format(code))


def value(info: 'Any', path: 'tuple[str, ...]') -> 'Any':
    """The parsed code ``path`` leads to in ``info``."""
    from pcapkit.const.mh.option import Option

    if path[0] == 'options':
        return info.options[Option[path[1]]].code
    return info[path[0]]


def messages(caught: 'list[warnings.WarningMessage]') -> 'list[str]':
    """The text of every warning ``caught``."""
    return [str(item.message) for item in caught]


class MHClosedCodeTests(unittest.TestCase):
    """An unassigned code of a closed enumeration warns on parse and is refused on construction."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def parse(self, raw: bytes) -> 'tuple[Any, list[warnings.WarningMessage]]':
        """``raw`` parsed as a Mobility Header, and the warnings it gave."""
        from pcapkit.protocols.internet.mh.protocol import MH

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            mh = MH(raw, len(raw))
        return mh, caught

    def test_assigned_codes_are_the_control(self) -> None:
        from pcapkit.protocols.internet.mh import protocol

        for name, (template, code, _, path) in CASES.items():
            raw = octets(template, code)
            with self.subTest(enum=name):
                mh, caught = self.parse(raw)
                self.assertEqual(messages(caught), [])
                self.assertIs(value(mh.info, path), getattr(protocol, name)(code))
                self.assertEqual(protocol.MH.from_data(mh.info).data.hex(), raw.hex())

    def test_parse_reads_on_and_warns_once(self) -> None:
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.utilities.warnings import ProtocolWarning

        for name, (template, _, codes, path) in CASES.items():
            for code in codes:
                raw = octets(template, code)
                with self.subTest(enum=name, code=code):
                    mh, caught = self.parse(raw)
                    self.assertEqual(len(caught), 1)
                    self.assertIs(caught[0].category, ProtocolWarning)
                    self.assertRegex(str(caught[0].message), rf'^MH: .*: {code} is no {name}$')
                    parsed = value(mh.info, path)
                    self.assertEqual((type(parsed), parsed), (int, code))

                    with warnings.catch_warnings(record=True) as again:
                        warnings.simplefilter('always')
                        rebuilt = MH.from_data(mh.info).data
                    self.assertEqual(rebuilt.hex(), raw.hex())
                    self.assertEqual(messages(again), messages(caught))

    def test_under_ipv6_reads_on_without_a_refusal(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.internet.mh.protocol import MH

        for name, (template, _, codes, _) in CASES.items():
            raw = wire.ipv6(octets(template, codes[0]), nxt=135)
            with self.subTest(enum=name):
                with warnings.catch_warnings(record=True):
                    warnings.simplefilter('always')
                    with self.assertLogs('pcapkit', level='DEBUG') as logs:
                        ipv6 = IPv6(raw, len(raw))
                    rebuilt = IPv6.from_data(ipv6.info).data
                self.assertEqual([record.levelname for record in logs.records], ['WARNING'])
                self.assertEqual([type(ext) for _, ext in ipv6.extension_headers.items(multi=True)], [MH])
                self.assertEqual(rebuilt.hex(), raw.hex())

    def test_construction_refuses(self) -> None:
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.utilities.exceptions import ProtocolError

        for mimicked in (None, 'dpkt', 'scapy'):
            for name, (template, _, codes, _) in CASES.items():
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    info = self.parse(octets(template, codes[0]))[0].info
                with self.subTest(mimic=mimicked, enum=name), mimic(mimicked):
                    with self.assertRaisesRegex(ProtocolError, rf': {codes[0]} is no {name}$'):
                        MH.from_fields(next=info.next, type=info.type, checksum=info.chksum, data=info)

    def test_wireshark_reads_and_builds_silently(self) -> None:
        from pcapkit.protocols.internet.mh.protocol import MH

        for name, (template, _, codes, path) in CASES.items():
            raw = octets(template, codes[0])
            with self.subTest(enum=name), mimic('wireshark'):
                mh, caught = self.parse(raw)
                self.assertEqual(messages(caught), [])
                self.assertEqual(value(mh.info, path), codes[0])
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    built = MH.from_fields(next=mh.info.next, type=mh.info.type,
                                           checksum=mh.info.chksum, data=mh.info).data
                    rebuilt = MH.from_data(mh.info).data
                self.assertEqual(messages(caught), [])
                self.assertEqual((built.hex(), rebuilt.hex()), (raw.hex(), raw.hex()))

    def test_dpkt_and_scapy_warn_as_unset(self) -> None:
        for mimicked in ('dpkt', 'scapy'):
            for name, (template, _, codes, _) in CASES.items():
                with self.subTest(mimic=mimicked, enum=name), mimic(mimicked):
                    _, caught = self.parse(octets(template, codes[0]))
                    self.assertEqual(len(caught), 1)
                    self.assertIn(f'{codes[0]} is no {name}', str(caught[0].message))

    def test_a_pcapkit_bug_at_the_site_stays_loud(self) -> None:
        # an EnumValueError the FBack reader raises is no input refusal, so it logs (#2588)
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities.exceptions import EnumValueError

        def broken(*args: object, **kwargs: object) -> None:
            raise EnumValueError('MH: an enumeration bug')

        raw = wire.ipv6(octets(FBACK, 128), nxt=135)
        with mock.patch.object(MH, '_read_msg_fback', broken):
            with self.assertLogs('pcapkit', level='CRITICAL') as logs:
                ipv6 = IPv6(raw, len(raw))
        self.assertIs(type(ipv6.payload), Raw)
        self.assertIn('EnumValueError: MH: an enumeration bug', '\n'.join(logs.output))


if __name__ == '__main__':
    unittest.main()
