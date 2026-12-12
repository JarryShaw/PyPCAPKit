# -*- coding: utf-8 -*-
"""The :mod:`pcapkit.vendor.ntp` crawlers render the committed modules (#2968).

IANA publishes no registry for the Leap Indicator, the Mode or a control message's
Opcode, so their crawlers read ``DATA`` literals transcribed from RFC 5905, section 7.3,
and RFC 9327, section 2. The Reference Identifier, Kiss-o'-Death and Extension Field
Type registries are IANA's NTP Parameters (RFC 9748, section 4), fed here as rows in
the shape its CSV export gives them. Nothing is fetched or written.

"""
from __future__ import annotations

import pathlib
import unittest

#: Test tier (#1958): the vendor extra is installed on latest alone, as for the
#: other crawler tests.
__tier__ = 'LATEST'

#: The repository root.
ROOT = pathlib.Path(__file__).resolve().parents[2]

#: IANA's ``ntp-parameters-1.csv``, the Reference Identifier Codes, as its export
#: reads, split at its CRLF record separators as :meth:`Vendor.request` splits it.
REFERENCE_IDS = [
    '"ID",Clock Source,Reference',
    'GOES,Geosynchronous Orbit Environment Satellite,[RFC 5905]',
    'GPS,Global Position System,[RFC 5905]',
    'GAL,Galileo Positioning System,[RFC 5905]',
    'PPS,Generic pulse-per-second,[RFC 5905]',
    'IRIG,Inter-Range Instrumentation Group,[RFC 5905]',
    'WWVB,"LF Radio WWVB Ft. Collins, CO 60 kHz",[RFC 5905]',
    'DCF,"LF Radio DCF77 Mainflingen, DE 77.5 kHz",[RFC 5905]',
    'HBG,"LF Radio HBG Prangins, HB 75 kHz",[RFC 5905]',
    'MSF,"LF Radio MSF Anthorn, UK 60 kHz",[RFC 5905]',
    'JJY,"LF Radio JJY Fukushima, JP 40 kHz, Saga, JP 60 kHz",[RFC 5905]',
    'LORC,"MF Radio LORAN C station, 100 kHz",[RFC 5905]',
    'TDF,"MF Radio Allouis, FR 162 kHz",[RFC 5905]',
    'CHU,"HF Radio CHU Ottawa, Ontario",[RFC 5905]',
    'WWV,"HF Radio WWV Ft. Collins, CO",[RFC 5905]',
    'WWVH,"HF Radio WWVH Kauai, HI",[RFC 5905]',
    'NIST,NIST telephone modem,[RFC 5905]',
    'ACTS,NIST telephone modem,[RFC 5905]',
    'USNO,USNO telephone modem,[RFC 5905]',
    'PTB,European telephone modem,[RFC 5905]',
    'DFM,UTC(DFM),[DFM_AS]; [Jürgen_Appel]',
]

#: IANA's ``ntp-parameters-2.csv``, the Kiss-o'-Death Codes, likewise.
KISS_CODES = [
    '"ID",Meaning Source,Reference',
    'ACST,The association belongs to a unicast server,[RFC 5905]',
    'AUTH,Server authentication failed,[RFC 5905]',
    'AUTO,Autokey sequence failed,[RFC 5905]',
    'BCST,The association belongs to a broadcast server,[RFC 5905]',
    'CRYP,Cryptographic authentication or identification failed,[RFC 5905]',
    'DENY,Access denied by remote server,[RFC 5905]',
    'DROP,Lost peer in symmetric mode,[RFC 5905]',
    'RSTR,Access denied due to local policy,[RFC 5905]',
    'INIT,The association has not yet synchronized for the first time,[RFC 5905]',
    'MCST,The association belongs to a dynamically discovered server,[RFC 5905]',
    'NKEY,No key found. Either the key was never installed or is not trusted,[RFC 5905]',
    'NTSN,Network Time Security (NTS) negative-acknowledgment (NAK),"[RFC 8915, Section 5.7]"',
    'RATE,Rate exceeded. The server has temporarily denied access because the client exceeded the '
    'rate threshold,[RFC 5905]',
    'RMOT,Alteration of association from a remote host running ntpdc.,[RFC 5905]',
    'STEP,"A step change in system time has occurred, but the association has not yet resynchronized",'
    '[RFC 5905]',
]


def _render(crawler: 'type', data: 'object' = None) -> 'str':
    """The module ``crawler`` writes, as :meth:`Vendor.__init__ <pcapkit.vendor.default.Vendor.__init__>`
    writes it, from ``data`` or from its own ``DATA``, with no fetch and no write."""
    self = object.__new__(crawler)
    self.NAME = crawler.__name__
    self.DOCS = crawler.__doc__
    if data is None:
        data = self._request()
    self.record = self.count(data)
    lines = [line.rstrip() for line in self.context(data).splitlines() if not line or line.strip()]
    return '\n'.join(lines) + '\n'


def _committed(module: 'str') -> 'str':
    """The committed :mod:`pcapkit.const.ntp` module ``module``."""
    return (ROOT / 'pcapkit' / 'const' / 'ntp' / f'{module}.py').read_text(encoding='utf-8')


class NTPCrawlerTests(unittest.TestCase):
    """Each crawler against its committed module."""

    def test_crawlers_reproduce_their_modules(self) -> None:
        from pcapkit.vendor.ntp.control_opcode import ControlOpcode
        from pcapkit.vendor.ntp.kiss_code import KissCode
        from pcapkit.vendor.ntp.leap_indicator import LeapIndicator
        from pcapkit.vendor.ntp.mode import Mode
        from pcapkit.vendor.ntp.reference_id import ReferenceID

        for crawler, module, data in ((LeapIndicator, 'leap_indicator', None), (Mode, 'mode', None),
                                      (ControlOpcode, 'control_opcode', None),
                                      (ReferenceID, 'reference_id', REFERENCE_IDS),
                                      (KissCode, 'kiss_code', KISS_CODES)):
            with self.subTest(crawler=crawler.__name__):
                self.assertEqual(_render(crawler, data), _committed(module))

    def test_data_is_the_rfcs(self) -> None:
        """RFC 5905, section 7.3, Figures 9 and 10, and RFC 9327, section 2."""
        from pcapkit.vendor.ntp.control_opcode import DATA as OPCODES
        from pcapkit.vendor.ntp.leap_indicator import DATA as LEAPS
        from pcapkit.vendor.ntp.mode import DATA as MODES

        self.assertEqual(list(LEAPS), [0, 1, 2, 3])
        self.assertEqual(list(MODES), list(range(8)))
        self.assertEqual(list(OPCODES), [*range(13), 31])

    def test_extension_field_types(self) -> None:
        """A hexadecimal Field Type, a range, a type the registry gives twice, and a
        reference to a person, which the registry may cite as the others do."""
        from pcapkit.vendor.ntp.extension_field import ExtensionField

        text = _render(ExtensionField, [
            'Field Type,Meaning,Reference',
            '0x0000,Crypto-NAK; authentication failure,[RFC 5905]',
            '0x0002,Reserved for historic reasons,[RFC 9748]',
            '0x0102,Reserved for historic reasons,[RFC 9748]',
            '0x0104,Unique Identifier,"[RFC 8915, Section 5.3]"',
            '0x010A,Network Correction,[RFC 10030]',
            '0x0204,Autokey Message Request,[RFC 5906]',
            '0x0204,NTS Cookie,"[RFC 8915, Section 5.4]"',
            '0xC209,MV Identity Message Error Response,[RFC 5906]',
            '0x2005,UDP Checksum Complement,[RFC 7821]; [Jane_Doe]',
            '0xF000-0xFFFF,Reserved for Private or Experimental Use,[RFC 9748]',
        ])
        for line in ('    Crypto_NAK_authentication_failure = 0x0000',
                     '    Reserved_for_historic_reasons_0x0002 = 0x0002',
                     '    Reserved_for_historic_reasons_0x0102 = 0x0102',
                     '    Unique_Identifier = 0x0104', '#: Unique Identifier [:rfc:`8915#section-5.3`]',
                     '    Network_Correction = 0x010a', '#: Network Correction [:rfc:`10030`]',
                     '    Autokey_Message_Request = 0x0204', '    NTS_Cookie = 0x0204',
                     '    MV_Identity_Message_Error_Response = 0xc209',
                     '#: UDP Checksum Complement [:rfc:`7821`][Jane Doe]',
                     'if 0xf000 <= value <= 0xffff:',
                     "return cls._unregistered_member(value, 'Reserved_for_Private_or_Experimental_Use')",
                     "return cls._unregistered_member(value, 'Unassigned')"):
            with self.subTest(line=line):
                self.assertIn(line, text)

    def test_an_identifier_outside_rfc_9748_raises(self) -> None:
        """RFC 9748, section 4: one to four upper-case letters or digits."""
        from pcapkit.vendor.ntp.kiss_code import KissCode
        from pcapkit.vendor.ntp.reference_id import ReferenceID

        for crawler in (ReferenceID, KissCode):
            for code in ('gps', 'GOESX', 'G-1', ''):
                with self.subTest(crawler=crawler.__name__, code=code), self.assertRaises(ValueError):
                    _render(crawler, [REFERENCE_IDS[0], f'{code},Clock,[RFC 5905]'])

    def test_links(self) -> None:
        from pcapkit.vendor.ntp.extension_field import ExtensionField
        from pcapkit.vendor.ntp.kiss_code import KissCode
        from pcapkit.vendor.ntp.reference_id import ReferenceID

        for crawler, number in ((ReferenceID, 1), (KissCode, 2), (ExtensionField, 3)):
            with self.subTest(crawler=crawler.__name__):
                self.assertEqual(crawler.LINK,
                                 f'https://www.iana.org/assignments/ntp-parameters/ntp-parameters-{number}.csv')

    def test_exports(self) -> None:
        import pcapkit.const.ntp as const
        import pcapkit.vendor.ntp as vendor

        self.assertEqual(vendor.__all__, const.__all__)
        for name in vendor.__all__:
            with self.subTest(name=name):
                self.assertEqual(getattr(vendor, name).__name__, getattr(const, name).__name__)


if __name__ == '__main__':
    unittest.main()
