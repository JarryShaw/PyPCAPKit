# -*- coding: utf-8 -*-
"""The SupplementalDataType crawler renders the committed module (#2969).

The fixture is IANA's ``tls-parameters-12.csv``, the TLS Supplemental Data Formats
(RFC 4680, section 2), whole as its export read on 2026-12-11, joined at its CRLF
record separators. It is fed through the crawler's own ``request``, ``count`` and
``context``, with no fetch and no write.

"""
from __future__ import annotations

import unittest

from tests.vendor._crawler import ROOT, import_from_checkout, make_crawler, normalize

#: Test tier (#1958): the vendor extra is installed on latest alone, as for the
#: other crawler tests.
__tier__ = 'LATEST'

#: IANA's ``tls-parameters-12.csv``, as its export reads.
CSV = '\r\n'.join([
    'Value,Description,DTLS-OK,Reference,Comment',
    '0,user_mapping_data,Y,[RFC 4681],',
    '1-16385,Unassigned,,,',
    '16386,authz_data,Y,[RFC 5878],',
    '16387-65279,Unassigned,,,',
    '65280-65535,Reserved for Private Use,,[RFC 4680],',
]) + '\r\n'


class SupplementalDataTypeCrawlerTests(unittest.TestCase):
    """What the crawler makes of the registry's rows."""

    def render(self) -> 'str':
        (crawler,) = import_from_checkout(self, 'pcapkit.vendor.tls.supplemental_data_type')
        vendor, data = make_crawler(crawler.SupplementalDataType, CSV)
        return normalize(vendor.context(data))

    def test_each_row_becomes_a_member_or_a_range(self) -> None:
        text = self.render()
        for line in (
                '    #: user_mapping_data [:rfc:`4681`]\n    user_mapping_data = 0\n',
                '    #: authz_data [:rfc:`5878`]\n    authz_data = 16386\n',
                "        if 1 <= value <= 16385:\n            #: Unassigned\n"
                "            return cls._unregistered_member(value, 'Unassigned')\n",
                '        if 16387 <= value <= 65279:\n',
                "        if 65280 <= value <= 65535:\n            #: Reserved for Private Use [:rfc:`4680`]\n"
                "            return cls._unregistered_member(value, 'Reserved_for_Private_Use')\n",
                '        if not (isinstance(value, int) and 0 <= value <= 65535):\n',
        ):
            with self.subTest(line=line):
                self.assertIn(line, text)

    def test_the_committed_module_is_the_rendered_one(self) -> None:
        text = self.render()
        path = ROOT / 'pcapkit' / 'const' / 'tls' / 'supplemental_data_type.py'
        self.assertEqual(path.read_text(encoding='utf-8'), text)


if __name__ == '__main__':
    unittest.main()
