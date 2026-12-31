# -*- coding: utf-8 -*-
"""The :mod:`pcapkit.vendor.ospf.instance_id` crawler renders the committed module (#4440).

It reads IANA's OSPFv2 Instance ID registry, which RFC 6549 section 8 creates. The
page is recorded below, so nothing is fetched or written.

"""
from __future__ import annotations

import unittest

from tests.vendor._crawler import ROOT, import_from_checkout, make_crawler, normalize

#: Test tier (#1958): the vendor extra is installed on latest alone, as for the
#: other crawler tests.
__tier__ = 'LATEST'

#: ``instance-ids.csv`` as IANA served it on 2026-12-31.
CSV = ('Value,Designation,Reference\r\n'
       '0,Base IPv4 Unicast Instance,[RFC 6549]\r\n'
       '1,Base IPv4 Multicast Instance,[RFC 6549]\r\n'
       '2,Base IPv4 In-band Management Instance,[RFC 6549]\r\n'
       '3-127,Private Use,[RFC 6549]\r\n'
       '128-255,Unassigned,\r\n')


class InstanceIDCrawlerTests(unittest.TestCase):

    def test_crawler_reproduces_its_module(self) -> None:
        (crawler,) = import_from_checkout(self, 'pcapkit.vendor.ospf.instance_id')
        vendor, lines = make_crawler(crawler.InstanceID, CSV)
        committed = (ROOT / 'pcapkit' / 'const' / 'ospf' / 'instance_id.py').read_text(encoding='utf-8')
        self.assertEqual(normalize(vendor.context(lines)), committed)

    def test_link_and_flag(self) -> None:
        from pcapkit.vendor import OSPF_InstanceID
        from pcapkit.vendor.ospf.instance_id import InstanceID

        self.assertIs(OSPF_InstanceID, InstanceID)
        self.assertEqual(InstanceID.LINK, 'https://www.iana.org/assignments/ospfv2-parameters/instance-ids.csv')
        self.assertEqual(InstanceID.FLAG, 'isinstance(value, int) and 0 <= value <= 255')


if __name__ == '__main__':
    unittest.main()
