# -*- coding: utf-8 -*-
"""The :mod:`pcapkit.vendor.ospf.v3_instance_id` crawler renders the committed module (#4450).

It reads IANA's OSPFv3 Instance ID Address Family Values registry, which RFC 5838
section 2.1 creates and RFC 6969 updates. The page is recorded below, so nothing is
fetched or written.

"""
from __future__ import annotations

import unittest

from tests.vendor._crawler import ROOT, import_from_checkout, make_crawler, normalize

#: Test tier (#1958): the vendor extra is installed on latest alone, as for the
#: other crawler tests.
__tier__ = 'LATEST'

#: ``ospfv3-parameters-9.csv`` as IANA served it on 2026-12-31.
CSV = ('Value,Description,Reference\r\n'
       '0,Base IPv6 Unicast AF,[RFC 5838]\r\n'
       '1-31,Base IPv6 Unicast AF dependent on local policy,[RFC 5838]\r\n'
       '32,Base IPv6 Multicast,[RFC 5838]\r\n'
       '33-63,IPv6 Multicast AFs dependent on local policy,[RFC 5838]\r\n'
       '64,Base IPv4 Unicast AF,[RFC 5838]\r\n'
       '65-95,IPv4 Unicast AFs dependent on local policy,[RFC 5838]\r\n'
       '96,Base IPv4 Multicast,[RFC 5838]\r\n'
       '97-127,IPv4 Multicast AFs dependent on local policy,[RFC 5838]\r\n'
       '128-191,Unassigned,\r\n'
       '192-255,Reserved for Private Use,[RFC 6969]\r\n')


class V3InstanceIDCrawlerTests(unittest.TestCase):

    def test_crawler_reproduces_its_module(self) -> None:
        (crawler,) = import_from_checkout(self, 'pcapkit.vendor.ospf.v3_instance_id')
        vendor, lines = make_crawler(crawler.V3InstanceID, CSV)
        committed = (ROOT / 'pcapkit' / 'const' / 'ospf' / 'v3_instance_id.py').read_text(encoding='utf-8')
        self.assertEqual(normalize(vendor.context(lines)), committed)

    def test_link_and_flag(self) -> None:
        from pcapkit.vendor import OSPF_V3InstanceID
        from pcapkit.vendor.ospf.v3_instance_id import V3InstanceID

        self.assertIs(OSPF_V3InstanceID, V3InstanceID)
        self.assertEqual(V3InstanceID.LINK,
                         'https://www.iana.org/assignments/ospfv3-parameters/ospfv3-parameters-9.csv')
        self.assertEqual(V3InstanceID.FLAG, 'isinstance(value, int) and 0 <= value <= 255')


if __name__ == '__main__':
    unittest.main()
