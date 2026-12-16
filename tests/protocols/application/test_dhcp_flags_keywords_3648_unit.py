# -*- coding: utf-8 -*-
"""A BOOTP, DHCPv4 or DHCPv6 message's ``flags`` mapping refuses a misspelt key (#3648).

The ``flags`` of a BOOTP or DHCPv4 message, and of a DHCPv4-query (RFC 7341,
section 6.1), were read out of a mapping with ``get``, so a misspelt key built
that flag clear. Each raises :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword`
naming the closest key, as an option's keys do (#3635), while a parsed message
rebuilds from its data model and from its ``to_dict()``.

"""
from __future__ import annotations

import unittest

#: Test tier (#1958): hand-picked builds, one per message whose flags take a mapping.
__tier__ = 'ALL'

#: The DHCPv4 Message option a DHCPv4-query carries, a BOOTREQUEST header's first octets.
QUERY_OPTIONS = [{'code': 87, 'data': b'\x01\x01\x06\x00'}]
#: The DHCP Message Type option of a DHCPDISCOVER.
DISCOVER_OPTIONS = [{'code': 53, 'data': {'type': 1}}]


class FlagsKeywordTests(unittest.TestCase):
    """A misspelt key of a message's ``flags`` raises; a parsed message rebuilds."""

    def test_a_misspelt_key_raises(self) -> 'None':
        from pcapkit.protocols.application.bootp.protocol import BOOTP
        from pcapkit.protocols.application.dhcpv4.protocol import DHCPv4
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        for build, error in (
            (lambda: BOOTP.from_fields(op=1, flags={'broadcats': True}),
             r"^BOOTP: flags unexpected keyword\(s\): 'broadcats' \(did you mean 'broadcast'\?\)$"),
            (lambda: DHCPv4.from_fields(op=1, flags={'broadcats': True}, options=DISCOVER_OPTIONS),
             r"^DHCPv4: flags unexpected keyword\(s\): 'broadcats' \(did you mean 'broadcast'\?\)$"),
            (lambda: DHCPv6.from_fields(msg_type=20, flags={'unicats': True}, options=QUERY_OPTIONS),
             r"^DHCPv6: flags unexpected keyword\(s\): 'unicats' \(did you mean 'unicast'\?\)$"),
        ):
            with self.subTest(error=error[1:7]), self.assertRaisesRegex(UnexpectedKeyword, error):
                build()

    def test_the_flags_named_build(self) -> 'None':
        from pcapkit.protocols.application.bootp.protocol import BOOTP
        from pcapkit.protocols.application.dhcpv4.protocol import DHCPv4
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6

        self.assertEqual(BOOTP.from_fields(op=1, flags={'broadcast': True}).data[10:12].hex(), '8000')
        self.assertEqual(DHCPv4.from_fields(op=1, flags={'broadcast': True},
                                            options=DISCOVER_OPTIONS).data[10:12].hex(), '8000')
        self.assertEqual(DHCPv6.from_fields(msg_type=20, flags={'unicast': True},
                                            options=QUERY_OPTIONS).data[:4].hex(), '14800000')

    def test_a_parsed_message_rebuilds(self) -> 'None':
        from pcapkit.protocols.application.bootp.protocol import BOOTP
        from pcapkit.protocols.application.dhcpv4.protocol import DHCPv4
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6

        for cls, raw in (
            (BOOTP, BOOTP.from_fields(op=1, flags={'broadcast': True, 'reserved': 0}).data),
            (DHCPv4, DHCPv4.from_fields(op=1, flags={'broadcast': True}, options=DISCOVER_OPTIONS).data),
            (DHCPv6, DHCPv6.from_fields(msg_type=20, flags={'unicast': True, 'mbz': 0}, options=QUERY_OPTIONS).data),
        ):
            with self.subTest(cls=cls.__name__):
                info = cls(raw).info
                self.assertEqual(cls.from_data(info).data.hex(), raw.hex())
                self.assertEqual(cls.from_data(info.to_dict()).data.hex(), raw.hex())


if __name__ == '__main__':
    unittest.main()
