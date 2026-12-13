# -*- coding: utf-8 -*-
"""A DHCPv6 option entry, and an entry nested in an option, refuses a misspelt key (#3635).

``DHCPv6._make_dhcpv6_options`` read an option's ``data`` and ``length`` with
``get``, and the Client FQDN option's ``flags``, a Vendor-specific Information
option's vendor options, an NTP Server option's suboptions and an Authentication
option's reconfigure key were read the same way, so a misspelt key built the option
from defaults. Each raises :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword`
naming the closest key, as DHCP's do, while a parsed option rebuilds from its data
model and from its ``to_dict()``.

"""
from __future__ import annotations

import unittest
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): hand-picked builds, one per entry a builder reads.
__tier__ = 'ALL'

#: Each option with a nested entry, built under the names of its data models.
OPTIONS = [
    {'code': 39, 'data': {'flags': {'s': True}, 'name': 'host.example.'}},
    {'code': 17, 'data': {'enterprise': 9, 'options': [{'code': 1, 'data': b'x'}]}},
    {'code': 56, 'data': {'suboptions': [{'code': 1, 'data': '2001:db8::1', 'length': 16}]}},
    {'code': 56, 'data': {'suboptions': [{'code': 3, 'data': 'ntp.example.'}]}},
    {'code': 11, 'data': {'protocol': 3, 'algorithm': 1, 'rdm': 0, 'replay': 1,
                          'info': {'type': 1, 'value': bytes(range(16))}}},
]  # type: list[dict[str, Any]]


def build(options: 'Any') -> 'bytes':
    """Build a Reply carrying ``options``."""
    from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6

    return DHCPv6.from_fields(msg_type=7, transaction_id=0xA1B2, options=options).data


class EntryKeywordTests(unittest.TestCase):
    """A misspelt key of an option or its nested entry raises; a parsed option rebuilds."""

    def test_a_misspelt_key_raises(self) -> 'None':
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        for options, error in (
            ([{'code': 39, 'data': {'name': ''}, 'lenght': 3}],
             r"^DHCPv6: \[Option 39\] unexpected keyword\(s\): 'lenght' \(did you mean 'length'\?\)$"),
            ([{'code': 39, 'data': {'flags': {'ss': True}, 'name': ''}}],
             r"^DHCPv6: \[Option 39\] flags unexpected keyword\(s\): 'ss' \(did you mean 's'\?\)$"),
            ([{'code': 17, 'data': {'enterprise': 9, 'options': [{'code': 1, 'dtaa': b'x'}]}}],
             r"^DHCPv6: \[Option 17\] vendor option unexpected keyword\(s\): 'dtaa' \(did you mean 'data'\?\)$"),
            ([{'code': 56, 'data': {'suboptions': [{'code': 1, 'data': '2001:db8::1', 'ttl': 5}]}}],
             r"^DHCPv6: \[Option 56\] suboption unexpected keyword\(s\): 'ttl'$"),
            ([{'code': 11, 'data': {'protocol': 3, 'algorithm': 1, 'rdm': 0,
                                    'info': {'type': 1, 'valeu': bytes(16)}}}],
             r"^DHCPv6: \[Option 11\] authentication information unexpected keyword\(s\): 'valeu' "
             r"\(did you mean 'value'\?\)$"),
        ):
            with self.subTest(options=options), self.assertRaisesRegex(UnexpectedKeyword, error):
                build(options)

    def test_a_parsed_option_rebuilds(self) -> 'None':
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6

        for option in OPTIONS:
            with self.subTest(code=option['code']):
                raw = build([option])
                parsed = DHCPv6(raw).info.options
                self.assertEqual(build(parsed).hex(), raw.hex())
                self.assertEqual(build([entry.to_dict() for entry in parsed]).hex(), raw.hex())

    def test_a_non_mapping_entry_keeps_its_error(self) -> 'None':
        from pcapkit.utilities.exceptions import ProtocolError

        for options, error in (
            ([{'code': 39, 'data': {'flags': 1}}], r'^DHCPv6: \[Option 39\] invalid flags: 1$'),
            ([{'code': 17, 'data': {'options': [b'x']}}], r"^DHCPv6: \[Option 17\] invalid vendor option: b'x'$"),
            ([{'code': 56, 'data': {'suboptions': [{'data': b''}]}}],
             r"^DHCPv6: \[Option 56\] invalid suboption: \{'data': b''\}$"),
        ):
            with self.subTest(options=options), self.assertRaisesRegex(ProtocolError, error):
                build(options)


if __name__ == '__main__':
    unittest.main()
