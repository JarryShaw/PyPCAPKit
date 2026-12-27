# -*- coding: utf-8 -*-
"""The HandshakeType crawler's ``clean_name`` drops the reserved suffix (#4268)."""
from __future__ import annotations

import unittest

from tests.vendor._crawler import import_from_checkout

#: Test tier (#1958): the vendor extra is installed on latest alone, as for the
#: other crawler tests.
__tier__ = 'LATEST'


class HandshakeTypeCleanNameTests(unittest.TestCase):
    """What ``clean_name`` makes of a ``Description`` cell."""

    def clean(self, raw: 'str') -> 'str':
        (crawler,) = import_from_checkout(self, 'pcapkit.vendor.tls.handshake_type')
        # NOTE: ``Vendor.__init__`` fetches and writes; ``clean_name`` reads no state.
        vendor = crawler.HandshakeType.__new__(crawler.HandshakeType)
        return vendor.clean_name(raw)

    def test_reserved_suffix_is_dropped_after_lower_casing(self) -> None:
        self.assertEqual(self.clean('hello_request_RESERVED'), 'hello_request')

    def test_renamed_parenthetical_is_dropped(self) -> None:
        self.assertEqual(self.clean('new_session_ticket (renamed from "session_ticket")'), 'new_session_ticket')

    def test_name_without_the_suffix_is_kept(self) -> None:
        self.assertEqual(self.clean('client_hello'), 'client_hello')
        self.assertEqual(self.clean('reserved'), 'reserved')


if __name__ == '__main__':
    unittest.main()
