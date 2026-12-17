# -*- coding: utf-8 -*-
"""GitHub issue #3546: the crawlers of CBCP's Code and Callback Type registries.

IANA keeps no registry of them, so each crawler reads the values [MS-CBCP] sections
2.2.4 and 2.2.3 define from a table of its own, fed through its own ``request``,
``count`` and ``process``, and option type 4 from Microsoft's Internet-Draft of the
protocol. Neither names a value 0 Vendor-Specific, as CBCP has no vendor-extensible
fields ([MS-CBCP] section 1.8), and each resolves every value it does not list as
Unassigned.

"""
from __future__ import annotations

import importlib.util
import unittest
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): renders constant modules from recorded data, which the vendor
#: scripts regenerate on one interpreter.
__tier__ = 'LATEST'

#: Every distribution importing :mod:`pcapkit.vendor` needs.
VENDOR_DEPS = ('requests', 'bs4', 'html5lib')

#: Whether the crawlers are importable at all.
HAS_VENDOR_DEPS = all(importlib.util.find_spec(name) is not None for name in VENDOR_DEPS)

#: The fallback of a crawler past every value it lists.
UNASSIGNED = "return cls._unregistered_member(value, 'Unassigned')"


@unittest.skipUnless(HAS_VENDOR_DEPS, f'vendor extra not installed ({", ".join(VENDOR_DEPS)})')
class PPPCBCPCrawlerTests(unittest.TestCase):
    """The rendered members, their comments and the fallback, line by line."""

    @staticmethod
    def _process(cls: 'Any') -> 'tuple[list[str], list[str]]':
        """``process`` as ``__init__`` would run it, without the write."""
        vendor = cls.__new__(cls)
        vendor.NAME = cls.__name__
        vendor.DOCS = cls.__doc__
        data = vendor.request()
        vendor.record = vendor.count(data)
        return vendor.process(data)

    @staticmethod
    def _split(enum: 'list[str]') -> 'list[tuple[str, str]]':
        """The comment and the ``name = value`` line of each member."""
        return [tuple(entry.rsplit('\n    ', 1)) for entry in enum]  # type: ignore[misc]

    def test_codes_follow_ms_cbcp(self) -> None:
        from pcapkit.vendor.ppp.cbcp_code import CBCPCode

        enum, miss = self._process(CBCPCode)
        self.assertEqual(self._split(enum), [
            ('#: Callback Request [MS-CBCP section 2.2.4.1]', 'Callback_Request = 1'),
            ('#: Callback Response [MS-CBCP section 2.2.4.2]', 'Callback_Response = 2'),
            ('#: Callback Acknowledgment [MS-CBCP section 2.2.4.3]', 'Callback_Acknowledgment = 3'),
        ])
        self.assertEqual(miss, ['#: Unassigned [MS-CBCP section 2.2.4]', UNASSIGNED])

    def test_option_types_follow_ms_cbcp_and_its_draft(self) -> None:
        from pcapkit.vendor.ppp.cbcp_option import CBCPOption

        enum, miss = self._process(CBCPOption)
        self.assertEqual(self._split(enum), [
            ('#: No callback [MS-CBCP section 2.2.3]', 'No_Callback = 1'),
            ('#: Callback to a user-specified number [MS-CBCP section 2.2.3]', 'User_Specified_Number = 2'),
            ('#: Callback to a pre-specified number [MS-CBCP section 2.2.3]', 'Pre_Specified_Number = 3'),
            ('#: Callback to any of a list of numbers [draft-gidwani-ppp-callback-cp-00\n    #: section 3.2]',
             'List_of_Numbers = 4'),
        ])
        self.assertEqual(miss, ['#: Unassigned [MS-CBCP section 2.2.3]', UNASSIGNED])


if __name__ == '__main__':
    unittest.main()
