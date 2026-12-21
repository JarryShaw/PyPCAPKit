# -*- coding: utf-8 -*-
"""HIP's alias before a header is read, and MH's registrars handed what they hold.

Two documented behaviours no test reached, pinned with GitHub issue #3945 (item 4):
HIP's alias is the bare ``'HIP'`` until a header is read, and names the version
after; and handing an MH registrar the entry it already holds, or one equal to it,
is a silent no-op that leaves the registry as it was (#1362, #1363).

"""
from __future__ import annotations

import unittest
import warnings

#: Test tier (#1958): hand-built cases, no capture.
__tier__ = 'ALL'


class HIPAliasTests(unittest.TestCase):
    """HIP's alias follows the version read."""

    def test_no_version_is_named_before_a_header_is_read(self) -> None:
        from pcapkit.protocols.internet.hip.protocol import HIP

        self.assertEqual(HIP.__new__(HIP).alias, 'HIP')
        # NOTE: Next Header 59, Header Length 4, version 2: the fixed header and the two HITs alone.
        self.assertEqual(HIP(bytes.fromhex('3b042021') + bytes(36)).alias, 'HIPv2')


class MHReregisterTests(unittest.TestCase):
    """Each MH registrar takes back the entry it holds silently."""

    def test_the_entry_held_is_taken_back_silently(self) -> None:
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.utilities.warnings import RegistryWarning

        for name in ('message', 'option', 'extension'):
            registry, register = getattr(MH, f'__{name}__'), getattr(MH, f'register_{name}')
            code = next(iter(registry))
            stored, before = registry[code], dict(registry)
            # NOTE: The entry itself, then an equal one that is not the same object.
            equal = ''.join(list(stored)) if isinstance(stored, str) else tuple(stored)
            with self.subTest(name), warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                register(code, stored)
                register(code, equal)
                self.assertEqual([str(item.message) for item in caught
                                  if issubclass(item.category, RegistryWarning)], [])
                self.assertEqual(dict(registry), before)
                self.assertIs(registry[code], stored)


if __name__ == '__main__':
    unittest.main()
