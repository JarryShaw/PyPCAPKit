# -*- coding: utf-8 -*-
"""PCAP-NG's option collection given as a plain ``dict`` is refused by name.

GitHub issue #4212: a ``dict`` holds one item per code, so it cannot give a code twice.
PCAP-NG's option builder raised the accidental ``TypeError: dict.items() takes no
keyword arguments``; it now raises one naming the type. Raw octets, a list and an
``OrderedMultiDict`` still build.

"""

from __future__ import annotations

import unittest

from pcapkit.corekit.multidict import OrderedMultiDict
from pcapkit.protocols.misc.pcapng.protocol import PCAPNG

#: Test tier (#1958): a type check on the option builder, pure Python.
__tier__ = 'LATEST'


def make(items: object) -> tuple[list[object], int]:
    """The options and their length a fresh PCAP-NG block builds from ``items``."""
    return PCAPNG.__new__(PCAPNG)._make_pcapng_options(items, 'opt')  # type: ignore[arg-type]


class TestCollectionType(unittest.TestCase):
    """An option collection is octets, a list or a multi-dict; a ``dict`` is refused by name."""

    def test_dict_is_refused_by_name(self) -> None:
        for items in ({}, {1: {}}):
            with self.subTest(items=items):
                with self.assertRaisesRegex(TypeError,
                                            r'^PCAPNG: invalid options: dict, not bytes, a list or an OrderedMultiDict$'):
                    make(items)

    def test_other_forms_build(self) -> None:
        for items in (b'\x01\x00\x00\x00', [], OrderedMultiDict()):
            with self.subTest(items=items):
                options, length = make(items)
                self.assertEqual(length, len(items) if isinstance(items, bytes) else 0)
                self.assertEqual(options, [items] if isinstance(items, bytes) else [])


if __name__ == '__main__':
    unittest.main()
