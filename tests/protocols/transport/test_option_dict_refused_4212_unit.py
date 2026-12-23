# -*- coding: utf-8 -*-
"""A transport layer's option collection given as a plain ``dict`` is refused by name.

GitHub issue #4212: a ``dict`` holds one item per type, so it cannot give a type twice.
The option builders of TCP and DCCP, and SCTP's chunk, parameter and error cause
builders, raised the accidental ``TypeError: dict.items() takes no keyword arguments``;
each now raises one naming the type. A list and an ``OrderedMultiDict`` still build.

"""

from __future__ import annotations

import unittest
from typing import TYPE_CHECKING

from pcapkit.corekit.multidict import OrderedMultiDict
from pcapkit.protocols.transport.dccp.protocol import DCCP
from pcapkit.protocols.transport.sctp.protocol import SCTP
from pcapkit.protocols.transport.tcp.protocol import TCP

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a type check on each option builder, pure Python.
__tier__ = 'LATEST'

#: Each builder: its class, its method, the collection it names, its prefix, and one
#: whole item as raw octets, which the list form keeps as given.
BUILDERS = (
    (TCP, '_make_tcp_options', 'options', 'TCP', b'\x01'),
    (DCCP, '_make_dccp_options', 'options', 'DCCP', b'\x00'),
    (SCTP, '_make_sctp_chunks', 'chunks', 'SCTP', b'\x00\x00\x00\x04'),
    (SCTP, '_make_sctp_parameters', 'parameters', 'SCTP', b'\x00\x05\x00\x08\x01\x02\x03\x04'),
    (SCTP, '_make_sctp_causes', 'causes', 'SCTP', b'\x00\x01\x00\x04'),
)
#: The form a builder takes besides a list and a multi-dict, which its refusal names.
OTHER = {'_make_sctp_parameters': 'bytes, ', '_make_sctp_causes': 'bytes, '}


def make(cls: 'type[Any]', method: str, items: object) -> list[object]:
    """The items ``method`` of a fresh ``cls`` builds from ``items``."""
    made = getattr(cls.__new__(cls), method)(items)
    return list(made[0] if isinstance(made, tuple) else made)


class TestCollectionType(unittest.TestCase):
    """An option collection is a list or a multi-dict; a ``dict`` is refused by name."""

    def test_dict_is_refused_by_name(self) -> None:
        for cls, method, name, alias, raw in BUILDERS:
            for items in ({}, {raw[0]: {}}):
                with self.subTest(method=method, items=items):
                    other = OTHER.get(method, '')
                    pattern = rf'^{alias}: invalid {name}: dict, not {other}a list or an OrderedMultiDict$'
                    with self.assertRaisesRegex(TypeError, pattern):
                        make(cls, method, items)

    def test_list_builds(self) -> None:
        for cls, method, _, _, raw in BUILDERS:
            with self.subTest(method=method):
                self.assertIn(raw, make(cls, method, [raw]))

    def test_ordered_multidict_builds(self) -> None:
        for cls, method, _, _, _ in BUILDERS:
            with self.subTest(method=method):
                self.assertIsInstance(make(cls, method, OrderedMultiDict()), list)


if __name__ == '__main__':
    unittest.main()
