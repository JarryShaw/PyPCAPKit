# -*- coding: utf-8 -*-
"""An internet layer's option collection given as a plain ``dict`` is refused by name.

GitHub issue #4212: a ``dict`` holds one item per type, so it cannot give a type twice,
as two ``PadN`` options. The option builders of MH, HOPOPT, IPv6-Opts, ICMPv6's
Neighbor Discovery and IPv4, MH's ANI and LCMP sub-options, QoS attributes and CGA
extensions, HIP's parameters and IPv6-Route's SRH TLVs raised the accidental
``TypeError: dict.items() takes no keyword arguments``; each now raises one naming the
type, as MH's Flow Identification sub-options do since #4201. A list and an
``OrderedMultiDict`` still build.

"""

from __future__ import annotations

import unittest
from typing import TYPE_CHECKING

from pcapkit.corekit.multidict import OrderedMultiDict
from pcapkit.protocols.internet.hip.protocol import HIP
from pcapkit.protocols.internet.hopopt.protocol import HOPOPT
from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
from pcapkit.protocols.internet.ipv4.protocol import IPv4
from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
from pcapkit.protocols.internet.ipv6_opts.protocol import IPv6_Opts
from pcapkit.protocols.internet.mh.protocol import MH

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a type check on each option builder, pure Python.
__tier__ = 'LATEST'

#: Each builder: its class, its method, the collection it names, its prefix, and one
#: whole item as raw octets, which the list form keeps as given.
BUILDERS = (
    (MH, '_make_mh_options', 'options', 'MH', b'\x01\x00'),
    (MH, '_make_ani_suboptions', 'sub-options', 'MH', b'\x01\x00'),
    (MH, '_make_lcmp_suboptions', 'sub-options', 'MH', b'\x01\x00'),
    (MH, '_make_qos_attributes', 'attributes', 'MH', b'\x01\x00'),
    (MH, '_make_cga_extensions', 'extensions', 'MH', b'\x00\x01\x00\x00'),
    (HOPOPT, '_make_hopopt_options', 'options', 'HOPOPT', b'\x05\x02\x00\x00'),
    (IPv6_Opts, '_make_ipv6_opts', 'options', 'IPv6-Opts', b'\x05\x02\x00\x00'),
    (ICMPv6, '_make_nd_options', 'options', 'ICMPv6', b'\x01\x01\x00\x00\x00\x00\x00\x00'),
    (IPv4, '_make_ipv4_options', 'options', 'IPv4', b'\x94\x04\x00\x00'),
    (HIP, '_make_hip_param', 'parameters', 'HIP', b'\x00\x01\x00\x04\x00\x00\x00\x00'),
    (IPv6_Route, '_make_srh_tlvs', 'TLVs', 'IPv6-Route', b'\x05\x02\x00\x00'),
)
#: The form a builder takes besides a list and a multi-dict, which its refusal names.
OTHER = {'_make_nd_options': 'None, '}
#: The keywords a builder needs besides the collection.
KEYWORDS = {'_make_hip_param': {'version': 2}}


def make(cls: 'type[Any]', method: str, items: object) -> list[object]:
    """The items ``method`` of a fresh ``cls`` builds from ``items``."""
    made = getattr(cls.__new__(cls), method)(items, **KEYWORDS.get(method, {}))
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
