# -*- coding: utf-8 -*-
"""ICMP's and IGMP's base classes build, refuse and register as they document.

GitHub issue #3945 (item 4) moves the ICMP and IGMP checksums into the core,
which takes covered lines out of their modules. This module pins the paths there
that no other test takes: a construction called through the base class, which
builds the member the version names; a member checking the version it is given; a
parse given :obj:`None`; ICMP's registry of extension objects; and IGMPv3's
refusal of a Max Resp Code that is no integer, and of a type it does not build.

"""
from __future__ import annotations

import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

if TYPE_CHECKING:
    from typing import Optional

#: Test tier (#1958): the base classes' calls and refusals, case by case, no capture.
__tier__ = 'LATEST'

#: A multicast group, as the Reports carry it.
GROUP = '224.1.1.1'


class BaseCallTests(unittest.TestCase):
    """The base classes build the member the version names, and refuse what they document."""

    def setUp(self) -> None:
        from pcapkit.protocols.internet.icmp.protocol import ICMP
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.protocols.internet.igmp.protocol import IGMP
        from pcapkit.protocols.internet.igmpv2.protocol import IGMPv2
        from pcapkit.utilities.exceptions import ProtocolError
        from pcapkit.utilities.warnings import RegistryWarning

        self.ICMP, self.ICMPv4, self.IGMP, self.IGMPv2 = ICMP, ICMPv4, IGMP, IGMPv2
        self.ProtocolError, self.RegistryWarning = ProtocolError, RegistryWarning

    def test_the_base_builds_the_member_the_version_names(self) -> None:
        igmp = self.IGMP(version=2, type=0x16, group=GROUP)
        self.assertIs(type(igmp), self.IGMPv2)
        self.assertEqual(igmp.data, self.IGMPv2.from_fields(type=0x16, group=GROUP).data)
        # NOTE: An Echo Reply, which no field left out builds.
        icmp = self.ICMP(version=4, type=0, code=0)
        self.assertIs(type(icmp), self.ICMPv4)
        self.assertEqual(icmp.data, self.ICMPv4.from_fields(type=0, code=0).data)

    def test_a_member_checks_the_version_it_is_given(self) -> None:
        self.assertEqual(self.IGMPv2(type=0x16, group=GROUP).data,
                         self.IGMPv2.from_fields(type=0x16, group=GROUP).data)
        with self.assertRaisesRegex(self.ProtocolError, 'version=3 names another member'):
            self.IGMPv2(version=3, type=0x16, group=GROUP)
        self.assertEqual(self.ICMPv4(type=8, code=0).data, self.ICMPv4.from_fields(type=8, code=0).data)
        with self.assertRaisesRegex(self.ProtocolError, 'version=6 names another member'):
            self.ICMPv4(version=6, type=8, code=0)

    def test_the_base_refuses_none(self) -> None:
        for klass in (self.ICMP, self.IGMP):
            with self.subTest(klass.__name__):
                # NOTE: Caught whatever it is, so a parse going on to fail otherwise fails the test.
                try:
                    klass(None)
                except Exception as error:  # pylint: disable=broad-except
                    raised = error  # type: Optional[Exception]
                else:
                    raised = None
                self.assertIsInstance(raised, TypeError)
                self.assertIn(f'{klass.__name__}.from_fields()', str(raised))

    def test_icmp_registers_an_extension_object(self) -> None:
        # NOTE: The registry is the class's own, put back as it was.
        with mock.patch.dict(self.ICMP.__object__), warnings.catch_warnings(record=True) as records:
            warnings.simplefilter('always')
            self.ICMP.register_object(250, 'none')
            self.ICMP.register_object(250, 'none')
            self.assertEqual([record.message for record in records], [])
            self.assertEqual(self.ICMP.__object__[250], 'none')
            self.ICMP.register_object(250, 'mpls_label_stack')
            self.assertEqual([record.category for record in records], [self.RegistryWarning])
            self.assertEqual(self.ICMP.__object__[250], 'mpls_label_stack')
        self.assertNotIn(250, self.ICMP.__object__)

    def test_igmpv3_refuses_what_it_does_not_build(self) -> None:
        # NOTE: A Report, whose make() reads the code nowhere else.
        with self.assertRaisesRegex(self.ProtocolError, 'invalid max_resp_time'):
            self.IGMP.from_fields(version=3, type=0x22, max_resp_time=True, records=[])
        with self.assertRaisesRegex(self.ProtocolError, 'unsupported message type'):
            self.IGMP.from_fields(version=3, type=0x16)


if __name__ == '__main__':
    unittest.main()
