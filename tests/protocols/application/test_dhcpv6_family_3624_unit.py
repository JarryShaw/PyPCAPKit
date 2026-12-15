# -*- coding: utf-8 -*-
"""DHCPv6 is a member of the DHCP family, by name (#3624).

Ruled on #3601: ``DHCPv6`` subclasses ``DHCP``, as ``ICMPv6`` does ``ICMP``.
``DHCP.id()`` lists it, so ``'DHCP' in`` selects a DHCPv6 layer, and ``DHCPv6.id()``
narrows to its own name. UDP ports 546 and 547 name it; octets through the base give
BOOTP or DHCPv4 alone, as nothing in a message tells DHCPv6 from them, while
``DHCP.from_data`` gives DHCPv6 from its data model, and each member's refuses
another's. Its options are the family's ``Option`` and share the data models their
specifications define as DHCPv4's do. It registers none of the DHCPv4 option
parsers it inherits.

"""
from __future__ import annotations

import struct
import unittest

#: Test tier (#1958): hand-picked cases of one family's membership, not a sweep.
__tier__ = 'ALL'

#: A Solicit carrying an Elapsed Time and a Vendor-specific Information option.
SOLICIT = (bytes.fromhex('01' '00a1b2') + bytes.fromhex('0008' '0002' '0000')
           + bytes.fromhex('0011' '0009' '00000009' '0001' '0001') + b'x')


class DHCPv6FamilyTests(unittest.TestCase):
    """DHCPv6 joins the DHCP family by name, and nothing else of the family moves."""

    def test_ids_and_subclass(self) -> 'None':
        from pcapkit.protocols.application.dhcp.protocol import DHCP
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6

        self.assertTrue(issubclass(DHCPv6, DHCP))
        self.assertEqual(DHCP.id(), ('DHCP', 'BOOTP', 'DHCPv6'))
        self.assertEqual(DHCPv6.id(), ('DHCPv6',))
        self.assertEqual(DHCPv6(SOLICIT).info_name, 'dhcpv6')

    def test_selectors_over_udp(self) -> 'None':
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6
        from pcapkit.protocols.transport.udp.protocol import UDP

        udp = UDP(struct.pack('!HHHH', 546, 547, 8 + len(SOLICIT), 0) + SOLICIT)
        self.assertIs(type(udp.payload), DHCPv6)
        self.assertTrue('DHCP' in udp and 'DHCPv6' in udp)
        self.assertFalse('BOOTP' in udp or 'DHCPv4' in udp)
        self.assertIn('dhcpv6', udp.info)

    def test_the_base_gives_dhcpv6_from_its_data_model_alone(self) -> 'None':
        from pcapkit.protocols.application.bootp.protocol import BOOTP
        from pcapkit.protocols.application.dhcp.protocol import DHCP
        from pcapkit.protocols.application.dhcpv4.protocol import DHCPv4
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6
        from pcapkit.utilities.exceptions import ProtocolError

        rebuilt = DHCP.from_data(DHCPv6(SOLICIT).info)
        self.assertIs(type(rebuilt), DHCPv6)
        self.assertEqual(rebuilt.data.hex(), SOLICIT.hex())
        self.assertIsInstance(DHCP(SOLICIT), (BOOTP, DHCPv4))
        with self.assertRaisesRegex(ProtocolError, r'^DHCP: no member to build with; build BOOTP, DHCPv4 or DHCPv6$'):
            DHCP.from_fields(msg_type=1)

    def test_options_share_the_family_models(self) -> 'None':
        from pcapkit.protocols.application.dhcp.data import Number, Option, VendorOption
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6

        elapsed, vendor = DHCPv6(SOLICIT).info.options
        self.assertIsInstance(elapsed, Option)
        self.assertIsInstance(elapsed.data, Number)
        self.assertIsInstance(vendor.data.options[0], VendorOption)

    def test_the_dhcpv4_message_option_refuses_a_dhcpv6_message(self) -> 'None':
        # RFC 7341, section 7.1: the option carries a DHCPv4 message, though DHCPv6 is a
        # member of the family too
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6
        from pcapkit.utilities.exceptions import ProtocolError

        message = DHCPv6(SOLICIT)
        for given in (message, message.info):
            with self.subTest(given=type(given).__name__), \
                    self.assertRaisesRegex(ProtocolError, r'^DHCPv6: \[Option 87\] invalid message: '):
                DHCPv6.from_fields(msg_type=20, options=[{'code': 87, 'data': {'message': given}}])

    def test_the_registry_refuses_a_dhcpv4_option_parser(self) -> 'None':
        # DHCPv6 inherits the DHCPv4 option parsers of the base, and reads none of them
        from pcapkit.const.dhcpv6.option import Option
        from pcapkit.foundation.registry.protocols.application import register_dhcpv6_option
        from pcapkit.protocols.application.dhcp.protocol import DHCP
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6
        from pcapkit.utilities.exceptions import RegistryError

        self.assertTrue(hasattr(DHCP, '_read_opt_policy_filter'))
        self.addCleanup(DHCPv6.__option__.__setitem__, Option.OPTION_AUTH, DHCPv6.__option__[Option.OPTION_AUTH])
        for register in (register_dhcpv6_option, DHCPv6.register_option):
            with self.subTest(register=register.__name__), \
                    self.assertRaisesRegex(RegistryError, r'^method must be a valid DHCPv6 option parser function$'):
                register(Option.OPTION_AUTH, 'policy_filter')
        self.assertEqual(DHCPv6.__option__[Option.OPTION_AUTH], 'auth')

    def test_a_member_refuses_another_members_data_model(self) -> 'None':
        from pcapkit.protocols.application.bootp.protocol import BOOTP
        from pcapkit.protocols.application.dhcpv4.protocol import DHCPv4
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6
        from pcapkit.utilities.exceptions import ProtocolError

        models = {
            BOOTP: ('BOOTP', BOOTP.from_fields(op=1).info),
            DHCPv4: ('DHCPv4', DHCPv4.from_fields(op=1, options=[{'code': 53, 'data': {'type': 1}}]).info),
            DHCPv6: ('DHCPv6', DHCPv6(SOLICIT).info),
        }
        for cls, (alias, _) in models.items():
            for other, (_, data) in models.items():
                if other is cls:
                    self.assertIs(type(cls.from_data(data)), cls)
                    continue
                with self.subTest(cls=cls.__name__, data=other.__name__), self.assertRaisesRegex(
                        ProtocolError, rf'^{alias}: invalid data: a {other.__name__} data model$'):
                    cls.from_data(data)


if __name__ == '__main__':
    unittest.main()
