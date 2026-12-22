# -*- coding: utf-8 -*-
"""DHCPv6's, RADIUS's and 802.11's readers check the Lengths they decode through ``check_length``.

GitHub issue #3945. Each reader whose format fixes the Lengths it decodes refuses
another as a structural Length of ``pcapkit.corekit.schema.option_length``, under every
``PCAPKIT_MIMIC`` value, in the wording it refused it in before. Every octet string is
built here.

"""
import unittest
from unittest import mock

from pcapkit.utilities import config
from pcapkit.utilities.exceptions import ProtocolError

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

MIMICS = (None, 'wireshark', 'dpkt', 'scapy')

#: Each DHCPv6 reader, by the name ``DHCPv6.__option__`` registers, Lengths it does
#: not decode, and those it does.
DHCPV6_CASES = (
    ('addresses', (8, 15, 17, 24), (0, 16, 32)),
    ('pd_exclude', (0, 1, 18), (2, 9, 17)),
    ('mpl_parameters', (0, 15, 17, 31, 33), (16, 32)),
    ('ani_bssid', (0, 5, 7), (6,)),
    ('slap_quad', (1, 3, 5), (0, 2, 4)),
    ('iaaddr', (0, 23), (24,)),
)
#: Each RADIUS data type, an attribute of it, Lengths it does not take, and those it does.
RADIUS_CASES = (
    ('ipv6prefix', 97, (0, 1, 19), (2, 10, 18)),
    ('integer', 5, (0, 3, 5), (4,)),
    ('string', 2, (0,), (1, 2)),
)
#: A whole RSN element: Version, Group Data Cipher Suite, one pairwise and one AKM
#: suite, RSN Capabilities, no PMKID, and a Group Management Cipher Suite.
RSN = b'\x01\x00' + bytes(4) + b'\x01\x00' + bytes(4) + b'\x01\x00' + bytes(4) + bytes(4) + bytes(4)
#: HE Capabilities with PPE Thresholds Present set, short of its PPE Thresholds.
HE_PPE = bytes(6) + b'\x00' * 6 + b'\x80' + bytes(8)
#: Each 802.11 element reader, its Element ID (and Element ID Extension), the data
#: it does not decode, and the data it does.
IEEE802_11_CASES = (
    ('elem', 'rsn', 48, (b'\x01', b'\x01\x00\x00\x0f\xac', b'\x01\x00' + bytes(4) + b'\x01', b'\x01\x00' + bytes(5),
                         RSN + b'\x00', b'\x01\x00' + bytes(4) + b'\x02\x00' + bytes(4)),
     (b'\x01\x00', b'\x01\x00' + bytes(4), RSN)),
    ('elem', 'ssid', 0, (bytes(33),), (b'', bytes(32))),
    ('ext', 'he_operation', 36, (bytes(5), bytes(7), b'\x00\x40\x00' + bytes(3)),
     (bytes(6), b'\x00\x40\x00' + bytes(6))),
    ('ext', 'he_capabilities', 35, (bytes(16), bytes(20), bytes(22), HE_PPE, HE_PPE + bytes(2)),
     (bytes(21), HE_PPE + b'\x00')),
)


class TestLengths(unittest.TestCase):
    """A Length a reader does not decode is refused, in its own wording, under every engine."""

    def check(self, read, refused, decoded, text):  # type: ignore[no-untyped-def]
        """``read`` refuses each of ``refused`` with ``text`` of its Length, and reads ``decoded``."""
        for mimic in MIMICS:
            with mock.patch.object(config, 'MIMIC', mimic):
                for data in refused:
                    with self.subTest(mimic=mimic, length=len(data)):
                        with self.assertRaises(Exception) as caught:
                            read(data)
                        self.assertEqual((type(caught.exception), str(caught.exception)),
                                         (ProtocolError, text(len(data))))
                for data in decoded:
                    with self.subTest(mimic=mimic, length=len(data)):
                        read(data)

    def test_dhcpv6(self) -> None:
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6

        layer = DHCPv6(b'\x01\x00\x00\x01', 4)
        for name, refused, decoded in DHCPV6_CASES:
            code = next(code for code, meth in DHCPv6.__option__.items() if meth == name)
            read = getattr(layer, f'_read_opt_{name}')
            with self.subTest(name=name):
                self.check(lambda data, read=read, code=code: read(code, data),  # type: ignore[misc]
                           [bytes(n) for n in refused], [bytes(n) for n in decoded],
                           lambda n, code=code: f'DHCPv6: [Option {code}] invalid length: {n}')

    def test_dhcpv6_kept(self) -> None:
        """On a parse, an option of a Length its reader does not decode keeps its octets."""
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6

        raw = b'\x01\x00\x00\x01' + b'\x00\x17\x00\x08' + bytes(8)
        layer = DHCPv6(raw, len(raw))
        self.assertEqual(layer.info.options[0].data, bytes(8))
        self.assertEqual(DHCPv6.from_data(layer.info).data, raw)

    def test_radius(self) -> None:
        from pcapkit.protocols.application.radius.protocol import RADIUS

        layer = RADIUS(b'\x01\x00\x00\x14' + bytes(16), 20)
        for dtype, code, refused, decoded in RADIUS_CASES:
            read = layer._lookup_radius_attribute(code)[0]  # pylint: disable=protected-access
            name = layer._radius_name(code)  # pylint: disable=protected-access
            # NOTE: An ipv6prefix's octets past its Prefix-Length are zero, so each Length reads.
            with self.subTest(dtype=dtype):
                self.check(lambda data, read=read, code=code: read(code, data),  # type: ignore[misc]
                           [bytes(n) for n in refused], [bytes(n) for n in decoded],
                           lambda n, name=name, dtype=dtype: f'RADIUS: {name} invalid {dtype}: {n} octet(s)')

    def test_ieee802_11(self) -> None:
        from pcapkit.protocols.link.ieee802_11.protocol import IEEE802_11

        layer = IEEE802_11(bytes([4 << 4, 0]) + bytes(22), 24)
        for kind, name, code, refused, decoded in IEEE802_11_CASES:
            label = 'Element' if kind == 'elem' else 'Extension'
            registry = IEEE802_11.__element__ if kind == 'elem' else IEEE802_11.__extension__
            key = next(key for key in registry if int(key) == code)
            read = getattr(layer, f'_read_{kind}_{name}')
            with self.subTest(name=name):
                self.check(lambda data, read=read, key=key: read(key, data),  # type: ignore[misc]
                           refused, decoded,
                           lambda n, key=key, label=label: f'802.11: [{label} {key}] invalid length: {n}')

    def test_ieee802_11_fixed(self) -> None:
        """A Management frame body short of its fixed fields keeps its wording."""
        from pcapkit.protocols.link.ieee802_11.protocol import IEEE802_11

        layer = IEEE802_11(bytes([4 << 4, 0]) + bytes(22), 24)
        code = next(key for key in IEEE802_11.__management__ if int(key) == 8)
        self.check(lambda data: layer._check_ieee802_11_fixed(code, data, 12),  # pylint: disable=protected-access
                   [bytes(11), b''], [bytes(12), bytes(13)],
                   lambda n: f'802.11: [Subtype {code}] invalid body: {n} octets, short of its 12 octets of '
                             'fixed fields')


if __name__ == '__main__':
    unittest.main()
