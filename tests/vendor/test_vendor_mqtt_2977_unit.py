# -*- coding: utf-8 -*-
"""The :mod:`pcapkit.vendor.mqtt` crawlers render the committed modules (#2977).

No IANA registry holds MQTT's codes, so each crawler reads a ``DATA`` literal
transcribed from the OASIS standards MQTT Version 3.1.1 and MQTT Version 5.0.
Nothing is fetched or written.

"""
from __future__ import annotations

import pathlib
import unittest

#: Test tier (#1958): the vendor extra is installed on latest alone, as for the
#: other crawler tests.
__tier__ = 'LATEST'

#: The repository root.
ROOT = pathlib.Path(__file__).resolve().parents[2]

#: Each crawler's module, and its class name.
CRAWLERS = (
    ('packet_type', 'PacketType'),
    ('qos', 'QoS'),
    ('connect_return_code', 'ConnectReturnCode'),
    ('subscribe_return_code', 'SubscribeReturnCode'),
    ('reason_code', 'ReasonCode'),
    ('property_identifier', 'PropertyIdentifier'),
    ('retain_handling', 'RetainHandling'),
)


def _render(crawler: 'type') -> 'str':
    """The module ``crawler`` writes, as :meth:`Vendor.__init__ <pcapkit.vendor.default.Vendor.__init__>`
    writes it, from its own ``DATA``, with no fetch and no write."""
    self = object.__new__(crawler)
    self.NAME = crawler.__name__
    self.DOCS = crawler.__doc__
    data = self._request()
    self.record = self.count(data)
    lines = [line.rstrip() for line in self.context(data).splitlines() if not line or line.strip()]
    return '\n'.join(lines) + '\n'


def _committed(module: 'str') -> 'str':
    """The committed :mod:`pcapkit.const.mqtt` module ``module``."""
    return (ROOT / 'pcapkit' / 'const' / 'mqtt' / f'{module}.py').read_text(encoding='utf-8')


class MQTTCrawlerTests(unittest.TestCase):
    """Each crawler against its committed module."""

    def test_crawlers_reproduce_their_modules(self) -> None:
        import importlib

        for module, name in CRAWLERS:
            crawler = getattr(importlib.import_module(f'pcapkit.vendor.mqtt.{module}'), name)
            with self.subTest(crawler=name):
                self.assertEqual(_render(crawler), _committed(module))

    def test_data_is_the_standards(self) -> None:
        """Table 2.1, Table 3.1, section 3.9.3 and Table 3.2 of MQTT 3.1.1, and
        Table 2-4, Table 2-6 and section 3.8.3.1 of MQTT 5.0."""
        from pcapkit.vendor.mqtt.connect_return_code import DATA as CONNECT
        from pcapkit.vendor.mqtt.packet_type import DATA as TYPES
        from pcapkit.vendor.mqtt.property_identifier import DATA as PROPERTIES
        from pcapkit.vendor.mqtt.qos import DATA as QOS
        from pcapkit.vendor.mqtt.reason_code import DATA as REASONS
        from pcapkit.vendor.mqtt.retain_handling import DATA as RETAIN
        from pcapkit.vendor.mqtt.subscribe_return_code import DATA as SUBSCRIBE

        self.assertEqual(list(TYPES), list(range(16)))
        self.assertEqual(list(QOS), [0, 1, 2])
        self.assertEqual(list(CONNECT), list(range(6)))
        self.assertEqual(list(SUBSCRIBE), [0x00, 0x01, 0x02, 0x80])
        self.assertEqual(list(RETAIN), [0, 1, 2])
        self.assertEqual(list(PROPERTIES), [0x01, 0x02, 0x03, 0x08, 0x09, 0x0B, 0x11, 0x12, 0x13, 0x15, 0x16,
                                            0x17, 0x18, 0x19, 0x1A, 0x1C, 0x1F, 0x21, 0x22, 0x23, 0x24, 0x25,
                                            0x26, 0x27, 0x28, 0x29, 0x2A])
        self.assertEqual(sorted({code for code, _, _ in REASONS}),
                         [0x00, 0x01, 0x02, 0x04, 0x10, 0x11, 0x18, 0x19, *range(0x80, 0xA3)])
        self.assertEqual([name for code, name, _ in REASONS if code == 0x00],
                         ['Success', 'Normal disconnection', 'Granted QoS 0'])

    def test_code_zero_takes_each_name_of_table_2_6(self) -> None:
        """The first name is the canonical one, and the others alias it."""
        from pcapkit.const.mqtt.reason_code import ReasonCode

        self.assertIs(ReasonCode(0), ReasonCode.Success)
        self.assertIs(ReasonCode.Normal_disconnection, ReasonCode.Success)
        self.assertIs(ReasonCode.Granted_QoS_0, ReasonCode.Success)

    def test_codes_left_undefined(self) -> None:
        from pcapkit.const.mqtt.connect_return_code import ConnectReturnCode
        from pcapkit.const.mqtt.property_identifier import PropertyIdentifier
        from pcapkit.const.mqtt.qos import QoS
        from pcapkit.const.mqtt.reason_code import ReasonCode
        from pcapkit.const.mqtt.retain_handling import RetainHandling
        from pcapkit.const.mqtt.subscribe_return_code import SubscribeReturnCode

        for enum, value, name in ((QoS, 3, 'Reserved'), (RetainHandling, 3, 'Reserved'),
                                  (ConnectReturnCode, 6, 'Reserved'), (SubscribeReturnCode, 0x81, 'Reserved'),
                                  (ReasonCode, 0x03, 'Unassigned'), (PropertyIdentifier, 0x7F, 'Unassigned')):
            with self.subTest(enum=enum.__name__):
                self.assertEqual(enum(value).name, name)
                self.assertEqual(enum(value), value)
        for enum, value in ((QoS, 4), (RetainHandling, 4), (ReasonCode, 0x100), (PropertyIdentifier, 0x10000000)):
            with self.subTest(enum=enum.__name__, value=value), self.assertRaises(ValueError):
                enum(value)

    def test_exports(self) -> None:
        import pcapkit.const.mqtt as const
        import pcapkit.vendor.mqtt as vendor

        self.assertEqual(vendor.__all__, const.__all__)
        for name in vendor.__all__:
            with self.subTest(name=name):
                self.assertEqual(getattr(vendor, name).__name__, getattr(const, name).__name__)


if __name__ == '__main__':
    unittest.main()
