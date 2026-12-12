# -*- coding: utf-8 -*-
"""The PyShark adapters resolve a moved ``frame.encap_type`` key by the tshark release (#3592).

``WTAP_ENCAP_ETW`` is 212 in Wireshark 4.6.9 and 5.0.0 alike, but 4.6.9's
``wiretap/pcap-common.c`` reads it from DLT 290 (``ETW``) and 5.0.0's from DLT 305
(``ETW2``). So the release decides the link type of an ETW frame, while every other key
resolves without asking for it. Everything here runs on stand-ins for PyShark's packets and
for ``pyshark.tshark.tshark``, so no tshark is needed.

"""
from __future__ import annotations

import sys
import types
import unittest
from unittest import mock

from pcapkit.const.reg.linktype import LinkType
from pcapkit.toolkit import pyshark as toolkit


class FakeLayer:
    """A PyShark layer: its name, its field names, and each field as text."""

    def __init__(self, layer_name: str, **fields: object) -> None:
        self.layer_name = layer_name
        self.field_names = tuple(fields)
        for name, value in fields.items():
            setattr(self, name, value)


class FakePacket:
    """A PyShark packet carrying TCP over IPv4, with the frame's ``frame.encap_type``."""

    def __init__(self, encap_type: str) -> None:
        self.number = '1'
        self.frame_info = FakeLayer('frame', encap_type=encap_type, time_epoch='1500000000.0')
        self.layers = [
            # the root tshark 5.0.0 reports for ``editcap -T etw``'s rewrite of an Ethernet frame
            FakeLayer('fake-field-wrapper'),
            FakeLayer('ip', src='192.0.2.1', dst='198.51.100.1'),
            FakeLayer('tcp', srcport='1234', dstport='80', flags_syn='True', flags_fin='False',
                      flags_reset='False', seq='1', ack='0', urgent_pointer='0'),
        ]


def never() -> 'tuple[int, ...]':
    raise AssertionError('the tshark release was read for a key whose link type never moved')


class EncapLinktypeGateTests(unittest.TestCase):
    """``_encap_linktype`` on the release it is handed."""

    def test_etw_reads_as_etw_below_wireshark_5_0(self) -> None:
        # 4.7.x is the development series before 5.0, and still reads 290
        for release in ((4, 6, 9), (4, 7, 5)):
            with self.subTest(release=release):
                self.assertIs(toolkit._encap_linktype(212, lambda: release), LinkType.ETW)

    def test_etw_reads_as_etw2_from_wireshark_5_0(self) -> None:
        for release in ((5, 0, 0), (5, 0, 1), (5, 1, 0), (6, 0, 0)):
            with self.subTest(release=release):
                self.assertIs(toolkit._encap_linktype(212, lambda: release), LinkType.ETW2)

    def test_a_key_that_never_moved_does_not_read_the_release(self) -> None:
        self.assertIs(toolkit._encap_linktype(1, never), LinkType.ETHERNET)
        self.assertIs(toolkit._encap_linktype(25, never), LinkType.LINUX_SLL)

    def test_an_unknown_key_is_a_key_error(self) -> None:
        with self.assertRaises(KeyError):
            toolkit._encap_linktype(9999, never)

    def test_every_moved_key_has_a_member_below_its_release(self) -> None:
        self.assertTrue(toolkit._ENCAP_TYPE_MOVED)
        for key, (release, member) in toolkit._ENCAP_TYPE_MOVED.items():
            with self.subTest(key=key):
                self.assertIn(key, toolkit.ENCAP_TYPE_TO_LINKTYPE)
                self.assertIsNot(toolkit.ENCAP_TYPE_TO_LINKTYPE[key], member)
                self.assertIs(LinkType(int(member)), member)
                self.assertTrue(release and all(isinstance(part, int) for part in release))


class TraceflowEtwGateTests(unittest.TestCase):
    """The flow tracing adapters label an ETW frame by the release ``_tshark_version`` reads."""

    def trace(self, encap_type: str, release: 'object') -> 'object':
        # ``create``: a tree without the gate fails the assertion, rather than this patch
        with mock.patch.object(toolkit, '_tshark_version', release, create=True):
            data = toolkit.tcp_traceflow(FakePacket(encap_type), count=1)
        self.assertIsNotNone(data)
        return data.protocol  # type: ignore[union-attr]

    def test_wireshark_5_0_etw_frames_are_etw2(self) -> None:
        self.assertIs(self.trace('212', lambda: (5, 0, 0)), LinkType.ETW2)

    def test_wireshark_4_6_etw_frames_are_etw(self) -> None:
        self.assertIs(self.trace('212', lambda: (4, 6, 9)), LinkType.ETW)

    def test_another_encapsulation_runs_no_tshark(self) -> None:
        self.assertIs(self.trace('1', never), LinkType.ETHERNET)


class TsharkVersionTests(unittest.TestCase):
    """``_tshark_version`` reads pyshark's ``get_tshark_version()`` once."""

    def setUp(self) -> None:
        toolkit._tshark_version.cache_clear()
        self.addCleanup(toolkit._tshark_version.cache_clear)

    def test_the_release_is_read_from_pyshark_and_cached(self) -> None:
        get_tshark_version = mock.Mock(return_value=types.SimpleNamespace(release=(5, 0, 0)))
        module = types.ModuleType('pyshark.tshark.tshark')
        module.get_tshark_version = get_tshark_version  # type: ignore[attr-defined]

        with mock.patch.dict(sys.modules, {'pyshark.tshark.tshark': module}):
            self.assertEqual(toolkit._tshark_version(), (5, 0, 0))
            self.assertEqual(toolkit._tshark_version(), (5, 0, 0))

        get_tshark_version.assert_called_once_with()


if __name__ == '__main__':
    unittest.main()
