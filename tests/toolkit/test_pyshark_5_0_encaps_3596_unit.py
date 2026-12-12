# -*- coding: utf-8 -*-
"""The PyShark adapters label Wireshark 5.0's Z-Wave TAP, DECT NR TAP and GSMTAP Um frames (#3596).

``wiretap/wtap.h`` defines ``WTAP_ENCAP_ZWAVE_TAP`` (228), ``WTAP_ENCAP_DECT_NR_TAP`` (229) and
``WTAP_ENCAP_GSMTAP_UM`` (230) from the 4.7.3 development release on, and
``wiretap/pcap-common.c`` reads them from DLTs 297, 304 and 217, in 5.0.0 as in 4.7.3. No
release gives those keys another meaning, so they resolve without reading the tshark release.
Each pair below is one ``editcap -F pcap -T <encap>`` rewrite read back by tshark 5.0.0, the
root PDML ``<proto>`` included. Everything runs on stand-ins for PyShark's packets.

"""
from __future__ import annotations

import unittest
from unittest import mock

from pcapkit.const.reg.linktype import LinkType
from pcapkit.toolkit import pyshark as toolkit
from pcapkit.utilities.exceptions import MissingKeyError

#: ``editcap -T`` encapsulation -> (``frame.encap_type``, root PDML ``<proto>``, DLT the
#: rewrite's pcap header carries), as tshark 5.0.0 reports them. ``fake-field-wrapper`` roots
#: a frame no dissector claims, and PyShark reports it as ``data``.
MEASURED = {
    'zwave-tap': (228, 'fake-field-wrapper', 297),
    'dect_nr_tap': (229, 'dect_nr_tap', 304),
    'gsmtap_um': (230, 'gsmtap', 217),
}

#: The member each DLT names in the tcpdump LINKTYPE registry.
MEMBERS = {
    297: LinkType.ZWAVE_TAP,
    304: LinkType.DECT_NR_TAP,
    217: LinkType.GSMTAP_UM,
}


class FakeLayer:
    """A PyShark layer: its name, its field names, and each field as text."""

    def __init__(self, layer_name: str, **fields: object) -> None:
        self.layer_name = layer_name
        self.field_names = tuple(fields)
        for name, value in fields.items():
            setattr(self, name, value)


class FakePacket:
    """A PyShark packet carrying TCP over IPv4 under a given root layer."""

    def __init__(self, root: str, encap_type: 'str | None') -> None:
        frame = {'time_epoch': '1500000000.0'}  # type: dict[str, object]
        if encap_type is not None:
            frame['encap_type'] = encap_type
        self.number = '1'
        self.frame_info = FakeLayer('frame', **frame)
        self.layers = [
            FakeLayer(root),
            FakeLayer('ip', src='192.0.2.1', dst='198.51.100.1'),
            FakeLayer('tcp', srcport='1234', dstport='80', flags_syn='True', flags_fin='False',
                      flags_reset='False', seq='1', ack='0', urgent_pointer='0'),
        ]


def never() -> 'tuple[int, ...]':
    raise AssertionError('the tshark release was read for a key no release gives another meaning')


class EncapTypeRowTests(unittest.TestCase):
    """``ENCAP_TYPE_TO_LINKTYPE`` carries each key, with no release gate."""

    def test_each_key_resolves_to_its_dlts_member(self) -> None:
        for encap, (key, _, dlt) in MEASURED.items():
            with self.subTest(editcap=encap):
                self.assertIs(toolkit.ENCAP_TYPE_TO_LINKTYPE[key], MEMBERS[dlt])
                self.assertEqual(int(MEMBERS[dlt]), dlt)
                self.assertIs(toolkit._encap_linktype(key, never), MEMBERS[dlt])

    def test_no_key_is_gated(self) -> None:
        for key, _, _ in MEASURED.values():
            with self.subTest(key=key):
                self.assertNotIn(key, toolkit._ENCAP_TYPE_MOVED)

    def test_the_keys_without_a_dlt_stay_unmapped(self) -> None:
        # WTAP_ENCAP_MMODULE (226) and WTAP_ENCAP_PROCMON (227): pcap-common.c maps no DLT to them
        for key in (226, 227):
            with self.subTest(key=key):
                self.assertNotIn(key, toolkit.ENCAP_TYPE_TO_LINKTYPE)


class TraceflowTests(unittest.TestCase):
    """:func:`~pcapkit.toolkit.pyshark.tcp_traceflow` labels each frame, by key or by root name."""

    def trace(self, root: str, encap_type: 'str | None') -> 'object':
        with mock.patch.object(toolkit, '_tshark_version', never):
            data = toolkit.tcp_traceflow(FakePacket(root, encap_type), count=1)
        self.assertIsNotNone(data)
        return data.protocol  # type: ignore[union-attr]

    def test_a_frame_with_its_key_is_labelled(self) -> None:
        for encap, (key, root, dlt) in MEASURED.items():
            with self.subTest(editcap=encap):
                self.assertIs(self.trace(root, str(key)), MEMBERS[dlt])

    def test_a_frame_without_its_key_is_labelled_by_its_root_name(self) -> None:
        for encap in ('dect_nr_tap', 'gsmtap_um'):
            _, root, dlt = MEASURED[encap]
            with self.subTest(editcap=encap):
                self.assertIs(toolkit.FILTER_NAME_TO_LINKTYPE[root], MEMBERS[dlt])
                self.assertIs(self.trace(root, None), MEMBERS[dlt])

    def test_zwave_taps_root_names_no_link_type(self) -> None:
        # it roots every frame with no dissector, so neither spelling is ever mapped
        for root in (MEASURED['zwave-tap'][1], 'data'):
            with self.subTest(root=root):
                self.assertNotIn(root, toolkit.FILTER_NAME_TO_LINKTYPE)
                with self.assertRaises(MissingKeyError):
                    self.trace(root, None)


if __name__ == '__main__':
    unittest.main()
