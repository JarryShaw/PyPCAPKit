# -*- coding: utf-8 -*-
"""CDP rides SNAP as PID 0x2000 of Cisco's OUI 00-00-0C (#3546).

:attr:`SNAP.__pid__ <pcapkit.protocols.link.snap.protocol.SNAP.__pid__>` ships the
entry, as Scapy's ``bind_layers(SNAP, CDPv2_HDR, {"code": 0x2000, "OUI": 0xC})``
binds it. A CDP frame over Ethernet 802.3, LLC and SNAP parses as CDP and rebuilds
byte for byte, and a SNAP header built with that OUI and PID carries CDP.

"""

from __future__ import annotations

import unittest
import warnings
from unittest import mock

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Cisco's OUI, and the PID CDP rides under it.
CISCO, PID = 0x00000C, 0x2000


def checksum(octets: 'bytes') -> 'bytes':
    """RFC 1071 over ``octets``, with the checksum field zeroed."""
    data = octets[:2] + b'\x00\x00' + octets[4:]
    total = sum(int.from_bytes(data[index:index + 2], 'big') for index in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total & 0xFFFF).to_bytes(2, 'big')


#: Version 1, TTL 180, then Device ID ``R1`` and Port ID ``Eth0``: an even count of
#: octets, so its checksum is RFC 1071's under any mimic.
_HEAD = b'\x01\xb4\x00\x00' + b'\x00\x01\x00\x06R1' + b'\x00\x03\x00\x08Eth0'
CDP_PACKET = _HEAD[:2] + checksum(_HEAD) + _HEAD[4:]

#: LLC to the SNAP LSAP, a UI frame, then the SNAP header naming CDP.
LLC_SNAP = b'\xaa\xaa\x03' + CISCO.to_bytes(3, 'big') + PID.to_bytes(2, 'big')

#: An Ethernet 802.3 frame to CDP's multicast address, its Length counting the rest.
FRAME = (bytes.fromhex('01000ccccccc' '00000c123456')
         + (len(LLC_SNAP) + len(CDP_PACKET)).to_bytes(2, 'big') + LLC_SNAP + CDP_PACKET)


class SNAPCDPTests(unittest.TestCase):
    """CDP under SNAP, on a parse and on a construction."""

    def test_the_registry_ships_cdp_under_cisco_s_oui(self) -> None:
        from pcapkit.corekit.module import ModuleDescriptor
        from pcapkit.protocols.application.cdp.protocol import CDP
        from pcapkit.protocols.link.snap.protocol import SNAP

        self.assertEqual(dict(SNAP.__pid__), {
            (CISCO, PID): ModuleDescriptor('pcapkit.protocols.application.cdp.protocol', 'CDP'),
        })
        self.assertIs(SNAP.__pid__[(CISCO, PID)].klass, CDP)  # type: ignore[union-attr]

    def test_a_frame_over_ethernet_llc_snap_parses_as_cdp(self) -> None:
        from pcapkit.const.cdp.tlv_type import TLVType
        from pcapkit.protocols.application.cdp.protocol import CDP
        from pcapkit.protocols.link.ethernet import Ethernet

        frame = Ethernet(FRAME, len(FRAME))
        self.assertEqual(str(frame.protochain), 'Ethernet:LLC:SNAP:CDP')
        snap = frame.payload.payload
        self.assertEqual((snap.info.oui, snap.info.pid), (CISCO, PID))

        cdp = snap.payload
        self.assertIsInstance(cdp, CDP)
        self.assertEqual((cdp.info.version, cdp.info.ttl, cdp.info.checksum), (1, 180, CDP_PACKET[2:4]))
        values = {tlv.type: tlv.value for tlv in cdp.info.tlvs}
        self.assertEqual(values, {TLVType.Device_ID: b'R1', TLVType.Port_ID: b'Eth0'})
        self.assertEqual(bytes(cdp.data), CDP_PACKET)

    def test_parse_then_rebuild_matches_the_input(self) -> None:
        """Every layer rebuilds its own octets, and its parsed values."""
        from pcapkit.protocols.link.ethernet import Ethernet

        layer = Ethernet(FRAME, len(FRAME))
        offset = 0
        while layer.__class__.__name__ != 'NoPayload':
            with self.subTest(layer=layer.__class__.__name__):
                rebuilt = type(layer).from_data(layer.info)
                self.assertEqual(rebuilt.data, FRAME[offset:])
                self.assertEqual(rebuilt.info, layer.info)
            offset += layer.length
            layer = layer.payload
        self.assertEqual(offset, len(FRAME))

    def test_a_construction_with_cisco_s_oui_and_pid_carries_cdp(self) -> None:
        from pcapkit.protocols.application.cdp.protocol import CDP
        from pcapkit.protocols.link.snap.protocol import SNAP

        for payload in (CDP_PACKET, CDP(CDP_PACKET)):
            with self.subTest(payload=type(payload).__name__):
                snap = SNAP.from_fields(oui=CISCO, pid=PID, payload=payload)
                self.assertEqual(snap.data, LLC_SNAP[3:] + CDP_PACKET)
                self.assertIsInstance(snap.payload, CDP)
                self.assertEqual(str(snap.protochain), 'SNAP:CDP')

    def test_another_oui_or_pid_stays_raw(self) -> None:
        """The entry is keyed by the pair: neither half alone reads CDP."""
        from pcapkit.protocols.link.snap.protocol import SNAP
        from pcapkit.protocols.misc.raw.protocol import Raw

        for oui, pid in ((CISCO, 0x2001), (0x00000D, PID)):
            with self.subTest(oui=hex(oui), pid=hex(pid)):
                snap = SNAP.from_fields(oui=oui, pid=pid, payload=CDP_PACKET)
                self.assertIs(type(snap.payload), Raw)

    def test_an_override_warns_and_the_shipped_entry_restores_it(self) -> None:
        from pcapkit.foundation.registry import register_snap_pid
        from pcapkit.protocols.link.snap.protocol import SNAP
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities.warnings import RegistryWarning

        with mock.patch.dict(SNAP.__pid__):
            shipped = dict(SNAP.__pid__)
            with self.assertWarnsRegex(RegistryWarning, r'^OUI 00-00-0C PID 0x2000 already registered, '):
                register_snap_pid(PID, Raw, oui=CISCO)
            self.assertIs(SNAP.__pid__[(CISCO, PID)], Raw)
            self.assertIs(type(SNAP.from_fields(oui=CISCO, pid=PID, payload=CDP_PACKET).payload), Raw)

            with warnings.catch_warnings():
                warnings.simplefilter('ignore')
                register_snap_pid(PID, shipped[(CISCO, PID)], oui=CISCO)
            with warnings.catch_warnings():
                warnings.simplefilter('error')
                register_snap_pid(PID, shipped[(CISCO, PID)], oui=CISCO)
            self.assertEqual(set(SNAP.__pid__), set(shipped))
            self.assertIs(SNAP.__pid__[(CISCO, PID)], shipped[(CISCO, PID)])


if __name__ == '__main__':
    unittest.main()
