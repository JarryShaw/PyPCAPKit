# -*- coding: utf-8 -*-
"""GitHub issue #2974: EAPOL at EtherType 0x888E, and the EAP packet it carries.

:class:`~pcapkit.protocols.link.eapol.protocol.EAPOL` reads the :ieee:`802.1X-2020`
clause 11 header, dispatches an EAPOL-EAP PDU's Packet Body to
:class:`~pcapkit.protocols.link.eap.protocol.EAP` and keeps any other as ``Raw``, and
keeps the octets past the Packet Body as its trailer. It is bound at EtherType
``0x888E``, which replaces the stub ``pcapkit.protocols.link.NotImplemented.eapol``.
Every octet string here is built by hand, and every layer rebuilds byte-exactly.

Each test imports :mod:`pcapkit` itself.

"""

import os
import struct
import tempfile
import unittest
import warnings

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: An EAP Response/Identity for ``alice`` (RFC 3748 section 5.1).
IDENTITY = bytes.fromhex('0201000a01') + b'alice'

#: An EAPOL-EAP PDU of version 2 carrying :data:`IDENTITY`.
PDU = bytes.fromhex('0200000a') + IDENTITY

#: An EAPOL-Start PDU of version 1, with no Packet Body.
START = bytes.fromhex('01010000')

#: An EAPOL-Key PDU of version 2, its Packet Body opening with Descriptor Type 2.
KEY = bytes.fromhex('0203000502008a0010')


def _pcap(linktype: int, records: 'tuple[bytes, ...]') -> bytes:
    """A little-endian PCAP v2.4 file of ``records`` on ``linktype``."""
    data = struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 262144, linktype)
    for index, record in enumerate(records):
        data += struct.pack('<IIII', 1500000000 + index, 0, len(record), len(record)) + record
    return data


def _pcapng(linktype: int, records: 'tuple[bytes, ...]') -> bytes:
    """A little-endian PCAP-NG file: one section, one interface on ``linktype``."""
    shb = struct.pack('<IIIHHqI', 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28)
    idb = struct.pack('<IIHHII', 1, 20, linktype, 0, 262144, 20)
    blocks = b''
    for index, record in enumerate(records):
        padded = record + bytes(-len(record) % 4)
        length = 32 + len(padded)
        blocks += (struct.pack('<IIIIIII', 6, length, 0, 0, 1500000000 + index, len(record), len(record))
                   + padded + struct.pack('<I', length))
    return shb + idb + blocks


def _ethernet(payload: bytes) -> bytes:
    """An Ethernet II header to the PAE group address carrying ``payload`` at EtherType 0x888E."""
    return bytes.fromhex('0180c2000003' '001122334455' '888e') + payload


class TestEAPOL(unittest.TestCase):
    """Pin the EAPOL layer: parse against 802.1X-2020, build, and bind."""

    def _parse(self, data: bytes):  # type: ignore[no-untyped-def]
        from pcapkit.protocols.link.eapol.protocol import EAPOL
        return EAPOL(data, len(data))

    def _assert_rebuilds(self, layer) -> None:  # type: ignore[no-untyped-def]
        """``layer`` rebuilds byte-exactly from its info, and from ``info.to_dict()``."""
        for data in (layer.info, layer.info.to_dict()):
            with self.subTest(layer=type(layer).__name__, data=type(data).__name__):
                rebuilt = type(layer).from_data(data)
                self.assertEqual(rebuilt.data.hex(), layer.data.hex())
                self.assertEqual(rebuilt.info, layer.info)

    def _extract(self, data: bytes, suffix: str) -> 'list':  # type: ignore[type-arg]
        import pcapkit

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, f'eapol{suffix}')
            with open(path, 'wb') as file:
                file.write(data)
            with warnings.catch_warnings():
                warnings.simplefilter('ignore')
                extractor = pcapkit.extract(fin=path, store=True)
        return list(extractor.frame)

    ##########################################################################
    # The PDU.
    ##########################################################################

    def test_an_eapol_eap_pdu_carries_eap(self) -> None:
        from pcapkit.const.eapol.packet_type import PacketType

        eapol = self._parse(PDU)
        info = eapol.info
        self.assertEqual((info.version, info.type, info.length), (2, PacketType.EAPOL_EAP, 10))
        self.assertEqual((eapol.name, eapol.alias, eapol.length, eapol.protocol),
                         ('EAP over LANs', 'EAPOL', 4, PacketType.EAPOL_EAP))
        self.assertEqual(eapol.protochain.chain, 'EAPOL:EAP')
        self.assertEqual(eapol.payload.info.data.text, 'alice')
        self._assert_rebuilds(eapol)
        self._assert_rebuilds(eapol.payload)

    def test_another_packet_type_keeps_its_body_raw(self) -> None:
        from pcapkit.const.eapol.packet_type import PacketType

        for pdu, type_ in ((START, PacketType.EAPOL_Start), (KEY, PacketType.EAPOL_Key),
                           (bytes.fromhex('0309000100'), 9)):
            with self.subTest(type=type_):
                eapol = self._parse(pdu)
                self.assertEqual(eapol.info.type, type_)
                self.assertEqual(eapol.payload.data, pdu[4:])
                self.assertIn(type(eapol.payload).__name__, ('Raw', 'NoPayload'))
                self._assert_rebuilds(eapol)

    def test_every_version_reads_alike(self) -> None:
        """Every version of the standard lays the header out alike, so none is refused."""
        for version in (0, 1, 2, 3, 0xFF):
            with self.subTest(version=version), warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                eapol = self._parse(bytes((version,)) + PDU[1:])
                self.assertEqual(eapol.info.version, version)
                self.assertEqual(eapol.protochain.chain, 'EAPOL:EAP')
            self.assertEqual([str(item.message) for item in caught], [])

    def test_octets_past_the_body_are_its_trailer(self) -> None:
        """Ethernet's padding past the Packet Body stays on this layer, and rebuilds (#1455)."""
        for pdu, padding in ((PDU, bytes(32)), (START, bytes(42))):
            with self.subTest(type=pdu[1]):
                eapol = self._parse(pdu + padding)
                self.assertEqual(eapol.info.trailer, padding)
                self.assertEqual(eapol.payload.data, pdu[4:])
                self._assert_rebuilds(eapol)

    def test_every_cut_rebuilds_as_captured(self) -> None:
        for pdu in (PDU, START, KEY, PDU + bytes(4)):
            for size in range(1, len(pdu) + 1):
                with self.subTest(pdu=pdu.hex(), size=size), warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    self._assert_rebuilds(self._parse(pdu[:size]))

    ##########################################################################
    # Construction.
    ##########################################################################

    def test_make_round_trips(self) -> None:
        from pcapkit.const.eapol.packet_type import PacketType
        from pcapkit.protocols.link.eap.protocol import EAP
        from pcapkit.protocols.link.eapol.protocol import EAPOL

        cases = (
            (EAPOL.from_fields(version=2, payload=EAP.from_fields(code=2, identifier=1, data={'text': 'alice'})),
             PDU),
            (EAPOL.from_fields(version=1, type=PacketType.EAPOL_Start), START),
            (EAPOL.from_fields(version=2, type=3, payload=KEY[4:]), KEY),
            (EAPOL.from_fields(payload=IDENTITY, trailer=bytes(2)), bytes.fromhex('0300000a') + IDENTITY + bytes(2)),
        )
        for made, octets in cases:
            with self.subTest(octets=octets.hex()):
                self.assertEqual(made.data, octets)
                self.assertEqual(bytes(EAPOL.from_data(self._parse(octets).info)), octets)

    def test_make_refuses_what_would_not_read_back(self) -> None:
        from pcapkit.protocols.link.eapol.protocol import EAPOL
        from pcapkit.utilities.exceptions import ProtocolError

        cases = (
            ({'type': 'EAPOL_EAP'}, r'invalid packet type'),
            ({'type': 256}, r'invalid packet type'),
            ({'version': 256}, r'invalid version'),
            ({'payload': b'ab', 'body_length': 3}, r'body length 3 is not the 2 octet\(s\) of the payload$'),
        )
        for kwargs, message in cases:
            with self.subTest(kwargs=kwargs), self.assertRaisesRegex(ProtocolError, message):
                EAPOL.from_fields(**kwargs)

    ##########################################################################
    # Bindings.
    ##########################################################################

    def test_registered_at_its_ethertype_and_index(self) -> None:
        from pcapkit.const.reg.ethertype import EtherType
        from pcapkit.protocols.link.eapol.protocol import EAPOL
        from pcapkit.protocols.link.link import Link

        code = EtherType.IEEE_Std_802_1X_Port_based_network_access_control
        self.assertIs(Link._lookup_next_layer(Link.__proto__, code), EAPOL)
        self.assertIs(EAPOL.index_member(), code)
        self.assertEqual(int(EAPOL.__index__()), 0x888E)

    def test_a_packet_type_registers_its_protocol(self) -> None:
        from pcapkit.const.eapol.packet_type import PacketType
        from pcapkit.corekit.module import ModuleDescriptor
        from pcapkit.foundation.registry.protocols.link import register_eapol
        from pcapkit.protocols.link.eapol.protocol import EAPOL
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities.warnings import RegistryWarning

        shipped = EAPOL.__proto__[PacketType.EAPOL_EAP]
        self.assertNotIn(PacketType.EAPOL_Key, EAPOL.__proto__)
        try:
            register_eapol(PacketType.EAPOL_Key, ModuleDescriptor('pcapkit.protocols.misc.raw.protocol', 'Raw'))
            self.assertIs(EAPOL._lookup_next_layer(EAPOL.__proto__, PacketType.EAPOL_Key), Raw)
            with self.assertWarns(RegistryWarning):
                EAPOL.register(PacketType.EAPOL_EAP, Raw)
            self.assertIs(type(self._parse(PDU).payload), Raw)
        finally:
            EAPOL.__proto__.pop(PacketType.EAPOL_Key, None)
            EAPOL.__proto__[PacketType.EAPOL_EAP] = shipped
        self.assertEqual(self._parse(PDU).protochain.chain, 'EAPOL:EAP')

    def test_register_eapol_warns_as_it_overwrites_and_not_on_a_repeat(self) -> None:
        """Overwriting a Packet Type warns and names both; registering its entry again stores nothing (#1364)."""
        from pcapkit.const.eapol.packet_type import PacketType
        from pcapkit.foundation.registry.protocols.link import register_eapol
        from pcapkit.protocols.link.eapol.protocol import EAPOL
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities.warnings import RegistryWarning

        shipped = EAPOL.__proto__[PacketType.EAPOL_EAP]
        try:
            with self.assertWarnsRegex(RegistryWarning, rf'^EAPOL packet type {PacketType.EAPOL_EAP} already '
                                                        rf'registered, overwriting .*EAP.* with .*Raw'):
                register_eapol(PacketType.EAPOL_EAP, Raw)
            self.assertIs(type(self._parse(PDU).payload), Raw)
            with warnings.catch_warnings():
                warnings.simplefilter('error', RegistryWarning)
                register_eapol(PacketType.EAPOL_EAP, Raw)
            self.assertIs(EAPOL.__proto__[PacketType.EAPOL_EAP], Raw)
            with self.assertWarns(RegistryWarning):
                register_eapol(PacketType.EAPOL_EAP, shipped)
            with warnings.catch_warnings():
                warnings.simplefilter('error', RegistryWarning)
                register_eapol(PacketType.EAPOL_EAP, shipped)
            self.assertIs(EAPOL.__proto__[PacketType.EAPOL_EAP], shipped)
        finally:
            EAPOL.__proto__[PacketType.EAPOL_EAP] = shipped
        self.assertEqual(self._parse(PDU).protochain.chain, 'EAPOL:EAP')

    def test_ethernet_captures(self) -> None:
        from pcapkit.const.reg.linktype import LinkType

        records = (_ethernet(PDU + bytes(32)), _ethernet(START + bytes(42)))
        for data, suffix in ((_pcap(LinkType.ETHERNET, records), '.pcap'),
                             (_pcapng(LinkType.ETHERNET, records), '.pcapng')):
            with self.subTest(format=suffix):
                frames = self._extract(data, suffix)
                self.assertEqual([frame.protochain.chain for frame in frames],
                                 ['Ethernet:EAPOL:EAP', 'Ethernet:EAPOL'])
                for frame, record in zip(frames, records):
                    self.assertEqual(bytes(frame.payload.data), record)
                    layer = frame.payload
                    while type(layer).__name__ not in ('Raw', 'NoPayload'):
                        self._assert_rebuilds(layer)
                        layer = layer.payload


if __name__ == '__main__':
    unittest.main()
