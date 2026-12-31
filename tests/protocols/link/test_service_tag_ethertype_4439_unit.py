# -*- coding: utf-8 -*-
"""A service tag's Length/Type field is read as Wireshark's ``dissect_ieee8021ad`` reads it (#4439).

Under the Wireshark mimic, a service tag's field up to ``0x05DC`` is an EtherType,
as ``dissect_ieee8021ad`` hands it to the EtherType table, so the payload runs to
the frame's end and is kept raw, as under the DPKT mimic. Unset and under the
Scapy mimic it is a length, and a customer tag's is read as before under every
value.

Every case builds its own octets in memory and reads no capture.

"""

import types
import unittest
import warnings

from tests._support import mimic

#: Test tier (#1958): parses octets built in memory, read alike by every interpreter.
__tier__ = 'LATEST'

#: Every value of PCAPKIT_MIMIC, unset first.
ENGINES = (None, 'wireshark', 'dpkt', 'scapy')

#: LLC UI PDU to the spanning-tree SAP, 35 octets in all.
LLC_STP = b'\x42\x42\x03' + bytes(32)

#: The stacks whose innermost tag carries the length, and the engines reading it as an EtherType there.
STACKS = {
    'S-Tag': ([b'\x88\xa8'], 'Ethernet:S-Tag', ('wireshark', 'dpkt')),
    'S-Tag in C-Tag': ([b'\x81\x00', b'\x88\xa8'], 'Ethernet:C-Tag:S-Tag', ('wireshark', 'dpkt')),
    'C-Tag': ([b'\x81\x00'], 'Ethernet:C-Tag', ('dpkt',)),
    'Q-in-Q': ([b'\x88\xa8', b'\x81\x00'], 'Ethernet:S-Tag:C-Tag', ('dpkt',)),
}


def frame(tpids: 'list[bytes]', pdu: bytes) -> bytes:
    """A frame whose tags, one per TPID, end in the Length of ``pdu``, padded to 46 octets."""
    tags = b''.join(tpid + b'\x00\x64' for tpid in tpids)
    return b'\2' * 6 + b'\4' * 6 + tags + len(pdu).to_bytes(2, 'big') + pdu + bytes(46 - len(pdu))


class TestServiceTagEtherType(unittest.TestCase):
    """A service tag's field up to ``0x05DC`` is an EtherType under the Wireshark mimic."""

    def test_read(self) -> None:
        """The engines reading an EtherType keep the rest of the frame raw; the others bound an LLC PDU by it."""
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        for stack, (tpids, chain, readers) in STACKS.items():
            for engine in ENGINES:
                with self.subTest(stack=stack, engine=engine), mimic(engine):
                    octets = frame(tpids, LLC_STP)
                    with warnings.catch_warnings(record=True) as caught:
                        warnings.simplefilter('always')
                        parsed = Ethernet(octets)
                        self.assertEqual(bytes(Ethernet.from_data(parsed.info)), octets)
                    self.assertEqual([str(item.message) for item in caught], [])
                    tag = parsed
                    for _ in tpids:
                        tag = tag._next  # type: ignore[attr-defined]
                    if engine in readers:
                        self.assertEqual(str(parsed.protochain),  # type: ignore[attr-defined]
                                         f'{chain}:IEEE802_3_Length_Field_0x0023')
                        self.assertNotIn('trailer', tag.info)  # type: ignore[attr-defined]
                        self.assertEqual(bytes(tag._next), LLC_STP + bytes(11))  # type: ignore[attr-defined]
                    else:
                        self.assertEqual(str(parsed.protochain),  # type: ignore[attr-defined]
                                         f'{chain}:LLC:Bridge_Spanning_Tree_Protocol')
                        self.assertEqual(tag.info.trailer, bytes(11))  # type: ignore[attr-defined]

    def test_make(self) -> None:
        """A service tag builds a length other than its payload's, and refuses a trailer, where it is an EtherType."""
        from pcapkit.protocols.link.c_tag.protocol import C_Tag
        from pcapkit.protocols.link.s_tag.protocol import S_Tag
        from pcapkit.utilities.exceptions import ProtocolError

        for engine in ENGINES:
            with self.subTest(engine=engine), mimic(engine):
                for tag in (S_Tag, C_Tag):
                    if engine == 'dpkt' or engine == 'wireshark' and tag is S_Tag:
                        built = tag.from_fields(type=5, payload=b'\1\2\3\4')
                        self.assertEqual(bytes(built), b'\x00\x00\x00\x05\1\2\3\4')
                        with self.assertRaises(ProtocolError):
                            tag.from_fields(type=4, payload=b'\1\2\3\4', trailer=b'\0\0')
                    else:
                        built = tag.from_fields(type=4, payload=b'\1\2\3\4', trailer=b'\0\0')
                        self.assertEqual(bytes(built), b'\x00\x00\x00\x04\1\2\3\4\0\0')
                        with self.assertRaises(ProtocolError):
                            tag.from_fields(type=5, payload=b'\1\2\3\4')

    def test_schema_on_its_own(self) -> None:
        """A header schema unpacked with no tag naming its TPID reads a length under every value but DPKT's."""
        from pcapkit.protocols.link.vlan.schema import VLAN

        octets = b'\x00\x64\x00\x04' + b'\1\2\3\4' + b'\0\0'
        for engine in ENGINES:
            with self.subTest(engine=engine), mimic(engine):
                schema = VLAN.unpack(octets)
                if engine == 'dpkt':
                    self.assertEqual((schema.payload, schema.trailer), (b'\1\2\3\4\0\0', b''))
                else:
                    self.assertEqual((schema.payload, schema.trailer), (b'\1\2\3\4', b'\0\0'))

    def test_from_schema(self) -> None:
        """A tag made from a header schema unpacked on its own reads it as its parse would, and rebuilds it."""
        from pcapkit.protocols.link.c_tag.protocol import C_Tag
        from pcapkit.protocols.link.s_tag.protocol import S_Tag
        from pcapkit.protocols.link.vlan.schema import VLAN

        octets = b'\x00\x64\x00\x23' + LLC_STP + bytes(11)
        for engine in ENGINES:
            for tag in (S_Tag, C_Tag):
                with self.subTest(engine=engine, tag=tag.__name__), mimic(engine):
                    header = VLAN.unpack(octets)
                    for given in (header, header.to_dict(), types.MappingProxyType(header.to_dict())):
                        made = tag.from_schema(given)
                        self.assertEqual(bytes(made), octets)
                        self.assertEqual(bytes(tag.from_data(made.info)), octets)
                        self.assertEqual(str(made.protochain), str(tag(octets).protochain))
                        if engine == 'dpkt' or engine == 'wireshark' and tag is S_Tag:
                            self.assertEqual(str(made.protochain), f'{tag.__name__.replace("_", "-")}:'
                                                                   'IEEE802_3_Length_Field_0x0023')
                            self.assertNotIn('trailer', made.info)
                        else:
                            self.assertEqual(made.info.trailer, bytes(11))

    def test_from_schema_empty(self) -> None:
        """A tag made from an empty mapping raises :exc:`KeyError`, as it did before #4439."""
        from pcapkit.protocols.link.c_tag.protocol import C_Tag
        from pcapkit.protocols.link.s_tag.protocol import S_Tag

        for engine in ENGINES:
            for tag in (S_Tag, C_Tag):
                with self.subTest(engine=engine, tag=tag.__name__), mimic(engine):
                    with self.assertRaises(KeyError):
                        tag.from_schema({})

    def test_packet_none(self) -> None:
        """A construction given ``__packet__=None`` builds, as with none given."""
        from pcapkit.protocols.link.c_tag.protocol import C_Tag
        from pcapkit.protocols.link.s_tag.protocol import S_Tag

        for engine in ENGINES:
            for tag in (S_Tag, C_Tag):
                with self.subTest(engine=engine, tag=tag.__name__), mimic(engine):
                    built = tag.from_fields(type=0x0800, payload=b'\1\2\3\4', __packet__=None)
                    self.assertEqual(bytes(built), b'\x00\x00\x08\x00\1\2\3\4')

    def test_sites(self) -> None:
        """The ``length`` site gives ``'ethertype'`` for Wireshark in a service tag alone, and for DPKT in any."""
        from pcapkit.protocols.link.c_tag.protocol import C_Tag
        from pcapkit.protocols.link.s_tag.protocol import S_Tag
        from pcapkit.protocols.link.vlan.mimic import MIMIC_RULES
        from pcapkit.protocols.link.vlan.protocol import VLAN
        from pcapkit.utilities.conformance import engine_verdict

        for engine in ENGINES:
            with self.subTest(engine=engine), mimic(engine):
                dpkt = 'ethertype' if engine == 'dpkt' else None
                self.assertEqual(engine_verdict(MIMIC_RULES.length, S_Tag),
                                 'ethertype' if engine in ('wireshark', 'dpkt') else None)
                self.assertEqual(engine_verdict(MIMIC_RULES.length, C_Tag), dpkt)
                self.assertEqual(engine_verdict(MIMIC_RULES.length, VLAN), dpkt)
                self.assertEqual(engine_verdict(MIMIC_RULES.length, None), dpkt)


if __name__ == '__main__':
    unittest.main()
