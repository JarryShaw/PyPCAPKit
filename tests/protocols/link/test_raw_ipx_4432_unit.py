# -*- coding: utf-8 -*-
"""A Novell raw 802.3 frame's payload is read as IPX where an engine does (#4432).

A payload an 802.3 Length bounds that opens with ``0xFFFF``, IPX's Checksum in a
Novell raw 802.3 frame, is read as LLC unset and under the Scapy mimic, and as IPX
under the Wireshark mimic, untagged and in a customer tag, and the DPKT mimic,
untagged. Any other payload, and any payload behind a tag naming no TPID, reads as
before under every value.

Every case builds its own octets in memory and reads no capture.

"""

import unittest
import warnings

from tests._support import mimic

#: Test tier (#1958): parses octets built in memory, read alike by every interpreter.
__tier__ = 'LATEST'

#: Every value of PCAPKIT_MIMIC, unset first.
ENGINES = (None, 'wireshark', 'dpkt', 'scapy')

#: An IPX packet of 32 octets: Checksum 0xFFFF, Packet Length 32, Transport Control 0,
#: Packet Type 4 (PEP), the destination 00000001.010101010101:0452, the source
#: 00000002.020202020202:0453, then two octets of payload.
IPX = (b'\xff\xff' + b'\x00\x20' + b'\x00\x04'
       + b'\0\0\0\1' + b'\1' * 6 + b'\x04\x52'
       + b'\0\0\0\2' + b'\2' * 6 + b'\x04\x53' + b'ab')

#: The tag stacks, and which engines read IPX behind them.
STACKS = {
    'untagged': ([], 'Ethernet', ('wireshark', 'dpkt')),
    'C-Tag': ([b'\x81\x00'], 'Ethernet:C-Tag', ('wireshark',)),
    'Q-in-Q': ([b'\x88\xa8', b'\x81\x00'], 'Ethernet:S-Tag:C-Tag', ('wireshark',)),
    'S-Tag': ([b'\x88\xa8'], 'Ethernet:S-Tag', ()),
}


def frame(tpids: 'list[bytes]', pdu: bytes, *, length: 'int | None' = None) -> bytes:
    """A frame whose tags, one per TPID, end in the Length of ``pdu``, padded to 46 octets."""
    size = len(pdu) if length is None else length
    tags = b''.join(tpid + b'\x00\x64' for tpid in tpids)
    return b'\2' * 6 + b'\4' * 6 + tags + size.to_bytes(2, 'big') + pdu + bytes(max(46 - len(pdu), 0))


class TestRawIPX(unittest.TestCase):
    """A payload opening ``0xFFFF`` is IPX where the engine mimicked reads it so."""

    def parse(self, octets: bytes) -> 'object':
        # NOTE: Imported here, not at the top: a module that purges ``pcapkit`` earlier
        # in a plain unittest run leaves an import-time class stale.
        from pcapkit.protocols.link.ethernet.protocol import Ethernet
        from pcapkit.utilities.warnings import TrailerWarning

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always', TrailerWarning)
            parsed = Ethernet(octets)
            self.assertEqual(bytes(Ethernet.from_data(parsed.info)), octets)
        self.assertEqual([str(item.message) for item in caught if issubclass(item.category, TrailerWarning)], [])
        return parsed

    @staticmethod
    def layer(parsed: 'object', name: str) -> 'object':
        layer = parsed
        while type(layer).__name__ != name:
            layer = layer._next  # type: ignore[attr-defined]
        return layer

    def test_read(self) -> None:
        """The engines reading IPX give the IPX header's fields and leave the pad; the others read LLC."""
        for stack, (tpids, chain, readers) in STACKS.items():
            for engine in ENGINES:
                with self.subTest(stack=stack, engine=engine), mimic(engine):
                    parsed = self.parse(frame(tpids, IPX))
                    if engine in readers:
                        self.assertEqual(str(parsed.protochain), f'{chain}:IPX:PEP')  # type: ignore[attr-defined]
                        ipx = self.layer(parsed, 'IPX').info  # type: ignore[attr-defined]
                        self.assertEqual((ipx.chksum, ipx.len, ipx.count, int(ipx.type)), (b'\xff\xff', 32, 0, 4))
                        self.assertEqual([(int(address.socket), address.addr) for address in (ipx.dst, ipx.src)],
                                         [(0x0452, '00:00:00:01:01:01:01:01:01:01:04:52'),
                                          (0x0453, '00:00:00:02:02:02:02:02:02:02:04:53')])
                        self.assertNotIn('trailer', ipx)
                        # NOTE: The pad past the Length stays the carrier's, as for LLC.
                        carrier = parsed if not tpids else self.layer(parsed, 'C_Tag')
                        self.assertEqual(carrier.info.trailer, bytes(14))  # type: ignore[attr-defined]
                    elif engine == 'dpkt' and tpids or engine == 'wireshark' and stack == 'S-Tag':
                        # NOTE: Wireshark reads a service tag's field as an EtherType (#4439).
                        self.assertEqual(str(parsed.protochain),  # type: ignore[attr-defined]
                                         f'{chain}:IEEE802_3_Length_Field_0x0020')
                    else:
                        self.assertEqual(str(parsed.protochain), f'{chain}:LLC:Global')  # type: ignore[attr-defined]

    def test_other_payloads_unchanged(self) -> None:
        """A payload not opening ``0xFFFF``, or cut before its second octet, reads as LLC under every value."""
        cases = {
            'FFFE': b'\xff\xfe' + IPX[2:],
            'FF00': b'\xff\x00' + IPX[2:],
            'AAAA': b'\xaa\xaa\x03' + IPX[3:],
        }
        for stack, (tpids, chain, _) in STACKS.items():
            for name, pdu in cases.items():
                for engine in ENGINES:
                    with self.subTest(stack=stack, pdu=name, engine=engine), mimic(engine):
                        parsed = self.parse(frame(tpids, pdu))
                        self.assertNotIn('IPX', str(parsed.protochain))  # type: ignore[attr-defined]
                        if not (engine == 'dpkt' and tpids or engine == 'wireshark' and stack == 'S-Tag'):
                            self.assertIn(f'{chain}:LLC', str(parsed.protochain))  # type: ignore[attr-defined]
        for engine in ENGINES:
            with self.subTest(pdu='cut', engine=engine), mimic(engine):
                from pcapkit.protocols.link.ethernet.protocol import Ethernet

                parsed = Ethernet(b'\2' * 6 + b'\4' * 6 + b'\x00\x20' + b'\xff')
                self.assertNotIn('IPX', str(parsed.protochain))

    def test_untyped_tag(self) -> None:
        """A tag naming no TPID, as a user's defining only its names, reads its payload as unset."""
        from pcapkit.protocols.link.vlan.protocol import VLAN

        class MyTag(VLAN):
            """A tag whose :meth:`index_member` raises, as :class:`VLAN`'s does."""

            @property
            def name(self) -> str:
                """Name of current protocol."""
                return 'My Tag'

            @property
            def info_name(self) -> str:
                """Key name of the info dict."""
                return 'my_tag'

        cases = {
            'BPDU': (b'\x42\x42\x03' + bytes(32), 'LLC:Bridge_Spanning_Tree_Protocol', '0x0023'),
            'FFFF': (IPX, 'LLC:Global', '0x0020'),
        }
        for name, (pdu, unset, length) in cases.items():
            octets = b'\x00\x64' + len(pdu).to_bytes(2, 'big') + pdu + bytes(max(46 - len(pdu), 0))
            for engine in ENGINES:
                with self.subTest(pdu=name, engine=engine), mimic(engine):
                    expected = f'IEEE802_3_Length_Field_{length}' if engine == 'dpkt' else unset
                    self.assertEqual(str(MyTag(octets).protochain), f'MyTag:{expected}')

    def test_sites(self) -> None:
        """Each table gives ``'ipx'`` for the engines reading IPX, and nothing for a payload not opening ``0xFFFF``."""
        from pcapkit.protocols.link.c_tag.protocol import C_Tag
        from pcapkit.protocols.link.ethernet.mimic import MIMIC_RULES as ETHERNET
        from pcapkit.protocols.link.s_tag.protocol import S_Tag
        from pcapkit.protocols.link.vlan.mimic import MIMIC_RULES as VLAN
        from pcapkit.protocols.link.vlan.protocol import VLAN as Tag
        from pcapkit.utilities.conformance import engine_verdict

        for engine in ENGINES:
            with self.subTest(engine=engine), mimic(engine):
                ethernet = 'ipx' if engine in ('wireshark', 'dpkt') else None
                vlan = 'ipx' if engine == 'wireshark' else None
                self.assertEqual(engine_verdict(ETHERNET.client_data, IPX), ethernet)
                self.assertEqual(engine_verdict(VLAN.client_data, C_Tag, IPX), vlan)
                self.assertIsNone(engine_verdict(VLAN.client_data, S_Tag, IPX))
                self.assertIsNone(engine_verdict(VLAN.client_data, Tag, IPX))
                self.assertIsNone(engine_verdict(ETHERNET.client_data, b'\xff'))
                self.assertIsNone(engine_verdict(VLAN.client_data, C_Tag, b'\xff\xfe'))


if __name__ == '__main__':
    unittest.main()
