# -*- coding: utf-8 -*-
"""A VLAN tag's Length/Type field up to ``0x05DC`` is a length (#4424).

A tag's Length/Type field reads as Ethernet's does (:ieee:`802.3-2022` §3.2.6): up
to ``0x05DC`` it is the length of an LLC PDU, and the octets past it are kept as the
tag's trailer, the pad among them, which the PDU is handed as an EtherType's
payload is. Under the DPKT mimic it is an EtherType, as DPKT reads it, so the
payload runs to the frame's end and is kept raw, as before.

Every case builds its own octets in memory and reads no capture.

"""

import unittest
import warnings

from tests._support import mimic

#: Test tier (#1958): parses octets built in memory, read alike by every interpreter.
__tier__ = 'LATEST'

#: Every value of PCAPKIT_MIMIC, unset first.
ENGINES = (None, 'wireshark', 'dpkt', 'scapy')
#: The values that read a length as one: all but DPKT's.
LENGTH_ENGINES = (None, 'wireshark', 'scapy')

#: IPv4 header with a Total Length of 20 and no payload.
IPV4 = bytes.fromhex('4500001400004000400600000a0000010a000002')
#: IPv4 header with a Total Length of 40, protocol 253 (experimental), and its 20 octets.
IPV4_LONG = bytes.fromhex('450000280000400040fd00000a0000010a000002') + b'\7' * 20
#: LLC UI PDU header to the SNAP SAP, and SNAP under OUI 00-00-00 with the IPv4 PID.
LLC_SNAP = b'\xaa\xaa\x03' + b'\0\0\0\x08\x00'
#: LLC UI PDU to the spanning-tree SAP, 46 octets in all.
LLC_STP = b'\x42\x42\x03' + bytes(43)

#: The tag stacks: an 802.1Q customer tag, and a Q-in-Q service tag over one.
STACKS = {
    'C-Tag': ([b'\x81\x00'], 'Ethernet:C-Tag'),
    'Q-in-Q': ([b'\x88\xa8', b'\x81\x00'], 'Ethernet:S-Tag:C-Tag'),
}


def frame(tpids: 'list[bytes]', pdu: bytes, *, tail: bytes = b'', length: 'int | None' = None) -> bytes:
    """An Ethernet frame whose tags, one per TPID, end in the Length of ``pdu``, then ``tail``."""
    size = len(pdu) if length is None else length
    tags = b''.join(tpid + b'\x00\x64' for tpid in tpids)
    return b'\2' * 6 + b'\4' * 6 + tags + size.to_bytes(2, 'big') + pdu + tail


class TestVLANLength(unittest.TestCase):
    """A tag's length bounds an LLC PDU and keeps the rest as its trailer."""

    def parse(self, octets: bytes) -> 'tuple[object, list[str]]':
        # NOTE: The category is imported here, not at the top: a module that purges
        # ``pcapkit`` earlier in a plain unittest run leaves an import-time class stale.
        from pcapkit.protocols.link.ethernet.protocol import Ethernet
        from pcapkit.utilities.warnings import TrailerWarning

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always', TrailerWarning)
            parsed = Ethernet(octets)
        messages = [str(item.message) for item in caught if issubclass(item.category, TrailerWarning)]
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', TrailerWarning)
            self.assertEqual(bytes(Ethernet.from_data(parsed.info)), octets)
        return parsed, messages

    @staticmethod
    def inner_tag(parsed: 'object') -> 'object':
        layer = parsed._next  # type: ignore[attr-defined]
        while type(layer._next).__name__ in ('C_Tag', 'S_Tag'):
            layer = layer._next
        return layer

    def test_padded_llc_snap(self) -> None:
        """LLC/SNAP padded to 46 octets is bounded by the length, and the pad is the tag's."""
        for stack, (tpids, chain) in STACKS.items():
            for engine in LENGTH_ENGINES:
                with self.subTest(stack=stack, engine=engine), mimic(engine):
                    parsed, messages = self.parse(frame(tpids, LLC_SNAP + IPV4, tail=bytes(18)))
                    self.assertEqual(str(parsed.protochain), f'{chain}:LLC:SNAP:IPv4')  # type: ignore[attr-defined]
                    self.assertEqual(messages, [])
                    tag = self.inner_tag(parsed)
                    self.assertEqual(tag.info.trailer, bytes(18))  # type: ignore[attr-defined]
                    self.assertNotIn('trailer', tag._next.info)  # type: ignore[attr-defined]

    def test_padded_llc_snap_handed_the_pad(self) -> None:
        """Zero octets past the IPv4 header but inside the Length are pad to it, with no warning."""
        for stack, (tpids, chain) in STACKS.items():
            with self.subTest(stack=stack):
                parsed, messages = self.parse(frame(tpids, LLC_SNAP + IPV4 + bytes(18)))
                self.assertEqual(str(parsed.protochain), f'{chain}:LLC:SNAP:IPv4')  # type: ignore[attr-defined]
                self.assertEqual(messages, [])
                layer = parsed
                while type(layer).__name__ != 'IPv4':
                    layer = layer._next  # type: ignore[attr-defined]
                self.assertEqual(layer.info.trailer, bytes(18))  # type: ignore[attr-defined]
                # NOTE: 46 less the 3 octets of LLC and the 5 of SNAP (#4358).
                self.assertEqual(layer.info.__padded_to__, 38)  # type: ignore[attr-defined]

    def test_unpadded(self) -> None:
        """An LLC PDU of 46 octets or more leaves no trailer, LLC/SNAP and plain LLC alike."""
        for stack, (tpids, chain) in STACKS.items():
            for name, pdu, rest in (('LLC/SNAP', LLC_SNAP + IPV4_LONG, ':LLC:SNAP:IPv4'), ('LLC', LLC_STP, ':LLC')):
                for engine in LENGTH_ENGINES:
                    with self.subTest(stack=stack, pdu=name, engine=engine), mimic(engine):
                        parsed, messages = self.parse(frame(tpids, pdu))
                        self.assertTrue(str(parsed.protochain).startswith(chain + rest),  # type: ignore[attr-defined]
                                        parsed.protochain)  # type: ignore[attr-defined]
                        self.assertEqual(messages, [])
                        self.assertNotIn('trailer', self.inner_tag(parsed).info)  # type: ignore[attr-defined]

    def test_past_the_pad_warns(self) -> None:
        """Octets past the pad are kept on the tag's trailer, and warn."""
        parsed, messages = self.parse(frame([b'\x81\x00'], LLC_SNAP + IPV4, tail=bytes(18) + b'\1\2\3\4'))
        self.assertEqual(self.inner_tag(parsed).info.trailer, bytes(18) + b'\1\2\3\4')  # type: ignore[attr-defined]
        self.assertEqual(messages, ['C-Tag: 4 octets past the Length/Type are kept as a trailer, '
                                    'though no specification places them there'])

    def test_dpkt_reads_an_ethertype(self) -> None:
        """Under the DPKT mimic, the payload runs to the frame's end, kept raw."""
        for stack, (tpids, chain) in STACKS.items():
            for name, pdu, tail in (('padded', LLC_SNAP + IPV4, bytes(18)), ('unpadded', LLC_STP, b'')):
                with self.subTest(stack=stack, pdu=name), mimic('dpkt'):
                    octets = frame(tpids, pdu, tail=tail)
                    parsed, messages = self.parse(octets)
                    self.assertEqual(str(parsed.protochain),  # type: ignore[attr-defined]
                                     f'{chain}:IEEE802_3_Length_Field_0x{len(pdu):04X}')
                    self.assertEqual(messages, [])
                    tag = self.inner_tag(parsed)
                    self.assertNotIn('trailer', tag.info)  # type: ignore[attr-defined]
                    self.assertEqual(bytes(tag._next), pdu + tail)  # type: ignore[attr-defined]

    def test_cut_capture(self) -> None:
        """A capture cut inside the PDU is rebuilt as it was read, under every value."""
        for stack, (tpids, _) in STACKS.items():
            for engine in ENGINES:
                with self.subTest(stack=stack, engine=engine), mimic(engine):
                    self.parse(frame(tpids, (LLC_SNAP + IPV4)[:20], length=28))

    def test_ethertype_tags_unchanged(self) -> None:
        """A tag whose Length/Type is an EtherType still hands on the rest of the frame."""
        for stack, (tpids, chain) in STACKS.items():
            for engine in ENGINES:
                with self.subTest(stack=stack, engine=engine), mimic(engine):
                    tags = b''.join(tpid + b'\x00\x64' for tpid in tpids)
                    octets = b'\2' * 6 + b'\4' * 6 + tags + b'\x08\x00' + IPV4 + bytes(26)
                    parsed, messages = self.parse(octets)
                    self.assertEqual(str(parsed.protochain), f'{chain}:IPv4')  # type: ignore[attr-defined]
                    self.assertEqual(messages, [])
                    tag = self.inner_tag(parsed)
                    self.assertNotIn('trailer', tag.info)  # type: ignore[attr-defined]
                    self.assertEqual(tag._next.info.trailer, bytes(26))  # type: ignore[attr-defined]

    def test_make(self) -> None:
        """``make`` takes the trailer, and refuses a length other than the payload's."""
        from pcapkit.protocols.link.c_tag.protocol import C_Tag
        from pcapkit.utilities.exceptions import ProtocolError

        built = C_Tag.from_fields(type=4, payload=b'\1\2\3\4', trailer=b'\0\0')
        self.assertEqual(bytes(built), b'\x00\x00\x00\x04\1\2\3\4\0\0')
        with self.assertRaises(ProtocolError):
            C_Tag.from_fields(type=5, payload=b'\1\2\3\4')
        with self.assertRaises(ProtocolError):
            C_Tag.from_fields(type=0x0800, payload=IPV4, trailer=b'\0')
        with mimic('dpkt'):
            built = C_Tag.from_fields(type=5, payload=b'\1\2\3\4')
            self.assertEqual(bytes(built), b'\x00\x00\x00\x05\1\2\3\4')


if __name__ == '__main__':
    unittest.main()
