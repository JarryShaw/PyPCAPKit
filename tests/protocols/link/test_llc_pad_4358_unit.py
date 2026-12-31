# -*- coding: utf-8 -*-
"""The 802.3 pad, handed through LLC and SNAP to the layer they carry (#4358).

An 802.3 frame pads its MAC client data to 46 octets (:ieee:`802.3-2022`).
Where the sender counts the pad in the Length, it lies inside the LLC PDU, past
the length of the layer LLC or SNAP carries, whose trailer then reads its zero
octets as pad, as an EtherType's payload does; any other octet still warns.

Every case builds its own octets in memory and reads no capture.

"""

import unittest
import warnings

from tests._support import mimic

#: Test tier (#1958): parses octets built in memory, read alike by every interpreter.
__tier__ = 'LATEST'

#: IPv4 header with a Total Length of 20 and no payload.
IPV4 = bytes.fromhex('4500001400004000400600000a0000010a000002')
#: LLC UI PDU header (3 octets) and LLC I PDU header (4 octets), both to the SNAP SAP.
LLC_UI = b'\xaa\xaa\x03'
LLC_I = b'\xaa\xaa\x00\x00'
#: SNAP header under OUI 00-00-00, its PID the IPv4 EtherType.
SNAP_IPV4 = b'\0\0\0\x08\x00'


def frame(pdu: bytes, *, length: 'int | None' = None, tail: bytes = b'') -> bytes:
    """An 802.3 frame whose Length is ``length``, or that of ``pdu``, followed by ``tail``."""
    size = len(pdu) if length is None else length
    return b'\2' * 6 + b'\4' * 6 + size.to_bytes(2, 'big') + pdu + tail


class TestLLCPad(unittest.TestCase):
    """The pad reaches the layer behind LLC and SNAP, less their headers."""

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
    def ipv4(parsed: 'object') -> 'object':
        layer = parsed
        while type(layer).__name__ != 'IPv4':
            layer = layer._next  # type: ignore[attr-defined]
        return layer

    def assertTrailerWarnings(self, messages: 'list[str]', count: 'int | None') -> None:
        if count is None:
            self.assertEqual(messages, [])
        else:
            noun, verb, pronoun = ('octet', 'is', 'it') if count == 1 else ('octets', 'are', 'them')
            self.assertEqual(messages, [f'IPv4: {count} {noun} past the Total Length {verb} kept as a trailer, '
                                        f'though no specification places {pronoun} there'])

    def test_zero_pad_is_pad(self) -> None:
        """A frame padded to 46 octets with zeros inside its Length warns of nothing."""
        for engine in (None, 'wireshark', 'dpkt', 'scapy'):
            with self.subTest(engine=engine), mimic(engine):
                pdu = LLC_UI + SNAP_IPV4 + IPV4 + b'\0' * 18
                parsed, messages = self.parse(frame(pdu))
                self.assertEqual(str(parsed.protochain), 'Ethernet:LLC:SNAP:IPv4')  # type: ignore[attr-defined]
                self.assertTrailerWarnings(messages, None)
                info = self.ipv4(parsed).info  # type: ignore[attr-defined]
                self.assertEqual(info.trailer, b'\0' * 18)
                # NOTE: 46 less the 3 octets of LLC and the 5 of SNAP.
                self.assertEqual(info.__padded_to__, 38)

    def test_nonzero_pad_warns(self) -> None:
        """A non-zero octet in the pad still warns, of the whole trailer."""
        pdu = LLC_UI + SNAP_IPV4 + IPV4 + b'\0' * 17 + b'\1'
        _, messages = self.parse(frame(pdu))
        self.assertTrailerWarnings(messages, 18)

    def test_past_the_pad_warns(self) -> None:
        """Zero octets past the 46th of the PDU are no pad, so they warn."""
        for llc, header in ((LLC_UI, 3), (LLC_I, 4)):
            with self.subTest(header=header):
                inside = 46 - header - len(SNAP_IPV4) - len(IPV4)
                pdu = llc + SNAP_IPV4 + IPV4 + b'\0' * (inside + 1)
                parsed, messages = self.parse(frame(pdu))
                self.assertTrailerWarnings(messages, 1)
                self.assertEqual(self.ipv4(parsed).info.__padded_to__, 46 - header - 5)  # type: ignore[attr-defined]
                # NOTE: One octet short of the 46th is all pad.
                _, messages = self.parse(frame(llc + SNAP_IPV4 + IPV4 + b'\0' * inside))
                self.assertTrailerWarnings(messages, None)

    def test_pad_past_the_length(self) -> None:
        """A frame whose Length leaves the pad out keeps it on Ethernet, as before."""
        pdu = LLC_UI + SNAP_IPV4 + IPV4
        parsed, messages = self.parse(frame(pdu, tail=b'\0' * 18))
        self.assertTrailerWarnings(messages, None)
        self.assertEqual(parsed.info.trailer, b'\0' * 18)  # type: ignore[attr-defined]
        self.assertNotIn('__padded_to__', self.ipv4(parsed).info)  # type: ignore[attr-defined]

    def test_vendor_pid(self) -> None:
        """A layer :attr:`SNAP.__pid__` registers under a vendor OUI is handed the pad too."""
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.link.snap.protocol import SNAP

        key = (0x123456, 0x0800)
        self.assertNotIn(key, SNAP.__pid__)
        SNAP.__pid__[key] = IPv4
        try:
            pdu = LLC_UI + b'\x12\x34\x56\x08\x00' + IPV4 + b'\0' * 18
            parsed, messages = self.parse(frame(pdu))
        finally:
            del SNAP.__pid__[key]
        self.assertEqual(str(parsed.protochain), 'Ethernet:LLC:SNAP:IPv4')  # type: ignore[attr-defined]
        self.assertTrailerWarnings(messages, None)

    def test_registered_sap(self) -> None:
        """A layer :meth:`LLC.register` binds at its own SAP is handed the pad less LLC's header alone."""
        from pcapkit.const.llc.lsap import LSAP
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.link.llc.protocol import LLC

        sap = LSAP.Internet_Protocol
        self.assertNotIn(sap, LLC.__proto__)
        LLC.register(sap, IPv4, paired=True)
        self.addCleanup(LLC.__paired__.pop, sap, None)
        self.addCleanup(LLC.__proto__.pop, sap, None)

        # NOTE: Total Length 43, protocol 253 (experimental), with its 23 octets: 46 octets with LLC's.
        ipv4_long = bytes.fromhex('4500002b0000400040fd00000a0000010a000002') + b'\7' * 23
        for name, llc, header in (('UI', b'\x06\x06\x03', 3), ('I', b'\x06\x06\x00\x00', 4)):
            with self.subTest(pdu=name, padded=True):
                parsed, messages = self.parse(frame(llc + IPV4 + b'\0' * (46 - header - len(IPV4))))
                self.assertEqual(str(parsed.protochain), 'Ethernet:LLC:IPv4')  # type: ignore[attr-defined]
                self.assertTrailerWarnings(messages, None)
                self.assertEqual(self.ipv4(parsed).info.__padded_to__, 46 - header)  # type: ignore[attr-defined]
            with self.subTest(pdu=name, padded=False):
                parsed, messages = self.parse(frame(llc + ipv4_long))
                self.assertTrue(str(parsed.protochain).startswith('Ethernet:LLC:IPv4'),  # type: ignore[attr-defined]
                                parsed.protochain)  # type: ignore[attr-defined]
                self.assertTrailerWarnings(messages, None)
                self.assertNotIn('trailer', self.ipv4(parsed).info)  # type: ignore[attr-defined]
                self.assertNotIn('__padded_to__', self.ipv4(parsed).info)  # type: ignore[attr-defined]

    def test_llc_on_its_own(self) -> None:
        """An LLC PDU parsed on its own has no frame to pad it, so its zero pad warns."""
        from pcapkit.protocols.link.llc.protocol import LLC
        from pcapkit.utilities.warnings import TrailerWarning

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always', TrailerWarning)
            parsed = LLC(LLC_UI + SNAP_IPV4 + IPV4 + b'\0' * 18)
        messages = [str(item.message) for item in caught if issubclass(item.category, TrailerWarning)]
        self.assertTrailerWarnings(messages, 18)
        self.assertNotIn('__padded_to__', self.ipv4(parsed).info)  # type: ignore[attr-defined]

    def test_parse_stops_at_llc(self) -> None:
        """A parse told to stop at LLC keeps its information field raw, pad and all."""
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        octets = frame(LLC_UI + SNAP_IPV4 + IPV4 + b'\0' * 18)
        parsed = Ethernet(octets, protocol='LLC')
        self.assertEqual(type(parsed._next._next).__name__, 'Raw')  # type: ignore[attr-defined]
        self.assertEqual(bytes(parsed), octets)

    def test_ethertype_frame(self) -> None:
        """An EtherType frame's payload is handed the pad as it was."""
        octets = b'\2' * 6 + b'\4' * 6 + b'\x08\x00' + IPV4 + b'\0' * 26
        parsed, messages = self.parse(octets)
        self.assertTrailerWarnings(messages, None)
        self.assertEqual(self.ipv4(parsed).info.__padded_to__, 46)  # type: ignore[attr-defined]
        _, messages = self.parse(octets + b'\0')
        self.assertTrailerWarnings(messages, 1)


if __name__ == '__main__':
    unittest.main()
