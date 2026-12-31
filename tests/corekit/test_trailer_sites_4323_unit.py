# -*- coding: utf-8 -*-
"""The link-layer and RADIUS trailers, declared on :class:`~pcapkit.corekit.fields.extent.Extent` (#4323).

Each site warns of the octets past its Length that no specification places, and
is quiet on those one does: the Ethernet pad (:ieee:`802.3-2022` §3.2.8), and the
padding past an EAP (:rfc:`3748#section-4`) or a RADIUS packet
(:rfc:`2865#section-3`). The trailer is rebuilt as captured either way.

Every case builds its own octets in memory and reads no capture.

"""

import unittest
import warnings

#: Test tier (#1958): parses octets built in memory, read alike by every interpreter.
__tier__ = 'LATEST'


def eth(length: bytes, body: bytes) -> bytes:
    return b'\2' * 6 + b'\4' * 6 + length + body


def eap(body: bytes = b'\1alice', trailer: bytes = b'', code: int = 1) -> bytes:
    return bytes([code, 1]) + (4 + len(body)).to_bytes(2, 'big') + body + trailer


def radius(trailer: bytes = b'') -> bytes:
    return b'\1\1\0\x1b' + b'\x11' * 16 + b'\1\7alice' + trailer


def l2f(trailer: bytes = b'', checksum: bytes = b'') -> bytes:
    return (b'\0\x09' if checksum else b'\0\1') + b'\2\0\1\0\2\0\x0c' + b'\x7e\xff\3' + checksum + trailer


def l2tpv2(trailer: bytes = b'') -> bytes:
    return b'\x40\2\0\x0c\0\1\0\2' + b'\xff\3\0\x21' + trailer


def l2tpv3(trailer: bytes = b'') -> bytes:
    return b'\xc8\3\0\x14' + b'\0\0\0\1' + b'\0' * 4 + b'\x80\x08\0\0\0\0\0\1' + trailer


class TestTrailerSites(unittest.TestCase):
    """The warning at each site, its absence where the octets are placed, and the rebuild."""

    def assertTrailer(self, klass: 'type', octets: bytes, trailer: bytes, count: 'int | None',
                      length: str = 'Length') -> None:
        # NOTE: The category is imported here, not at the top: a module that purges
        # ``pcapkit`` earlier in a plain unittest run leaves an import-time class stale.
        from pcapkit.utilities.warnings import TrailerWarning

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always', TrailerWarning)
            parsed = klass(octets)
        messages = [str(item.message) for item in caught if issubclass(item.category, TrailerWarning)]
        if count is None:
            self.assertEqual(messages, [])
        else:
            noun, verb, pronoun = ('octet', 'is', 'it') if count == 1 else ('octets', 'are', 'them')
            self.assertEqual(messages, [f'{parsed.alias}: {count} {noun} past the {length} {verb} kept as a '  # type: ignore[attr-defined]
                                        f'trailer, though no specification places {pronoun} there'])
        self.assertEqual(parsed.info.get('trailer', b''), trailer)  # type: ignore[attr-defined]
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', TrailerWarning)
            self.assertEqual(bytes(klass.from_data(parsed.info)), octets)  # type: ignore[attr-defined]

    def test_extents(self) -> None:
        from pcapkit.corekit.fields.extent import Covers
        from pcapkit.corekit.schema.extent import extent_of
        from pcapkit.protocols.application.radius.schema import RADIUS
        from pcapkit.protocols.link.eap.schema import EAP
        from pcapkit.protocols.link.ethernet.schema import Ethernet
        from pcapkit.protocols.link.l2f.schema import L2F
        from pcapkit.protocols.link.l2tp.schema import L2TP
        from pcapkit.protocols.link.l2tpv3.schema import L2TPv3

        for schema, field, covers, minimum, blocks, origin in (
            (Ethernet, 'type', Covers.PAYLOAD, 0, ('pad',), 14),
            (EAP, 'length', Covers.PACKET, 4, ('padding',), 0),
            (RADIUS, 'length', Covers.PACKET, 20, ('padding',), 0),
            (L2F, 'length', Covers.PACKET, 9, (), 0),
            (L2TP, 'length', Covers.PACKET, 8, (), 0),
            (L2TPv3, 'length', Covers.PACKET, 8, (), 0),
        ):
            with self.subTest(schema.__name__):
                extent = extent_of(schema)
                assert extent is not None
                self.assertEqual((extent.field, extent.covers, extent.minimum, extent.name, extent.origin),
                                 (field, covers, minimum, 'trailer', origin))
                self.assertEqual(tuple(block.name for block in extent.trailing), blocks)
                self.assertEqual(schema.__fields__['payload'].sized_by, field)

    def test_ethernet(self) -> None:
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        llc = b'\xaa\xaa\3'
        for name, octets, trailer, count in (
            ('zero pad', eth(b'\0\3', llc + b'\0' * 43), b'\0' * 43, None),
            ('nonzero pad', eth(b'\0\3', llc + b'\x5a' * 43), b'\x5a' * 43, None),
            ('no payload', eth(b'\0\0', b'\0' * 46), b'\0' * 46, None),
            ('pad and FCS', eth(b'\0\3', llc + b'\0' * 43 + b'\xde\xad\xbe\xef'), b'\0' * 43 + b'\xde\xad\xbe\xef', 4),
            ('past the pad', eth(b'\0\x32', llc + b'x' * 47 + b'\1'), b'\1', 1),
            ('EtherType', eth(b'\x88\x8e', b'\1\0\0\0' + b'\0' * 42), b'', None),
        ):
            with self.subTest(name):
                self.assertTrailer(Ethernet, octets, trailer, count, 'Length/Type')

    def test_placed_padding(self) -> None:
        """Every octet past an EAP or a RADIUS packet is padding, so none warns."""
        from pcapkit.protocols.application.radius.protocol import RADIUS
        from pcapkit.protocols.link.eap.protocol import EAP
        from pcapkit.protocols.link.eapol.protocol import EAPOL

        self.assertTrailer(EAP, eap(trailer=b'\1\2'), b'\1\2', None)
        self.assertTrailer(EAP, eap(b'', b'\x09', code=3), b'\x09', None)
        self.assertTrailer(RADIUS, radius(b'\0\1\2'), b'\0\1\2', None)
        self.assertTrailer(RADIUS, radius(), b'', None)
        # NOTE: EAPOL's own Packet Body Length takes them in, so its trailer is empty.
        body = eap(trailer=b'\7\7')
        self.assertTrailer(EAPOL, b'\1\0' + len(body).to_bytes(2, 'big') + body, b'', None)

    def test_unplaced(self) -> None:
        from pcapkit.protocols.link.l2f.protocol import L2F
        from pcapkit.protocols.link.l2tpv2.protocol import L2TPv2
        from pcapkit.protocols.link.l2tpv3.protocol import L2TPv3

        self.assertTrailer(L2F, l2f(), b'', None)
        self.assertTrailer(L2F, l2f(b'\1\2'), b'\1\2', 2, 'Len')
        self.assertTrailer(L2F, l2f(b'\1', b'\0\0'), b'\1', 1, 'Len')
        self.assertTrailer(L2TPv2, l2tpv2(), b'', None)
        self.assertTrailer(L2TPv2, l2tpv2(b'\1\2\3'), b'\1\2\3', 3)
        self.assertTrailer(L2TPv3, l2tpv3(), b'', None)
        self.assertTrailer(L2TPv3, l2tpv3(b'\1\2'), b'\1\2', 2)

    def test_through_udp(self) -> None:
        """A carrier's own Length bounds the layer, so the warning names the layer's."""
        from pcapkit.protocols.transport.udp.protocol import UDP
        from pcapkit.utilities.warnings import TrailerWarning

        for port, octets, count, alias in ((b'\x07\x14', radius(b'\x09\x09'), None, 'RADIUS'),
                                           (b'\x06\xa5', l2tpv2(b'\5'), 1, 'L2TPv2')):
            datagram = b'\x04\xd2' + port + (8 + len(octets)).to_bytes(2, 'big') + b'\0\0' + octets
            with self.subTest(alias), warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always', TrailerWarning)
                UDP(datagram)
            messages = [str(item.message) for item in caught if issubclass(item.category, TrailerWarning)]
            self.assertEqual(messages, [] if count is None else [
                f'{alias}: 1 octet past the Length is kept as a trailer, though no specification places it there'])


if __name__ == '__main__':
    unittest.main()
