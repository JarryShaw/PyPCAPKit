# -*- coding: utf-8 -*-
"""IPv6-Route verifies a Segment Routing Header's HMAC TLV against keys the caller gives (GitHub issue #3748).

Under an ``SRHContext``, each HMAC TLV records an ``hmac_status``: the Destination
Address check and the HMAC over the Text of RFC 8754 section 2.1.2.1, which each case
computes with Python's ``hmac`` from the fields it builds. A mismatch warns; nothing
else adds a warning. Without a context, the TLV records no status. No engine
verifies, so every ``PCAPKIT_MIMIC`` value is as unset. Every case builds its own
octets, so this is the unit tier.

"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import mimic
from tests.foundation import _roundtrip as wire

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): the verification rules, case by case.
__tier__ = 'LATEST'

#: A TCP segment of 20 octets.
TCP = wire.tcp(b'', seq=1, ack=1)
#: Every ``PCAPKIT_MIMIC`` value.
VALUES = (None, 'wireshark', 'dpkt', 'scapy')
#: The Source and Destination Addresses of each IPv6 packet.
SRC, DST = wire.IPV6_A, wire.IPV6_B
#: The last segment, and an address no packet is sent to.
LAST, OTHER = (ipaddress.IPv6Address(addr).packed for addr in ('2001:db8::20', '2001:db8::30'))
#: An HMAC Key ID, and the pre-shared key it names.
KEY_ID, SECRET = 0x01020304, b'pcapkit SRH HMAC key'
#: The HMAC-SHA-256 of the Text of ``KNOWN``, pinned so that the Text built here cannot drift.
PINNED = 'e53a7752f3098480d4eeacf88ac7938732839bfb8854705b770054df43827330'


def text(last_entry: int, flags: int, segments: bytes, *, key_id: int = KEY_ID,
         d: bool = False, reserved: int = 0, src: bytes = SRC) -> bytes:
    """The Text: the Source Address, Last Entry, Flags, the TLV's 16 bits after Length, its Key ID, the Segment List."""
    after_length = (d << 15 | reserved).to_bytes(2, 'big')
    return src + bytes([last_entry, flags]) + after_length + key_id.to_bytes(4, 'big') + segments


def hmac_tlv(mac: bytes, *, key_id: int = KEY_ID, d: bool = False, reserved: int = 0) -> bytes:
    """An HMAC TLV, then a PadN TLV where it ends off the 8-octet alignment the next TLV needs."""
    tlv = bytes([5, 6 + len(mac)]) + (d << 15 | reserved).to_bytes(2, 'big') + key_id.to_bytes(4, 'big') + mac
    pad = -len(tlv) % 8
    return tlv + (bytes([4, pad - 2]) + bytes(pad - 2) if pad else b'')


def srh(seg_left: int, last_entry: int, segments: bytes, tlvs: bytes = b'', *,
        flags: int = 0, tag: int = 0) -> bytes:
    """A Segment Routing Header, next header TCP, its Hdr Ext Len counting the octets given."""
    hdr_ext_len = (len(segments) + len(tlvs)) // 8
    return bytes([6, hdr_ext_len, 4, seg_left, last_entry, flags, tag >> 8, tag & 0xff]) + segments + tlvs


def signed(seg_left: int, last_entry: int, segments: bytes, *, flags: int = 0, d: bool = False,
           reserved: int = 0, algorithm: str = 'sha256', size: int = 32) -> bytes:
    """A Segment Routing Header whose HMAC TLV holds the digest of its Text, truncated or zero-filled to ``size``."""
    digest = hmac.new(SECRET, text(last_entry, flags, segments, d=d, reserved=reserved), algorithm).digest()[:32]
    return srh(seg_left, last_entry, segments, hmac_tlv((digest + bytes(size))[:size], d=d, reserved=reserved),
               flags=flags)


def ipv6(route: bytes, *, src: bytes = SRC) -> bytes:
    """An IPv6 packet from ``src`` to ``DST``, carrying ``route`` and then TCP."""
    payload = route + TCP
    return b'\x60\x00\x00\x00' + len(payload).to_bytes(2, 'big') + bytes([43, 64]) + src + DST + payload


#: Segments Left 1 makes ``Segment List[1]``, the Destination Address, the current segment.
KNOWN = signed(1, 1, LAST + DST, flags=0x20)


def key(key_id: int = KEY_ID, secret: bytes = SECRET, **kwargs: 'Any') -> 'Any':
    """An ``SRHKey``."""
    from pcapkit.protocols.internet.ipv6_route.protocol import SRHKey

    return SRHKey(key_id, secret, **kwargs)


def parse(packet: bytes, *keys: 'Any', context: 'Any' = True, layer: str = 'IPv6') -> 'tuple[list[Any], list[str]]':
    """The HMAC TLVs of ``packet`` as ``layer`` reads it, under an ``SRHContext`` of ``keys``, and what it warned of.

    ``context`` is the context itself unless ``True``, and none where ``None``.

    """
    from pcapkit.const.ipv6.srh_tlv import SRHTLV
    from pcapkit.protocols.internet.ipv4.protocol import IPv4
    from pcapkit.protocols.internet.ipv6.protocol import IPv6
    from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route, SRHContext

    klass = {'IPv6': IPv6, 'IPv4': IPv4, 'IPv6_Route': IPv6_Route}[layer]
    kwargs = {} if context is None else {'context': SRHContext(*keys) if context is True else context}
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        proto = klass(packet, **kwargs)
    route = {'IPv6': lambda: proto.info.route, 'IPv4': lambda: proto.info.ipv6_route,
             'IPv6_Route': lambda: proto.info}[layer]()
    tlvs = [tlv for code, tlv in route.tlvs.items(multi=True) if code == SRHTLV.HMAC_TLV]
    return tlvs, [str(item.message) for item in caught]


def outcome(packet: bytes, *keys: 'Any', layer: str = 'IPv6') -> 'tuple[list[Any], list[str]]':
    """Each HMAC TLV's ``hmac_status`` under an ``SRHContext`` of ``keys``, and what that warned of past no context."""
    tlvs, warned = parse(packet, *keys, layer=layer)
    _, unverified = parse(packet, context=None, layer=layer)
    if warned[:len(unverified)] != unverified:
        raise AssertionError(f'{warned!r} does not extend {unverified!r}')
    return [tlv.get('hmac_status') for tlv in tlvs], warned[len(unverified):]


def mismatch(reason: str) -> str:
    """What an HMAC TLV that does not verify warns of."""
    return f'IPv6-Route: [TLVNo 5] {reason}'


class VerifiedTests(unittest.TestCase):
    """An HMAC that verifies, its digest placed as RFC 8754 s2.1.2.1 has it."""

    def test_a_known_answer(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import SRHAuthStatus

        digest = hmac.new(SECRET, text(1, 0x20, LAST + DST), hashlib.sha256).digest()
        self.assertEqual((digest.hex(), KNOWN[-32:].hex()), (PINNED, PINNED))
        self.assertEqual(outcome(ipv6(KNOWN), key()), ([SRHAuthStatus.VERIFIED], []))

    def test_the_fields_as_captured(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import SRHAuthStatus

        # an unassigned flag and RESERVED, which warn on their own, are in the Text as captured; the Tag is not
        route = signed(1, 1, LAST + DST, flags=0x21, d=True, reserved=0x1234)
        tagged = route[:6] + b'\xab\xcd' + route[8:]
        for packet in (ipv6(route), ipv6(tagged)):
            with self.subTest(tag=packet[46:48].hex()):
                self.assertEqual(outcome(packet, key()), ([SRHAuthStatus.VERIFIED], []))

    def test_a_digest_truncated_or_zero_filled(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import SRHAuthStatus

        # truncated to 32 octets, and one shorter placed in the lowest-order octets, zeros after to 8n
        cases = (('sha1', 24), ('sha1', 32), ('sha224', 32), ('sha384', 32), ('sha512', 32))
        for algorithm, size in cases:
            route = signed(1, 1, LAST + DST, algorithm=algorithm, size=size)
            with self.subTest(algorithm=algorithm, size=size):
                self.assertEqual(outcome(ipv6(route), key(algorithm=algorithm)), ([SRHAuthStatus.VERIFIED], []))

    def test_the_d_flag(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import SRHAuthStatus

        # a reduced Segment List leaves out the first segment, the Destination Address (RFC 8754 s4.1.1)
        self.assertEqual(outcome(ipv6(signed(1, 0, LAST, d=True)), key()), ([SRHAuthStatus.VERIFIED], []))

    def test_segments_left_is_outside_the_text(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import SRHAuthStatus

        route = signed(1, 1, DST + DST)
        for seg_left in (0, 1):
            with self.subTest(seg_left=seg_left):
                packet = ipv6(route[:3] + bytes([seg_left]) + route[4:])
                self.assertEqual(outcome(packet, key()), ([SRHAuthStatus.VERIFIED], []))

    def test_each_hmac_tlv(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import SRHAuthStatus

        route = signed(1, 1, LAST + DST)
        tlv = route[8 + 32:]
        twice = srh(1, 1, LAST + DST, tlv + tlv[:-1] + bytes([tlv[-1] ^ 1]))
        self.assertEqual(outcome(ipv6(twice), key()), (
            [SRHAuthStatus.VERIFIED, SRHAuthStatus.AUTH_FAILED],
            [mismatch(f'HMAC does not verify for Key ID {KEY_ID:#010x}')],
        ))


class MismatchTests(unittest.TestCase):
    """An HMAC or a Destination Address that does not verify warns."""

    def test_an_hmac_that_does_not_verify(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import SRHAuthStatus

        warned = [mismatch(f'HMAC does not verify for Key ID {KEY_ID:#010x}')]
        flipped = KNOWN[:-1] + bytes([KNOWN[-1] ^ 1])
        filled = signed(1, 1, LAST + DST, algorithm='sha1', size=24)
        filled = filled[:-1] + b'\x01'
        cases = {
            'a flipped bit': (ipv6(flipped), key()),
            'another key': (ipv6(KNOWN), key(secret=b'another key')),
            'another algorithm': (ipv6(KNOWN), key(algorithm='sha512')),
            'a fill other than zero': (ipv6(filled), key(algorithm='sha1')),
        }
        for label, (packet, srh_key) in cases.items():
            with self.subTest(case=label):
                self.assertEqual(outcome(packet, srh_key), ([SRHAuthStatus.AUTH_FAILED], warned))

    def test_an_hmac_of_another_length(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import SRHAuthStatus

        cases = (('sha256', 24, 32), ('sha1', 20, 20), ('sha1', 16, 20), ('sha256', 40, 32), ('sha1', 40, 20))
        for algorithm, size, length in cases:
            route = signed(1, 1, LAST + DST, algorithm=algorithm, size=size)
            warned = [mismatch(f'HMAC of {size} octet(s) cannot be the {length}-octet digest of Key ID '
                               f'{KEY_ID:#010x}, zero-filled to a multiple of 8 up to 32')]
            with self.subTest(algorithm=algorithm, size=size):
                self.assertEqual(outcome(ipv6(route), key(algorithm=algorithm)),
                                 ([SRHAuthStatus.AUTH_FAILED], warned))

    def test_what_the_text_covers(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import SRHAuthStatus

        # each a field of the Text changed from the one the HMAC was computed over
        mac = hmac.new(SECRET, text(1, 0, DST + DST), hashlib.sha256).digest()
        cases = {
            'the Source Address': (ipv6(srh(1, 1, DST + DST, hmac_tlv(mac)), src=OTHER), KEY_ID),
            'Flags': (ipv6(srh(1, 1, DST + DST, hmac_tlv(mac), flags=0x20)), KEY_ID),
            'the D flag': (ipv6(srh(1, 1, DST + DST, hmac_tlv(mac, d=True))), KEY_ID),
            'RESERVED': (ipv6(srh(1, 1, DST + DST, hmac_tlv(mac, reserved=1))), KEY_ID),
            'the HMAC Key ID': (ipv6(srh(1, 1, DST + DST, hmac_tlv(mac, key_id=KEY_ID + 1))), KEY_ID + 1),
            'the Segment List': (ipv6(srh(1, 1, OTHER + DST, hmac_tlv(mac))), KEY_ID),
        }
        for label, (packet, key_id) in cases.items():
            with self.subTest(changed=label):
                self.assertEqual(outcome(packet, key(), key(KEY_ID + 1)), (
                    [SRHAuthStatus.AUTH_FAILED], [mismatch(f'HMAC does not verify for Key ID {key_id:#010x}')],
                ))

    def test_a_destination_other_than_the_current_segment(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import SRHAuthStatus

        # the D flag disables the check only where Segments Left is past Last Entry
        for d in (False, True):
            with self.subTest(d=d):
                self.assertEqual(outcome(ipv6(signed(1, 1, LAST + OTHER, d=d)), key()), (
                    [SRHAuthStatus.DST_MISMATCH],
                    [mismatch('Destination Address 2001:db8::2 is not Segment List[1], 2001:db8::30')],
                ))

    def test_segments_left_past_last_entry_with_the_d_flag_clear(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import SRHAuthStatus

        self.assertEqual(outcome(ipv6(signed(1, 0, LAST)), key()), (
            [SRHAuthStatus.DST_MISMATCH],
            [mismatch('Segments Left 1 is past Last Entry 0, with the D flag clear')],
        ))


class UnverifiedTests(unittest.TestCase):
    """What is not verified records why, with no warning."""

    def test_a_key_id_with_no_key(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import SRHAuthStatus

        # a key rollover has two Key IDs in use (RFC 8754 s2.1.2.2), so one with no key is expected
        for keys in ((key(KEY_ID + 1),), ()):
            with self.subTest(keys=len(keys)):
                self.assertEqual(outcome(ipv6(KNOWN), *keys), ([SRHAuthStatus.NO_KEY], []))

    def test_a_tlv_cut_short(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import SRHAuthStatus

        packet = ipv6(KNOWN)
        # the capture ends inside the HMAC, and a Length of 4 ends inside the HMAC Key ID
        short = srh(1, 1, LAST + DST, bytes([5, 4, 0, 0, 0, 1, 4, 0]))
        cases = {
            'cut behind IPv6': (packet[:40 + 56], 'IPv6'),
            'cut on its own': (KNOWN[:56], 'IPv6_Route'),
            'a Length of 4 behind IPv6': (ipv6(short), 'IPv6'),
        }
        for label, (data, layer) in cases.items():
            for value in VALUES:
                with self.subTest(case=label, mimic=value), mimic(value):
                    self.assertEqual(outcome(data, key(), key(0x00010000), layer=layer),
                                     ([SRHAuthStatus.TRUNCATED], []))

    def test_no_ipv6_layer(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import SRHAuthStatus

        # the Source Address the Text holds and the Destination Address the check reads are IPv6's
        cases = {'IPv6_Route': KNOWN + TCP, 'IPv4': wire.ipv4(KNOWN + TCP, proto=43)}
        for layer, data in cases.items():
            with self.subTest(layer=layer):
                self.assertEqual(outcome(data, key(), layer=layer), ([SRHAuthStatus.NO_IP_HEADER], []))

    def test_no_hmac_tlv(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.internet.ipv6_route.protocol import SRHContext

        # a Segment Routing Header with no TLV, one with a TLV of another type, and a Type 2 Routing header
        cases = (srh(1, 1, LAST + DST), srh(1, 1, LAST + DST, bytes([7, 6]) + bytes(6)),
                 bytes([6, 2, 2, 1]) + bytes(4) + DST)
        for route in cases:
            with self.subTest(route=route[:8].hex()):
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    ip = IPv6(ipv6(route), context=SRHContext(key()))
                self.assertEqual([str(item.message) for item in caught], [])
                self.assertEqual(str(ip.protochain), 'IPv6:IPv6-Route:TCP')
                self.assertNotIn('hmac_status', repr(ip.info.route))

    def test_no_key_table(self) -> None:
        from pcapkit.protocols.internet.ah.protocol import AHContext
        from pcapkit.protocols.internet.ipv6_route.protocol import SRHAuthStatus

        fields = ['type', 'change', 'length', 'dst_disabled', 'reserved', 'key_id', 'hmac']
        # another protocol's context holds no key table for this one
        for context in (None, AHContext()):
            with self.subTest(context=type(context).__name__):
                (tlv,), warned = parse(ipv6(KNOWN), context=context)
                self.assertEqual((list(tlv.to_dict()), warned), (fields, []))
        (tlv,), warned = parse(ipv6(KNOWN), key())
        self.assertEqual((list(tlv.to_dict()), tlv.hmac_status, warned),
                         ([*fields, 'hmac_status'], SRHAuthStatus.VERIFIED, []))


class EngineTests(unittest.TestCase):
    """No engine verifies an HMAC, so every ``PCAPKIT_MIMIC`` value is as unset."""

    def test_every_mimic_value(self) -> None:
        cases = {
            'verified': (ipv6(KNOWN), key()),
            'another key': (ipv6(KNOWN), key(secret=b'another key')),
            'another destination': (ipv6(signed(1, 1, LAST + OTHER)), key()),
            'no key': (ipv6(KNOWN), key(KEY_ID + 1)),
            'RESERVED set': (ipv6(signed(1, 1, LAST + DST, reserved=1)), key()),
            'an HMAC of 40 octets': (ipv6(signed(1, 1, LAST + DST, size=40)), key()),
            'on its own': (KNOWN + TCP, key()),
        }
        for label, (packet, srh_key) in cases.items():
            layer = 'IPv6_Route' if label == 'on its own' else 'IPv6'
            with mimic(None):
                unset = outcome(packet, srh_key, layer=layer)
            for value in VALUES[1:]:
                with self.subTest(case=label, mimic=value), mimic(value):
                    self.assertEqual(outcome(packet, srh_key, layer=layer), unset)


class RebuildTests(unittest.TestCase):
    """A TLV holding its ``hmac_status`` rebuilds byte for byte, and quietly."""

    def test_a_rebuild(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route, SRHContext

        packet = ipv6(KNOWN)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            ip = IPv6(packet, context=SRHContext(key()))
            rebuilt = IPv6.from_data(ip.info).data
            route = ip.info.route
            made = IPv6_Route.from_fields(next=6, type=4, seg_left=1, data=route.to_dict(), payload=TCP).data
        self.assertEqual([str(item.message) for item in caught], [])
        self.assertEqual((rebuilt.hex(), made.hex()), (packet.hex(), (KNOWN + TCP).hex()))

    def test_a_tlv_whose_length_is_short_of_its_fields(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route, SRHAuthStatus, SRHContext

        # its declared octets are read again on a construction, its hmac_status aside; the engines that
        # accept the disagreement build it
        route = srh(1, 1, LAST + DST, bytes([5, 4, 0, 0, 0, 1, 4, 0]))
        for value in ('dpkt', 'scapy'):
            with self.subTest(mimic=value), mimic(value), warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                proto = IPv6_Route(route + TCP, context=SRHContext(key(0x00010000)))
                made = IPv6_Route.from_fields(next=6, type=4, seg_left=1, data=proto.info, payload=TCP).data
                self.assertEqual(proto.info.tlvs[5].hmac_status, SRHAuthStatus.TRUNCATED)
                self.assertEqual((made.hex(), [str(item.message) for item in caught]), ((route + TCP).hex(), []))


class KeyTests(unittest.TestCase):
    """An ``SRHKey`` and an ``SRHContext`` refuse what they cannot use, and never show a key."""

    def test_a_key(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import SRHKey

        srh_key = SRHKey(KEY_ID, bytearray(SECRET), algorithm='sha1')
        self.assertEqual((srh_key.key_id, srh_key.key, srh_key.algorithm), (KEY_ID, SECRET, 'sha1'))
        self.assertEqual(repr(srh_key), '<SRHKey key_id=0x01020304 algorithm=sha1>')
        self.assertEqual(key().algorithm, 'sha256')
        self.assertEqual(key().compute_hmac(b'text'), hmac.new(SECRET, b'text', hashlib.sha256).digest())
        self.assertEqual(key(algorithm='sha512').compute_hmac(b'text'),
                         hmac.new(SECRET, b'text', hashlib.sha512).digest()[:32])

    def test_what_a_key_refuses(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import SRHKey
        from pcapkit.utilities.exceptions import ProtocolError

        cases = {
            "IPv6-Route: invalid HMAC Key ID: True": (True, SECRET, 'sha256'),
            "IPv6-Route: invalid HMAC Key ID: -1": (-1, SECRET, 'sha256'),
            "IPv6-Route: invalid HMAC Key ID: 4294967296": (1 << 32, SECRET, 'sha256'),
            "IPv6-Route: invalid HMAC Key ID: '1'": ('1', SECRET, 'sha256'),
            "IPv6-Route: invalid HMAC key: must be bytes, not str": (KEY_ID, 'secret', 'sha256'),
            "IPv6-Route: unsupported HMAC algorithm: 'nope'": (KEY_ID, SECRET, 'nope'),
            "IPv6-Route: unsupported HMAC algorithm: 'shake_128'": (KEY_ID, SECRET, 'shake_128'),
            "IPv6-Route: unsupported HMAC algorithm: 256": (KEY_ID, SECRET, 256),
        }
        for refused, (key_id, secret, algorithm) in cases.items():
            with self.subTest(refused=refused), self.assertRaisesRegex(ProtocolError, f'^{re.escape(refused)}$'):
                SRHKey(key_id, secret, algorithm=algorithm)  # type: ignore[arg-type]

    def test_a_context(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import SRHContext
        from pcapkit.utilities.exceptions import ProtocolError

        first, second = key(), key(KEY_ID + 1)
        context = SRHContext(first, second)
        self.assertEqual((context.keys, SRHContext.protocol()), ((first, second), ('IPv6_Route',)))
        self.assertEqual((context.match(KEY_ID), context.match(0)), (first, None))
        self.assertEqual(repr(context), '<SRHContext keys=2>')
        for shown in (SECRET.decode(), SECRET.hex()):
            self.assertNotIn(shown, repr(context) + repr(first))
        cases = {
            'IPv6-Route: HMAC Key ID 0x01020304 already has a key': key(),
            'IPv6-Route: not an HMAC key: b\'secret\'': b'secret',
        }
        for refused, item in cases.items():
            with self.subTest(refused=refused), self.assertRaisesRegex(ProtocolError, f'^{re.escape(refused)}$'):
                context.register(item)


if __name__ == '__main__':
    unittest.main()
