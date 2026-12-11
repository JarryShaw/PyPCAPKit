# -*- coding: utf-8 -*-
"""GitHub issue #2965: AH's ICV under ``PCAPKIT_MIMIC=scapy``.

======================= ===================================================================
Class                   Pins
======================= ===================================================================
``SequenceTests``       ``AHAssociation.extend`` under ``scapy``: ``seqh`` as is, as
                        ``AuthAlgo.verify`` appends its SA's ``esn``
``IPv4Tests``           ``IPv4._ah_input`` under ``scapy``: a source route's destination as
                        captured, options by number past End of Option List, a fragment
                        verified, and the octets past Total Length covered
``IPv6Tests``           ``IPv6._ah_input`` under ``scapy``: Routing headers and a Home
                        Address as captured, an RPL Option's data kept, the walk stopped
                        at a Fragment header or an SRH, and what is still refused
``ScapyTests``          packets sealed by Scapy 2.8.0's own ``zero_mutable_fields``, which
                        its ``SecurityAssociation`` accepts and pcapkit verifies
======================= ===================================================================

Each packet is sealed over the view the engine computes, written out by hand, and
checked under every value. The value is patched where the readers look it up, as
``config.MIMIC``.

"""
from __future__ import annotations

import hmac
import struct
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import HAS_SCAPY, VALUES, mimic
from tests.protocols.internet.test_ah_icv_2965_unit import (BODY, CARE_OF, DST4, DST6, H1, H2, H3,
                                                            HAS_RUNTIME, HOME, HOP4, SEAL_SHA1,
                                                            SHA1, SHA1_KEY, SPI, ah, association,
                                                            ipv4, ipv6, parse, seal, v4, view4,
                                                            view6)

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a process variable's switch at each site; the sites without it run
#: on every leg from ``test_ah_icv_2965_unit``.
__tier__ = 'LATEST'

#: Octets a link layer pads the frame with past the IP packet.
TRAILER = b'\xaa\xbb\xcc'


def statuses(klass: 'Any', packet: bytes, *associations: 'Any', index: int = 0) -> 'dict[Any, Any]':
    """The status of AH ``index`` in ``packet``, under each value."""
    found = {}
    for value in VALUES:
        with mimic(value), warnings.catch_warnings():
            # what the headers ahead warn of themselves, which is not AH's to report
            warnings.simplefilter('ignore')
            _, infos, _ = parse(klass, packet, *associations)
        found[value] = infos[index].status
    return found


def expect(rfc: 'Any', scapy: 'Any') -> 'dict[Any, Any]':
    """``rfc`` unset and under every other engine, and ``scapy`` under Scapy."""
    return {value: scapy if value == 'scapy' else rfc for value in VALUES}


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class SequenceTests(unittest.TestCase):
    """The high-order bits are the SA's ``seqh`` under ``scapy``, whatever ``T``."""

    def test_extend(self) -> None:
        sa = association(esn=True, seq=(5 << 32) | 9, seqh=0x2965)
        for value in VALUES:
            with self.subTest(value=value), mimic(value):
                full = (0x2965 << 32) | 3 if value == 'scapy' else (5 << 32) | 3
                self.assertEqual(sa.extend(3), full)
                self.assertEqual(association(seqh=0).extend(3), 3)

    def test_a_packet_under_seqh(self) -> None:
        from pcapkit.protocols.internet.ah.protocol import AHStatus
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        total = 20 + 28 + len(BODY)
        packet = ipv4(seal(view4(total), BODY, high=struct.pack('!L', 0x2965)) + BODY)
        self.assertEqual(statuses(IPv4, packet, association(esn=True, seqh=0x2965)),
                         expect(AHStatus.AUTH_FAILED, AHStatus.VERIFIED))
        with mimic('scapy'):
            _, infos, _ = parse(IPv4, packet, association(esn=True, seqh=0x2965))
        self.assertEqual(infos[0].esn, (0x2965 << 32) | 7)

    def test_refused(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        cases = (
            ({'seqh': -1, 'esn': True}, 'AH: invalid high-order sequence number: -1 does not fit in 32 bits'),
            ({'seqh': 1 << 32, 'esn': True},
             'AH: invalid high-order sequence number: 4294967296 does not fit in 32 bits'),
            ({'seqh': 1}, 'AH: invalid high-order sequence number: 1 needs Extended Sequence Numbers'),
        )
        for kwargs, error in cases:
            with self.subTest(kwargs=kwargs), self.assertRaises(ProtocolError) as ctx:
                association(**kwargs)
            self.assertEqual(str(ctx.exception), error)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class IPv4Tests(unittest.TestCase):
    """``zero_mutable_fields(pkt, sending=False)`` over an IPv4 header."""

    def check(self, wire: bytes, rfc: bytes, scapy: bytes, **kwargs: 'Any') -> None:
        """A packet with options ``wire`` sealed over the RFC's view of them, ``rfc``,
        verifies but under Scapy, and one sealed over Scapy's, ``scapy``, only under it."""
        from pcapkit.protocols.internet.ah.protocol import AHStatus
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        dst, seen = kwargs.pop('dst', DST4), kwargs.pop('seen', DST4)
        total = 20 + len(wire) + 28 + len(BODY)
        for options, view_dst, verified in ((rfc, seen, 'rfc'), (scapy, dst, 'scapy')):
            packet = ipv4(seal(view4(total, options=options, dst=view_dst), BODY) + BODY,
                          options=wire, dst=dst, **kwargs)
            with self.subTest(view=verified):
                found = statuses(IPv4, packet, association())
                if verified == 'rfc':
                    self.assertEqual(found, expect(AHStatus.VERIFIED, AHStatus.AUTH_FAILED))
                else:
                    self.assertEqual(found, expect(AHStatus.AUTH_FAILED, AHStatus.VERIFIED))

    def test_a_source_routes_destination_is_as_captured(self) -> None:
        """On its way to its first hop: no last address is taken for the destination."""
        wire = b'\x83\x0b\x04' + v4('198.51.100.7') + DST4 + b'\x00'
        self.check(wire, bytes(len(wire)), bytes(len(wire)), dst=HOP4)

    def test_options_by_number(self) -> None:
        """Unassigned type 0x14 has Router Alert's number, 20, which Scapy keeps."""
        self.check(b'\x14\x04\x12\x34', bytes(4), b'\x14\x04\x12\x34')

    def test_options_past_end_of_option_list(self) -> None:
        """Record Route after End of Option List is read, and zeroed whole."""
        wire = b'\x00\x07\x07\x04' + v4('10.0.0.1')
        self.check(wire, wire, bytes(len(wire)))

    def test_end_of_option_list_by_number(self) -> None:
        """Type 0x80 has End of Option List's number, so it is one octet and kept, and
        what follows is an option of number 3, Loose Source Route, cut at the header's end."""
        self.check(b'\x80\x03\x07\x00', bytes(4), b'\x80' + bytes(3))

    def test_the_option_walk_bounds_itself(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        immutable = {0, 1, 2, 5, 6, 20, 21}
        for octets, seen in ((b'\x07\x00\x01\x01', bytes(2) + b'\x01\x01'),
                             (b'\x01\x01\x01\x07', b'\x01\x01\x01\x00')):
            with self.subTest(octets=octets.hex()):
                header = bytearray(20) + octets
                IPv4._ah_scapy_options(header, immutable)  # pylint: disable=protected-access
                self.assertEqual(bytes(header[20:]), seen)

    def test_a_fragment_is_verified_as_captured(self) -> None:
        from pcapkit.protocols.internet.ah.protocol import AHStatus
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        total = 20 + 28 + len(BODY)
        packet = ipv4(seal(view4(total), BODY) + BODY, frag=0x2000)
        self.assertEqual(statuses(IPv4, packet, association()),
                         expect(AHStatus.NO_IP_HEADER, AHStatus.VERIFIED))

    def test_the_octets_past_total_length_are_covered(self) -> None:
        from pcapkit.protocols.internet.ah.protocol import AHStatus
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        total = 20 + 28 + len(BODY)
        rfc = ipv4(seal(view4(total), BODY) + BODY, total=total) + TRAILER
        engine = ipv4(seal(view4(total), BODY + TRAILER) + BODY, total=total) + TRAILER
        self.assertEqual(statuses(IPv4, rfc, association()), expect(AHStatus.VERIFIED, AHStatus.AUTH_FAILED))
        self.assertEqual(statuses(IPv4, engine, association()), expect(AHStatus.AUTH_FAILED, AHStatus.VERIFIED))


def route(left: int, *addresses: bytes, kind: int = 0, nxt: int = 51) -> bytes:
    """A Routing header of ``kind``."""
    return bytes([nxt, 2 * len(addresses), kind, left, 0, 0, 0, 0]) + b''.join(addresses)


def options(*items: bytes, nxt: int = 51) -> bytes:
    """A Hop-by-Hop or Destination Options header of ``items``, padded with PadN."""
    body = b''.join(items)
    pad = -(2 + len(body)) % 8
    body += bytes([1, pad - 2]) + bytes(pad - 2) if pad > 1 else bytes(pad)
    return bytes([nxt, (2 + len(body)) // 8 - 1]) + body


#: A Fragment header with neither an offset nor more fragments, and one with more.
ATOMIC = bytes([60, 0, 0, 0, 0, 0, 0x29, 0x65])
FIRST = bytes([51, 0, 0, 1, 0, 0, 0x29, 0x65])
#: Option type 0x3E, whose data may change en route.
CHANGING = bytes([0x3E, 2]) + b'ab'
#: A Destination Options header holding a Home Address option, at its 8n+6 alignment.
HAO = bytes([51, 2, 1, 2, 0, 0, 0xC9, 16]) + HOME


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class IPv6Tests(unittest.TestCase):
    """``zero_mutable_fields(pkt, sending=False)`` over IPv6 headers."""

    def sealed(self, ahead: bytes, seen: bytes, *, nxt: int, trailer: bytes = b'', **kwargs: 'Any') -> bytes:
        """``ahead`` and the AH, sealed with HMAC-SHA1-96 over ``seen`` and the header
        fields ``kwargs`` give the view."""
        view_kwargs = {name[5:]: kwargs.pop(name) for name in list(kwargs) if name.startswith('view_')}
        plen = len(ahead) + 24 + len(BODY)
        view = view6(view_kwargs.pop('plen', plen), nxt=view_kwargs.pop('nxt', nxt), **view_kwargs) + seen
        return ipv6(ahead + seal(view, BODY + trailer, **SEAL_SHA1) + BODY, nxt=nxt, plen=plen,
                    **kwargs) + trailer

    def check(self, packet: bytes, rfc: 'Any', scapy: 'Any', *associations: 'Any', index: int = 0) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        found = statuses(IPv6, packet, *(associations or (association(**SHA1),)), index=index)
        self.assertEqual(found, expect(rfc, scapy))

    def test_a_routing_header_is_as_captured(self) -> None:
        from pcapkit.protocols.internet.ah.protocol import AHStatus

        wire = route(2, H1, H3, DST6)
        self.check(self.sealed(wire, wire, nxt=43, dst=H2, view_dst=H2), AHStatus.AUTH_FAILED, AHStatus.VERIFIED)
        self.check(self.sealed(wire, route(0, H1, H2, H3), nxt=43, dst=H2), AHStatus.VERIFIED, AHStatus.AUTH_FAILED)

    def test_a_home_address_is_not_swapped(self) -> None:
        from pcapkit.protocols.internet.ah.protocol import AHStatus

        self.check(self.sealed(HAO, HAO, nxt=60, src=CARE_OF, view_src=CARE_OF),
                   AHStatus.AUTH_FAILED, AHStatus.VERIFIED)

    def test_an_rpl_options_data_is_kept(self) -> None:
        """Type 0x63 may change en route, and Scapy's ``RplOption`` has no ``optdata``."""
        from pcapkit.protocols.internet.ah.protocol import AHStatus

        rpl = bytes([0x63, 4, 0, 5, 0, 7])
        wire, zeroed = options(rpl, nxt=51), options(rpl[:2] + bytes(4), nxt=51)
        self.check(self.sealed(wire, wire, nxt=0), AHStatus.AUTH_FAILED, AHStatus.VERIFIED)
        self.check(self.sealed(wire, zeroed, nxt=0), AHStatus.VERIFIED, AHStatus.AUTH_FAILED)
        # the walk zeroes every other option that may change as unset
        wire, zeroed = options(CHANGING), options(CHANGING[:2] + bytes(2))
        self.check(self.sealed(wire, zeroed, nxt=0), AHStatus.VERIFIED, AHStatus.VERIFIED)

    def test_a_fragment_header_stops_the_walk(self) -> None:
        """Kept, as are the option data of the Destination Options header after it."""
        from pcapkit.protocols.internet.ah.protocol import AHStatus

        destination = options(CHANGING)
        wire = ATOMIC + destination
        seen = destination[:4] + bytes(2) + destination[6:]
        self.check(self.sealed(wire, wire, nxt=44), AHStatus.AUTH_FAILED, AHStatus.VERIFIED)
        self.check(self.sealed(wire, seen, nxt=44, view_nxt=60, view_plen=len(seen) + 24 + len(BODY)),
                   AHStatus.VERIFIED, AHStatus.AUTH_FAILED)
        # one with more fragments, which unset refuses
        self.check(self.sealed(FIRST, FIRST, nxt=44), AHStatus.NO_IP_HEADER, AHStatus.VERIFIED)

    def test_a_segment_routing_header_stops_the_walk(self) -> None:
        from pcapkit.protocols.internet.ah.protocol import AHStatus

        srh = bytes([60, 2, 4, 0, 0, 0, 0, 0]) + DST6
        wire = srh + options(CHANGING)
        self.check(self.sealed(wire, wire, nxt=43), AHStatus.NO_IP_HEADER, AHStatus.VERIFIED)

    def test_a_routing_header_stops_the_walk(self) -> None:
        """Of any type, so the option data of a Destination Options header after it is kept."""
        from pcapkit.protocols.internet.ah.protocol import AHStatus

        changing, zeroed = options(CHANGING), options(CHANGING[:2] + bytes(2))
        for kind, rfc, header in ((0, AHStatus.AUTH_FAILED, route(0, H1, H3, nxt=60)),
                                  (2, AHStatus.AUTH_FAILED, route(0, HOME, kind=2, nxt=60)),
                                  (3, AHStatus.NO_IP_HEADER, route(0, H1, kind=3, nxt=60))):
            with self.subTest(kind=kind):
                wire = header + changing
                self.check(self.sealed(wire, wire, nxt=43), rfc, AHStatus.VERIFIED)
                if rfc is AHStatus.AUTH_FAILED:
                    self.check(self.sealed(wire, header + zeroed, nxt=43), AHStatus.VERIFIED, AHStatus.AUTH_FAILED)
        # one ahead of it is still read
        header = route(0, HOME, kind=2, nxt=60)
        wire = options(CHANGING, nxt=43) + header + changing
        seen = options(CHANGING[:2] + bytes(2), nxt=43) + header
        self.check(self.sealed(wire, seen + changing, nxt=60), AHStatus.AUTH_FAILED, AHStatus.VERIFIED)
        self.check(self.sealed(wire, seen + zeroed, nxt=60), AHStatus.VERIFIED, AHStatus.AUTH_FAILED)

    def test_routing_headers_unset_refuses(self) -> None:
        """Type 3, two with segments left, and a malformed Type 2, each as captured."""
        from pcapkit.protocols.internet.ah.protocol import AHStatus

        for wire in (route(1, H1, kind=3), route(1, H1, nxt=43) + route(1, H2), route(2, H1, kind=2)):
            with self.subTest(wire=wire[:4].hex()):
                self.check(self.sealed(wire, wire, nxt=43), AHStatus.NO_IP_HEADER, AHStatus.VERIFIED)

    def test_the_octets_past_payload_length_are_covered(self) -> None:
        from pcapkit.protocols.internet.ah.protocol import AHStatus

        engine = self.sealed(b'', b'', nxt=51, trailer=TRAILER)
        rfc = self.sealed(b'', b'', nxt=51) + TRAILER
        self.check(engine, AHStatus.AUTH_FAILED, AHStatus.VERIFIED)
        self.check(rfc, AHStatus.VERIFIED, AHStatus.AUTH_FAILED)

    def test_still_refused(self) -> None:
        """Scapy dissects no AH after a Mobility or Shim6 header, verifies only the first
        AH, and pcapkit cannot read one that the Payload Length cuts."""
        from pcapkit.protocols.internet.ah.protocol import AHStatus

        rest = ah(bytes(12)) + BODY
        for packet in (ipv6(bytes([51, 1]) + bytes(14) + rest, nxt=135),
                       ipv6(bytes([51, 0, 0x80, 0, 0, 0, 0, 1]) + rest, nxt=140),
                       ipv6(rest, nxt=51, plen=20)):
            with self.subTest(nxt=packet[6]):
                self.check(packet, AHStatus.NO_IP_HEADER, AHStatus.NO_IP_HEADER)
        inner = ah(bytes(12))
        outer = seal(view6(48 + len(BODY), nxt=51), inner + BODY, nxt=51, **SEAL_SHA1)
        self.check(ipv6(outer + inner + BODY, nxt=51), AHStatus.NO_IP_HEADER, AHStatus.NO_IP_HEADER, index=1)


def scapy_seal(packet: bytes, at: int, *, high: bytes = b'') -> bytes:
    """``packet``, its 12-octet ICV at ``at`` zero, with the HMAC-SHA1-96 ICV Scapy's
    ``AuthAlgo.verify`` computes over ``zero_mutable_fields(pkt, sending=False)``."""
    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        from scapy.layers.inet import IP
        from scapy.layers.inet6 import IPv6
        from scapy.layers.ipsec import zero_mutable_fields

    klass = IP if packet[0] >> 4 == 4 else IPv6
    view = bytes(zero_mutable_fields(klass(packet), sending=False))
    icv = hmac.new(SHA1_KEY, view + high, 'sha1').digest()[:12]
    return packet[:at] + icv + packet[at + 12:]


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class ScapyTests(unittest.TestCase):
    """Scapy's ``SecurityAssociation`` and pcapkit under ``scapy`` agree."""

    def cases(self) -> 'list[tuple[str, bytes, int]]':
        """Each departure's name, its packet with a zero ICV, and the ICV's offset."""
        rest = ah(bytes(12)) + BODY
        lsr = b'\x83\x0b\x04' + v4('198.51.100.7') + DST4 + b'\x00'
        after = b'\x00\x07\x07\x04' + v4('10.0.0.1')
        destination = options(CHANGING)
        routed = [(f'IPv6 Routing Type {kind} ahead of Destination Options', ahead + destination, 43)
                  for kind, ahead in ((0, route(0, H1, H3, nxt=60)), (2, route(0, HOME, kind=2, nxt=60)),
                                      (3, route(0, H1, kind=3, nxt=60)))]
        routed.append(('IPv6 Destination Options, Routing, Destination Options',
                       options(CHANGING, nxt=43) + route(0, HOME, kind=2, nxt=60) + destination, 60))
        return [
            ('IPv4 source route', ipv4(rest, options=lsr, dst=HOP4), 20 + len(lsr) + 12),
            ('IPv4 past End of Option List', ipv4(rest, options=after), 20 + len(after) + 12),
            ('IPv4 by number', ipv4(rest, options=b'\x14\x04\x12\x34'), 36),
            ('IPv4 fragment', ipv4(rest, frag=0x2000), 32),
            ('IPv4 trailer', ipv4(rest) + TRAILER, 32),
            ('IPv6 Routing header', ipv6(route(2, H1, H3, DST6) + rest, nxt=43, dst=H2), 40 + 56 + 12),
            ('IPv6 Home Address', ipv6(HAO + rest, nxt=60, src=CARE_OF), 40 + 24 + 12),
            ('IPv6 RPL Option', ipv6(options(bytes([0x63, 4, 0, 5, 0, 7])) + rest, nxt=0), 40 + 8 + 12),
            ('IPv6 Fragment header', ipv6(ATOMIC + destination + rest, nxt=44), 40 + 16 + 12),
            ('IPv6 SRH', ipv6(bytes([60, 2, 4, 0, 0, 0, 0, 0]) + DST6 + destination + rest, nxt=43),
             40 + 32 + 12),
            ('IPv6 trailer', ipv6(rest, nxt=51) + TRAILER, 52),
            *((name, ipv6(ahead + rest, nxt=nxt), 40 + len(ahead) + 12) for name, ahead, nxt in routed),
        ]

    def verify(self, packet: bytes, **kwargs: 'Any') -> None:
        """Scapy's own SA accepts ``packet``."""
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            from scapy.layers.inet import IP
            from scapy.layers.inet6 import IPv6
            from scapy.layers.ipsec import AH as ScapyAH
            from scapy.layers.ipsec import SecurityAssociation

        sa = SecurityAssociation(ScapyAH, spi=SPI, auth_algo='HMAC-SHA1-96', auth_key=SHA1_KEY, **kwargs)
        sa.decrypt((IP if packet[0] >> 4 == 4 else IPv6)(packet))

    def test_pcapkit_verifies_scapys_packets(self) -> None:
        from pcapkit.protocols.internet.ah.protocol import AHStatus
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for name, packet, at in self.cases():
            sealed = scapy_seal(packet, at)
            with self.subTest(name=name):
                self.verify(sealed)
                found = statuses(IPv4 if packet[0] >> 4 == 4 else IPv6, sealed, association(**SHA1))
                self.assertIs(found['scapy'], AHStatus.VERIFIED)
                self.assertIsNot(found[None], AHStatus.VERIFIED)

    def test_extended_sequence_numbers(self) -> None:
        from pcapkit.protocols.internet.ah.protocol import AHStatus
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        high = struct.pack('!L', 0x2965)
        sealed = scapy_seal(ipv4(ah(bytes(12)) + BODY), 32, high=high)
        self.verify(sealed, esn_en=True, esn=0x2965)
        found = statuses(IPv4, sealed, association(esn=True, seqh=0x2965, **SHA1))
        self.assertEqual(found, expect(AHStatus.AUTH_FAILED, AHStatus.VERIFIED))


if __name__ == '__main__':
    unittest.main()
