# -*- coding: utf-8 -*-
"""End-to-end reassembly of TCP payloads and IP fragments.

Translates :file:`examples/legacy_smoke/test_reassembly.py` (TCP payloads out of
:file:`test.pcap`), :file:`test_analyse.py` (the application layer found in a
reassembled datagram, out of :file:`http6.cap`), :file:`test_ip_reasm.py` and
:file:`test_ipv6_reasm.py` (IPv4 and IPv6 datagrams). Those scripts printed
their datagrams; these assert on them.

The captures are built for this. ``test.pcap`` spreads the IPv4 response body
over four segments delivered out of order with one of them retransmitted, and
the IPv6 request body over three segments delivered in order, so a reassembled
payload that matches its own ``Content-Length`` is evidence that the ordering
and the duplicate were both handled. See the module docstring of
:file:`examples/generators/legacy.py`.

"""
from __future__ import annotations

import unittest

from tests._support import sample_path
from tests.integration._helpers import HAS_RUNTIME, EndToEndTestCase


def by_direction(datagrams: 'tuple') -> 'dict[tuple[str, int, str, int], object]':
    """Key TCP datagrams by their connection and direction.

    The submission order of the datagram tuple is an implementation detail of
    when each direction sent its FIN or RST, so the tests below look each
    datagram up by its four-tuple instead of by position.

    """
    return {
        (str(datagram.id.src[0]), datagram.id.src[1],
         str(datagram.id.dst[0]), datagram.id.dst[1]): datagram
        for datagram in datagrams
    }


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class TCPReassemblyTests(EndToEndTestCase):
    """TCP payload reassembly over :file:`test.pcap`."""

    def reassemble(self) -> 'dict':
        extractor = self.extract(fin=sample_path('test.pcap'), store=False, reassembly=['tcp'])
        self.assertEqual(extractor.length, 34)
        return by_direction(extractor.reassembly.tcp)

    def test_every_direction_of_both_connections_yields_one_datagram(self) -> None:
        datagrams = self.reassemble()

        self.assertEqual(sorted(datagrams), sorted([
            ('10.20.30.131', 49812, '203.0.113.42', 80),
            ('203.0.113.42', 80, '10.20.30.131', 49812),
            ('2001:db8:2f10::131', 49814, '2001:db8:9c::7a', 80),
            ('2001:db8:9c::7a', 80, '2001:db8:2f10::131', 49814),
        ]))
        for key, datagram in datagrams.items():
            with self.subTest(direction=key):
                self.assertTrue(datagram.completed)
                self.assertIsInstance(datagram.payload, bytes)

    def test_out_of_order_and_retransmitted_segments_reassemble_in_order(self) -> None:
        datagram = self.reassemble()[('203.0.113.42', 80, '10.20.30.131', 49812)]

        # The four body segments arrive 3, 1, 4, 2 with the third retransmitted;
        # frames 7 and 8 carry the header and the first body segment.
        self.assertEqual(datagram.index, (7, 8, 10, 12, 14, 16, 18))

        header, separator, body = datagram.payload.partition(b'\r\n\r\n')
        self.assertEqual(separator, b'\r\n\r\n')
        self.assertTrue(header.startswith(b'HTTP/1.1 200 OK\r\n'))
        self.assertIn(b'Content-Length: 4400', header)
        # The retransmission is not counted twice and no segment is missing.
        self.assertEqual(len(body), 4400)
        self.assertEqual(len(datagram.payload), len(header) + 4 + 4400)
        self.assertTrue(body.startswith(b'<!DOCTYPE html>'))
        self.assertTrue(body.endswith(b'</html>\n'))

    def test_request_without_a_body_reassembles_from_its_two_frames(self) -> None:
        datagram = self.reassemble()[('10.20.30.131', 49812, '203.0.113.42', 80)]

        self.assertEqual(datagram.index, (5, 6))
        self.assertTrue(datagram.payload.startswith(b'GET /index.html HTTP/1.1\r\n'))
        self.assertTrue(datagram.payload.endswith(b'\r\n\r\n'))
        self.assertIn(b'Host: web.example.com\r\n', datagram.payload)

    def test_ipv6_connection_reassembles_a_three_segment_request_body(self) -> None:
        datagrams = self.reassemble()
        request = datagrams[('2001:db8:2f10::131', 49814, '2001:db8:9c::7a', 80)]
        response = datagrams[('2001:db8:9c::7a', 80, '2001:db8:2f10::131', 49814)]

        self.assertEqual(request.index, (24, 25, 27, 29))
        header, _, body = request.payload.partition(b'\r\n\r\n')
        self.assertTrue(header.startswith(b'POST /v1/telemetry HTTP/1.1\r\n'))
        self.assertIn(b'Content-Length: 3350', header)
        self.assertEqual(len(body), 3350)
        self.assertTrue(body.startswith(b'{"schema":"pcapkit.example/telemetry/1"'))

        # The client aborts this connection with an RST, which submits the
        # server's direction just as a FIN would.
        self.assertEqual(response.index, (30, 31, 33))
        self.assertTrue(response.payload.startswith(b'HTTP/1.1 204 No Content\r\n'))

    def test_reassembly_is_refused_when_it_was_not_requested(self) -> None:
        # The trap ``examples/legacy_smoke/test_analyse.py`` fell into: reading the
        # record of a reassembly it never asked for.
        from pcapkit.utilities.exceptions import UnsupportedCall

        extractor = self.extract(fin=sample_path('test.pcap'), store=False)

        with self.assertRaises(UnsupportedCall):
            extractor.reassembly  # pylint: disable=pointless-statement

    def test_datagrams_are_not_retained_when_storage_is_disabled(self) -> None:
        from pcapkit.foundation.options import ReassemblyOptions

        from pcapkit.utilities.exceptions import UnsupportedCall

        extractor = self.extract(fin=sample_path('test.pcap'), store=False,
                                 reassembly=ReassemblyOptions(protocols=['tcp'], store=False))

        with self.assertRaises(UnsupportedCall):
            extractor.reassembly.tcp  # pylint: disable=pointless-statement


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class ApplicationLayerAnalysisTests(EndToEndTestCase):
    """The application layer :mod:`pcapkit` finds in a reassembled datagram.

    :file:`http6.cap` is two HTTP/1.1 connections over IPv6 -- a page fetch
    whose response body spans three segments, and a conditional request answered
    ``304 Not Modified`` with no body -- so all four datagrams analyse as HTTP.

    """

    def analyse(self) -> 'dict':
        extractor = self.extract(fin=sample_path('http6.cap'), store=False, reassembly=['tcp'])
        self.assertEqual(extractor.length, 26)
        return by_direction(extractor.reassembly.tcp)

    def test_all_four_datagrams_analyse_as_http(self) -> None:
        import pcapkit

        datagrams = self.analyse()
        self.assertEqual(len(datagrams), 4)

        for key, datagram in datagrams.items():
            with self.subTest(direction=key):
                self.assertTrue(datagram.completed)
                self.assertIsNotNone(datagram.packet)
                self.assertIn(pcapkit.HTTP, datagram.packet)
                self.assertEqual(datagram.packet.alias, 'HTTP/1.1')

    def test_page_fetch_is_analysed_as_a_request_and_a_response(self) -> None:
        datagrams = self.analyse()
        request = datagrams[('2001:db8:2f10::131', 49820, '2001:db8:9c::50', 80)]
        response = datagrams[('2001:db8:9c::50', 80, '2001:db8:2f10::131', 49820)]

        self.assertEqual(request.index, (3, 4))
        self.assertEqual(request.packet.info.receipt.type.value, 'request')
        self.assertEqual(request.packet.info.receipt.method.value, 'GET')
        self.assertEqual(request.packet.info.receipt.uri, '/')
        self.assertEqual(request.packet.info.header['Host'], 'www6.example.com')
        self.assertIsNone(request.packet.info.body)

        self.assertEqual(response.index, (5, 6, 8, 10, 12))
        self.assertEqual(response.packet.info.receipt.type.value, 'response')
        self.assertEqual(int(response.packet.info.receipt.status), 200)
        self.assertEqual(response.packet.info.receipt.message, 'OK')
        content_length = int(response.packet.info.header['Content-Length'])
        self.assertEqual(len(response.packet.info.body), content_length)

    def test_conditional_request_is_analysed_as_a_bodyless_304(self) -> None:
        datagrams = self.analyse()
        request = datagrams[('2001:db8:2f10::131', 49822, '2001:db8:9c::50', 80)]
        response = datagrams[('2001:db8:9c::50', 80, '2001:db8:2f10::131', 49822)]

        self.assertEqual(request.packet.info.receipt.uri, '/assets/site.css')
        self.assertIn('If-None-Match', request.packet.info.header)

        self.assertEqual(int(response.packet.info.receipt.status), 304)
        self.assertEqual(response.packet.info.receipt.message, 'Not Modified')
        self.assertNotIn('Content-Length', response.packet.info.header)
        self.assertIsNone(response.packet.info.body)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class IPv4ReassemblyTests(EndToEndTestCase):
    """IPv4 datagram reassembly over :file:`ipv4.pcap`.

    The fixture is a multicast stream captured on the sending host, so none of
    its four datagrams is fragmented, and IPv4 reassembly, which reports fragmented
    datagrams only, submits none of them (#2961). :class:`IPv4FragmentReassemblyTests`
    below reassembles fragments, over :file:`ipv4-frag.pcap`.

    """

    def test_no_unfragmented_datagram_is_submitted(self) -> None:
        extractor = self.extract(fin=sample_path('ipv4.pcap'), store=True, reassembly=['ipv4'])

        self.assertEqual(extractor.length, 4)
        self.assertEqual(list(extractor.reassembly.ipv4), [])
        for frame in extractor.frame:
            info = frame['IPv4'].info
            self.assertEqual((info.offset, info.flags.mf), (0, False))


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class IPv4FragmentReassemblyTests(EndToEndTestCase):
    """IPv4 fragment reassembly over :file:`ipv4-frag.pcap`.

    Frames 2 to 4 are one 3208 octet UDP datagram fragmented into 1480/248/1480
    octets at offsets 0, 2960 and 1480, with DF clear, and frames 6 and 7 one
    2008 octet UDP datagram fragmented into 1480/528 octets, both with DF set.
    Frames 1 and 5 are whole datagrams, with DF set and clear. Every engine is
    held to the same result in
    :file:`tests/integration/test_reassembly_engine_parity.py`.

    """

    def reassemble(self) -> 'tuple':
        extractor = self.extract(fin=sample_path('ipv4-frag.pcap'), store=True, reassembly=['ipv4'])
        self.assertEqual(extractor.length, 7)
        return extractor.frame, extractor.reassembly.ipv4

    def test_only_fragments_are_submitted_whatever_their_df_flag(self) -> None:
        frames, datagrams = self.reassemble()

        # a fragment is reassembled whatever its DF flag, as Wireshark does (#2961, #3216)
        self.assertEqual([datagram.index for datagram in datagrams], [(2, 3, 4), (6, 7)])
        self.assertEqual([frames[number - 1]['IPv4'].info.flags.df for number in (1, 5, 6, 7)],
                         [True, False, True, True])
        self.assertEqual([datagram.id.id for datagram in datagrams], [0x5a01, 0x5a03])
        for datagram in datagrams:
            with self.subTest(index=datagram.index):
                self.assertTrue(datagram.completed)
                self.assertEqual((str(datagram.id.src), str(datagram.id.dst), int(datagram.id.proto)),
                                 ('192.168.88.20', '192.168.88.31', 17))

    def test_the_fragments_reassemble_in_offset_order(self) -> None:
        frames, datagrams = self.reassemble()

        for datagram, numbers, length in zip(datagrams, ((2, 4, 3), (6, 7)), (3208, 2008)):
            with self.subTest(index=datagram.index):
                fragments = [bytes(frames[number - 1]['IPv4'].packet.payload) for number in numbers]
                self.assertEqual(len(datagram.payload), length)
                self.assertEqual(bytes(datagram.payload), b''.join(fragments))
                # the datagram's header is its first fragment's (RFC 791, section 3.2)
                self.assertEqual(bytes(datagram.header), bytes(frames[numbers[0] - 1]['IPv4'].packet.header))

    def test_each_datagram_analyses_as_the_udp_datagram_it_carries(self) -> None:
        _, datagrams = self.reassemble()

        for datagram, length in zip(datagrams, (3208, 2008)):
            with self.subTest(index=datagram.index):
                udp = datagram.packet.info
                # the UDP length counts the whole datagram, not its first fragment (RFC 768)
                self.assertEqual((int(udp.srcport), int(udp.dstport), udp.len), (40812, 5001, length))


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class IPv6FragmentReassemblyTests(EndToEndTestCase):
    """IPv6 fragment reassembly over :file:`ipv6.pcap`.

    Frames 13 to 16 are one 4778 octet UDP datagram fragmented into
    1448/1448/1448/434 octets. Asserted here are which frames were collected and
    that the datagram is reported complete; its *contents* are asserted in
    :class:`IPv6FragmentPayloadTests` below.

    """

    def reassemble(self) -> 'tuple':
        extractor = self.extract(fin=sample_path('ipv6.pcap'), store=False, reassembly=['ipv6'])
        self.assertEqual(extractor.length, 16)
        return extractor.reassembly.ipv6

    def test_only_the_fragmented_datagram_is_submitted(self) -> None:
        datagrams = self.reassemble()

        # Twelve of the sixteen frames are neighbour discovery and ICMPv6
        # echoes, which carry no fragment header and are dismissed.
        self.assertEqual(len(datagrams), 1)
        self.assertEqual(datagrams[0].index, (13, 14, 15, 16))

    def test_the_datagram_is_reported_complete(self) -> None:
        datagram = self.reassemble()[0]

        self.assertTrue(datagram.completed)
        self.assertIsInstance(datagram.payload, bytes)
        self.assertEqual(str(datagram.id.src), 'fe80::a423:b61d:7c92:70c6')
        self.assertEqual(str(datagram.id.dst), 'fe80::821f:12ff:fec9:d13d')
        self.assertEqual(int(datagram.id.proto), 17)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class IPv6FragmentPayloadTests(EndToEndTestCase):
    """What the reassembled IPv6 datagram contains.

    Kept apart from :class:`IPv6FragmentReassemblyTests` because these are the
    assertions on the datagram's octets, which are what the two defects recorded
    below get wrong while the frame collection and the ``completed`` flag stay
    right.

    """

    def test_the_four_fragments_reassemble_into_the_whole_datagram(self) -> None:
        """The reassembled payload is the four fragments, in order.

        This guards against two defects, which is why it asserts the exact
        octet count rather than only that the payload is non-empty.

        The first is the fragment offset scaling. With
        ``pcapkit/protocols/internet/ipv6_frag/protocol.py`` passing the IPv6 fragment
        offset through unscaled where the IPv4 path scales it into octets, and
        ``pcapkit/toolkit/pcap.py`` handing it to the reassembly machinery as
        ``fo``, which is an octet offset, the four fragments land at octets 0,
        181, 362 and 543 instead of 0, 1448, 2896 and 4344, overwrite one
        another, and the datagram comes out 977 octets long -- ``543 + 434`` --
        while still reporting ``completed=True``. That is what the assertion on
        ``len(datagram.payload)`` pins.

        The second is the buffer identifier. With ``pcapkit/toolkit/pcap.py``
        keying the reassembly buffer on the IPv6 header's flow label rather than
        on the fragment header's identification, ``datagram.id.id`` comes out 0
        where this fixture's identification is 110308. One fragmented datagram cannot
        show the merging that the wrong key causes, but it does show the wrong
        value, so the identification is asserted here.

        """
        extractor = self.extract(fin=sample_path('ipv6.pcap'), store=True, reassembly=['ipv6'])
        datagram = extractor.reassembly.ipv6[0]

        fragments = [
            bytes(extractor.frame[number - 1]['IPv6'].info.fragment.payload)
            for number in (13, 14, 15, 16)
        ]
        self.assertEqual([len(fragment) for fragment in fragments], [1448, 1448, 1448, 434])
        self.assertEqual(len(datagram.payload), 4778)
        self.assertEqual(bytes(datagram.payload), b''.join(fragments))
        # the fragment header's identification, not the flow label, which is 0
        self.assertEqual(datagram.id.id, 110308)


if __name__ == '__main__':
    unittest.main()
