# -*- coding: utf-8 -*-
"""An IPv6 frame whose ND option the capture cuts after its Type octet rebuilds byte-exactly.

GitHub issue #3496, after #2880, #2934 and #3450. A frame rebuilt from its data rebuilds the
ICMPv6 message it carries from the header it made, in which an option the capture cut before its
Length is ``_make_opt_none``'s, of a Length of zero, with no record of the cut. ``_read_nd_options``
reads it undecoded, as it reads the cut option a parse hands it, rather than by its Type's reader,
which read fields the undecoded schema lacks, or refused a DNSSL option's (Type 31) Length of zero.
So the frame rebuilds the octets captured, from its data and from a dict, and reads as its parse
did, under each value of ``PCAPKIT_MIMIC``: an option of each Type decoded, after each Neighbor
Discovery message of RFC 4861 section 4 and RFC 3122 section 2, and every Type octet in the
issue's Router Advertisement. Every octet string is built here.

"""
from __future__ import annotations

import io
import unittest
from typing import TYPE_CHECKING

from tests._support import reimport_once_per_class
from tests.protocols._rebuild import reported
from tests.protocols.internet.test_icmpv6_nd_2934_unit import DESTINATION, TARGET, ipv6
from tests.protocols.internet.test_icmpv6_scapy_address_lists_3407_unit import mimic

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a sweep of every Type octet under each value of one process variable,
#: interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Every value of ``PCAPKIT_MIMIC``, unset first.
VALUES = (None, 'wireshark', 'dpkt', 'scapy')

#: The issue's frame: a Router Advertisement, then an MTU option (Type 5) cut after its Type
#: octet, behind an IPv6 header declaring the whole eight-octet option.
ISSUE = bytes.fromhex('6000000000183aff' + '00' * 15 + '01' + '00' * 15 + '02'
                      + '8600000040000000' + '0000000000000000' + '05')

#: Each Neighbor Discovery message ahead of its options, and the data model it reads into: Router
#: Solicitation and Advertisement, Neighbor Solicitation and Advertisement and Redirect (RFC 4861
#: sections 4.1 to 4.5), and Inverse Neighbor Discovery Solicitation and Advertisement (RFC 3122
#: section 2).
HEADS = {
    'RouterSolicitation': bytes.fromhex('8500' 'abcd' '00000000'),
    'RouterAdvertisement': bytes.fromhex('8600' 'abcd' '40' '88' '0708' '00007530' '000003e8'),
    'NeighborSolicitation': bytes.fromhex('8700' 'abcd' '00000000') + TARGET,
    'NeighborAdvertisement': bytes.fromhex('8800' 'abcd' '20000000') + TARGET,
    'Redirect': bytes.fromhex('8900' 'abcd' '00000000') + TARGET + DESTINATION,
    'InverseNeighborDiscovery': bytes.fromhex('8d00' 'abcd' '00000000'),
}

#: An Inverse Neighbor Discovery Advertisement (RFC 3122 section 2.2), which reads as the
#: Solicitation's data model too.
ADVERTISEMENT = bytes.fromhex('8e00' 'abcd' '00000000')

#: The octets the IPv6 header declares past each message's fixed fields: a Prefix Information
#: option's 32 (RFC 4861 section 4.6.2), the most any option's fixed fields take, so the cut
#: option of any Type reads as cut rather than as running past its area.
ROOM = 32


class CutTypeRebuildTests(unittest.TestCase):
    """A frame whose ND option the capture cuts after its Type octet rebuilds as captured."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def rebuilds(self, frame: bytes) -> 'Any':
        """``frame`` parsed silently, then rebuilt as captured, silently, from its data and from a dict."""
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        with reported() as messages:
            parsed = IPv6(io.BytesIO(frame), len(frame))
        self.assertEqual(messages, [])
        for data in (parsed.info, parsed.info.to_dict()):
            with reported() as messages:
                again = IPv6.from_data(data)
            self.assertEqual(messages, [])
            self.assertEqual(again.data.hex(), frame.hex())
            self.assertEqual(again.info, parsed.info)
        return parsed

    def assert_cut_undecoded(self, parsed: 'Any', model: str, kind: int) -> None:
        """``parsed`` carries ICMPv6 of ``model``, holding the one option, of Type ``kind``, read undecoded."""
        from pcapkit.protocols.internet.icmpv6.data import UnknownOption
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        layer = parsed.payload
        self.assertIsInstance(layer, ICMPv6)
        self.assertEqual(type(layer.info).__name__, model)
        options = list(layer.info.options.items(multi=True))
        self.assertEqual([int(key) for key, _ in options], [kind])
        option = options[0][1]
        self.assertIs(type(option), UnknownOption)
        # RFC 4861 section 4.6: the Length the capture cut reads as zeros, so no octet past the Type
        self.assertEqual((int(option.type), option.length, option.data), (kind, 0, b''))

    def test_the_issue_frame(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                parsed = self.rebuilds(ISSUE)
                self.assert_cut_undecoded(parsed, 'RouterAdvertisement', 5)
                # as the message rebuilt on its own already did
                self.assertEqual(ICMPv6.from_data(parsed.payload.info).data.hex(), ISSUE[40:].hex())

    def test_each_decoded_type_after_each_message(self) -> None:
        """Each Type ``ICMPv6.__option__`` names a reader for, which the rebuild handed the cut option."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        kinds = sorted(int(kind) for kind in ICMPv6.__option__)
        heads = [*HEADS.items(), ('InverseNeighborDiscovery', ADVERTISEMENT)]
        for value in VALUES:
            with mimic(value):
                for model, head in heads:
                    for kind in kinds:
                        with self.subTest(mimic=value, message=head[0], type=kind):
                            parsed = self.rebuilds(ipv6(head + bytes([kind]), len(head) + ROOM))
                            self.assert_cut_undecoded(parsed, model, kind)

    def test_every_type_in_the_issue_frame(self) -> None:
        """The issue's sweep, of every Type octet: the IPv6 header declares the option's eight octets alone.

        An option whose fixed fields outrun them, as Prefix Information's and PREF64's do, runs
        past its area, and the message is kept as Raw, but where ``scapy`` reads the octets
        captured as the whole message (#3450). The frame rebuilds as captured either way.

        """
        for value in VALUES:
            with mimic(value):
                for kind in range(256):
                    with self.subTest(mimic=value, type=kind):
                        self.rebuilds(ISSUE[:-1] + bytes([kind]))


if __name__ == '__main__':
    unittest.main()
