# -*- coding: utf-8 -*-
"""A cut ICMP error message rebuilds from its unused octets. C.f. #2819.

The unused octets of an ICMP Destination Unreachable, Time Exceeded or Parameter
Problem message, and of an ICMPv6 Destination Unreachable or Time Exceeded message
(RFC 4884, sections 4.1 to 4.5), are padding fields, which
keep only the octets a capture cut left. The maker refused that short value, so ``from_data(info)``
raised where the parse had succeeded. It zero-fills the octets the cut left out through
``Protocol._fill_short_read``, and the rebuild is cut back to the octets captured.

Each message is built here against the RFC layouts, with the other error messages of
each protocol beside it, and cut at every octet of the four after its header behind an
IP header declaring the whole message; this module is unit-tier and reads no capture.

"""

import io
import unittest
import warnings

#: Test tier (#1958): hand-picked round-trip cases, not a sweep.
__tier__ = 'ALL'

#: The quoted invoking packet.
QUOTED = b'invoking-packet'

#: ICMPv6 error messages: type, code, checksum, the four octets after them, and the
#: quoted packet; in Destination Unreachable and Time Exceeded, the length attribute,
#: zero with no extension structure, and three unused octets. The unused octets are
#: not zero, so a rebuild that zero-filled an octet the capture kept would differ.
ICMPV6 = {
    'destination-unreachable': bytes.fromhex('0103' 'abcd' '00' 'a2a3a4') + QUOTED,
    'packet-too-big':          bytes.fromhex('0200' 'abcd' '000005dc') + QUOTED,
    'time-exceeded':           bytes.fromhex('0301' 'abcd' '00' 'a2a3a4') + QUOTED,
    'parameter-problem':       bytes.fromhex('0401' 'abcd' '00000028') + QUOTED,
}

#: ICMP error messages: an unused octet, or Parameter Problem's pointer, then the
#: length attribute, zero with no extension structure, and two unused octets.
ICMPV4 = {
    'destination-unreachable': bytes.fromhex('0301' 'abcd' 'a1' '00' 'a3a4') + QUOTED,
    'time-exceeded':           bytes.fromhex('0b01' 'abcd' 'a1' '00' 'a3a4') + QUOTED,
    'parameter-problem':       bytes.fromhex('0c02' 'abcd' '05' '00' 'a3a4') + QUOTED,
}

#: The fields each message holds after its header, as RFC 4443 and RFC 4884 lay them out.
FIELDS = {
    ('ICMPv6', 'destination-unreachable'): {'datagram_length': 0, 'unused': b'\xa2\xa3\xa4'},
    ('ICMPv6', 'packet-too-big'): {'mtu': 1500},
    ('ICMPv6', 'time-exceeded'): {'datagram_length': 0, 'unused': b'\xa2\xa3\xa4'},
    ('ICMPv6', 'parameter-problem'): {'pointer': 40},
    ('ICMPv4', 'destination-unreachable'): {'unused': b'\xa1', 'datagram_length': 0, 'unused_2': b'\xa3\xa4'},
    ('ICMPv4', 'time-exceeded'): {'unused': b'\xa1', 'datagram_length': 0, 'unused_2': b'\xa3\xa4'},
    ('ICMPv4', 'parameter-problem'): {'pointer': 5, 'datagram_length': 0, 'unused': b'\xa3\xa4'},
}


def ipv6(payload: bytes, length: int) -> bytes:
    """An IPv6 header carrying ICMPv6 and declaring ``length`` payload octets, then ``payload``."""
    return (bytes.fromhex('60000000') + length.to_bytes(2, 'big') + bytes([58, 64])
            + bytes(15) + b'\x01' + bytes(15) + b'\x02' + payload)


def ipv4(payload: bytes, length: int) -> bytes:
    """An IPv4 header carrying ICMP and declaring ``length`` payload octets, then ``payload``."""
    return (bytes.fromhex('4500') + (20 + length).to_bytes(2, 'big')
            + bytes.fromhex('0000' '4000' '40' '01' '0000' '0a000001' '0a000002') + payload)


class CutUnusedOctetsTests(unittest.TestCase):
    """Each error message cut after its header rebuilds as captured."""

    def setUp(self) -> None:
        # a cut message warns that its length runs past the data, which is the point
        catcher = warnings.catch_warnings()
        catcher.__enter__()  # pylint: disable=unnecessary-dunder-call
        self.addCleanup(catcher.__exit__, None, None, None)
        warnings.simplefilter('ignore')

    def messages(self) -> 'list[tuple[str, str, bytes, type, type, object]]':
        """Each message: alias, name, octets, class, the IP class and the wrapper giving its octets."""
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        return [*(('ICMPv6', name, packet, ICMPv6, IPv6, ipv6) for name, packet in ICMPV6.items()),
                *(('ICMPv4', name, packet, ICMPv4, IPv4, ipv4) for name, packet in ICMPV4.items())]

    def parse(self, ip: type, wrap: object, part: bytes, length: int) -> object:
        """The ICMP layer of ``part`` behind an IP header declaring ``length`` octets."""
        frame = wrap(part, length)  # type: ignore[operator]
        return ip(io.BytesIO(frame), len(frame)).payload  # type: ignore[call-arg]

    def test_fields_sit_where_the_rfcs_put_them(self) -> None:
        for alias, name, packet, cls, ip, wrap in self.messages():
            with self.subTest(protocol=alias, message=name):
                layer = self.parse(ip, wrap, packet, len(packet))
                self.assertIsInstance(layer, cls)
                for key, value in FIELDS[alias, name].items():
                    self.assertEqual(layer.info[key], value)  # type: ignore[attr-defined]
                self.assertEqual(layer.info.data, QUOTED)  # type: ignore[attr-defined]

    def test_cuts_rebuild_as_captured(self) -> None:
        # the issue's cuts: inside the four octets after the header, and at their end
        for alias, name, packet, cls, ip, wrap in self.messages():
            for cut in range(4, 9):
                part = packet[:cut]
                with self.subTest(protocol=alias, message=name, cut=cut):
                    layer = self.parse(ip, wrap, part, len(packet))
                    self.assertIsInstance(layer, cls)
                    self.assertEqual(layer.info.get('__short_read__'), ('data', cut - 4))  # type: ignore[attr-defined]
                    for path, data in (('model', layer.info), ('dict', layer.info.to_dict())):  # type: ignore[attr-defined]
                        with self.subTest(path=path):
                            rebuilt = cls.from_data(data)  # type: ignore[attr-defined]
                            self.assertEqual(rebuilt.data.hex(), part.hex())
                            self.assertEqual(rebuilt.info, layer.info)  # type: ignore[attr-defined]

    def test_unused_octets_the_cut_did_not_leave_are_refused(self) -> None:
        # A model whose unused octets are not those its cut left is checked as a
        # caller's value is: one cut past them, one cut inside them with another
        # width, and one parsed whole.
        from pcapkit.utilities.exceptions import ProtocolError

        for alias, name, packet, cls, ip, wrap in self.messages():
            for key, octets in FIELDS[alias, name].items():
                if not isinstance(octets, bytes):
                    continue
                size, start, kept = len(octets), packet.index(octets), len(octets) // 2
                unit = 'octet' if size == 1 else 'octets'
                # every width but the field's own and, inside it, the one the cut left
                for cut, widths in ((len(packet) - 1, {size}), (start + kept, {size, kept}), (len(packet), {size})):
                    for width in sorted({0, 1, size + 1} - widths):
                        value = b'\xa1' * width
                        with self.subTest(protocol=alias, message=name, field=key, cut=cut, width=width):
                            layer = self.parse(ip, wrap, packet[:cut], len(packet))
                            layer.info.__update__({key: value})  # type: ignore[attr-defined]
                            with self.assertRaises(ProtocolError) as caught:
                                cls.from_data(layer.info)  # type: ignore[attr-defined]
                            self.assertEqual(str(caught.exception),
                                             f'{alias}: invalid unused {unit}: must be {size} {unit}, not {value!r}')


if __name__ == '__main__':
    unittest.main()
