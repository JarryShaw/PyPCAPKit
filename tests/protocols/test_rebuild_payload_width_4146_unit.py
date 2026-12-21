# -*- coding: utf-8 -*-
"""A payload a rebuild parses afresh records the width its parse read it at.

GitHub issue #4146: a layer whose payload's length the enclosing layer gives, as HIP's
and AH's is, rebuilt alone from its data model hands its payload the octets it holds.
The rebuild replayed the payload's cut (#4101) but not the width the parse read it at,
so a cut UDP datagram behind it recorded the captured length as its
``__short_width__`` where its parse recorded the length IPv4 declared. The replay now
carries that width with the cut (#2761, #3890).

Each layer below sits behind IPv4 and IPv6 and carries UDP or TCP, cut at every octet
inside its payload and read under every mimic. Every layer of the frame, rebuilt alone
from its data model, must hold the info its parse did. IPv4, IPv6 and UDP with no layer
between them are the controls.

The octets and captures are built here; this module is unit-tier and reads no capture file.

"""
from __future__ import annotations

import io
import struct
import unittest
import warnings
from typing import TYPE_CHECKING

from tests import _support
from tests.foundation import _roundtrip as wire

if TYPE_CHECKING:
    from typing import Any, Callable, Iterator

#: Test tier (#1958): a cut-and-mimic rebuild sweep, which only ``latest`` runs.
__tier__ = 'LATEST'

#: Two Host Identity Tags, as HIP's header carries them and a Type 2 Routing header's address.
HIT_A, HIT_B = bytes(range(16)), bytes(range(16, 32))

#: The layers between IP and the transport, by name: the protocol number IP carries
#: them under and their octets ahead of a payload whose protocol is the argument.
LAYERS = {
    'AH': (51, lambda nxt: bytes([nxt, 4, 0, 0]) + struct.pack('>II', 0x100, 1) + bytes(12)),
    'HIP': (139, lambda nxt: bytes([nxt, 4, 1, 0x21, 0, 0, 0, 0]) + HIT_A + HIT_B),
    'MH': (135, lambda nxt: bytes([nxt, 1, 0, 0, 0, 0, 0, 0, 1, 6, 0, 0, 0, 0, 0, 0])),
    'HOPOPT': (0, lambda nxt: bytes([nxt, 0, 1, 4, 0, 0, 0, 0])),
    'IPv6_Opts': (60, lambda nxt: bytes([nxt, 0, 1, 4, 0, 0, 0, 0])),
    'IPv6_Route': (43, lambda nxt: bytes([nxt, 2, 2, 1, 0, 0, 0, 0]) + HIT_A),
    'IPv6_Frag': (44, lambda nxt: bytes([nxt, 0, 0, 0]) + struct.pack('>I', 0x12345678)),
    'Shim6': (140, lambda nxt: bytes([nxt, 0, 0x80, 0, 0, 0, 0, 1])),
}  # type: dict[str, tuple[int, Callable[[int], bytes]]]

#: The transports each layer carries, with their protocol numbers.
SEGMENTS = {'UDP': (17, wire.udp(b'x' * 12)), 'TCP': (6, wire.tcp(b'y' * 12, seq=1))}


def pcap(packet: bytes, original: int) -> bytes:
    """A PCAP savefile of one Ethernet frame holding ``packet`` of ``original`` octets."""
    return (struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 0xFFFF, 1)
            + struct.pack('<IIII', 1, 0, len(packet), original) + packet)


def frames() -> 'Iterator[tuple[str, bytes, int]]':
    """Each frame below, by label, with the octets the payload of its layer spans."""
    for version in (4, 6):
        for transport, (nxt, segment) in SEGMENTS.items():
            packets = {name: (number, build(nxt) + segment) for name, (number, build) in LAYERS.items()}
            packets['no layer'] = (nxt, segment)
            for name, (number, body) in packets.items():
                packet = wire.ipv4(body, proto=number) if version == 4 else wire.ipv6(body, nxt=number)
                yield (f'{name} behind IPv{version} carrying {transport}',
                       wire.ethernet(packet, 0x0800 if version == 4 else 0x86DD), len(segment))


class TestRebuildPayloadWidth(unittest.TestCase):
    """A layer rebuilt alone holds the info its parse did, its cut payload's width too (#4146)."""

    def layers(self, whole: bytes, cut: int) -> 'Iterator[Any]':
        """Every layer past the link layer of ``whole`` captured short of ``cut`` octets."""
        import pcapkit

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            node = pcapkit.extract(fin=io.BytesIO(pcap(whole[:len(whole) - cut], len(whole)))).frame[0].payload
        while type(node.payload).__name__ != 'NoPayload':
            node = node.payload
            yield node

    def test_a_layer_rebuilt_alone_reads_its_cut_payload_at_its_parsed_width(self) -> None:
        for label, whole, span in frames():
            for cut in range(1, span + 1):
                for value in _support.VALUES:
                    with _support.mimic(value):
                        seen = []
                        for layer in self.layers(whole, cut):
                            seen.append(type(layer).__name__)
                            with self.subTest(frame=label, cut=cut, mimic=value, layer=seen[-1]), \
                                    warnings.catch_warnings():
                                warnings.simplefilter('ignore')
                                self.assertEqual(type(layer).from_data(layer.info).info, layer.info)
                    if label.endswith('IPv4 carrying UDP') and not label.startswith(('no layer', 'Shim6')):
                        # Behind IPv4 each layer is its own, as the defect needs (#4146).
                        with self.subTest(frame=label, cut=cut, mimic=value):
                            self.assertIn(label.split()[0], seen)


if __name__ == '__main__':
    unittest.main()
