# -*- coding: utf-8 -*-
"""GitHub issue #3828: a HIP header refused raises its ``ProtocolError`` alone.

A parameter the list keeps with a warning, in a header then refused, warned before the
refusal, which is its own signal (#2588, #3234). The header now holds the warnings of its
parameters until it is kept, as an option list holds an option's (#3791): a header refused
takes them with it, and one kept reports them as before. Behind IPv4 the trial parse
already dropped them with a header it replaces.

Every case builds its own octets, so this belongs to the unit tier.

"""
from __future__ import annotations

import struct
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import VALUES, mimic

if TYPE_CHECKING:
    from typing import Optional

#: Test tier (#1958): exercises the warning machinery, which free-threaded builds make
#: context-aware.
__tier__ = 'ALL'


def param(code: int, contents: bytes, length: 'Optional[int]' = None) -> bytes:
    """A HIP parameter of ``code``, padded to eight octets (RFC 7401, section 5.2.1)."""
    octets = struct.pack('!HH', code, len(contents) if length is None else length) + contents
    return octets + bytes(-len(octets) % 8)


def hip(*params: bytes) -> bytes:
    """A HIPv2 I1 packet carrying ``params``, its checksum zero (RFC 7401, section 5.1)."""
    body = b''.join(params)
    return bytes([59, 4 + len(body) // 8, 0x01, 0x21]) + bytes(36) + body


def ipv4(payload: bytes) -> bytes:
    """An IPv4 header carrying ``payload`` as HIP."""
    return (bytes([0x45, 0]) + struct.pack('>H', 20 + len(payload)) + bytes(4) + bytes([64, 139]) + bytes(2)
            + bytes.fromhex('0a000001' '0a000002') + payload)


#: Headers refused after a parameter kept with a warning, by name: the octets and the refusal.
REFUSED = {
    # HIPv1's R1_Counter code in a HIPv2 header, its Length short of its fields.
    'R1_Counter in HIPv2': (hip(bytes.fromhex('0080' '0000' '00000000')),
                            'HIPv2: [ParamNo 128] invalid parameter'),
    # A DIFFIE_HELLMAN whose Length is short of its Public Value, then an R1_COUNTER past the area.
    'DIFFIE_HELLMAN, then a Length past the area': (
        hip(param(513, bytes.fromhex('01' '0010' 'aabbcc')), param(129, bytes(12), length=20)[:16]),
        'Field param has an option whose Length runs past its area: <Parameter.R1_COUNTER: 129> '
        'at offset 16 of 32 declares 24 octet(s), with 16 left'),
}

#: A header kept, its R1_COUNTER's Length short of its fields, and what it warns.
KEPT = hip(bytes.fromhex('0081' '0004' '00000000' '0000000000000001'))
DISAGREES = ('Field param has an option whose Length disagrees with its fields: <Parameter.R1_COUNTER: 129> '
             'at offset 0 of 16 declares 8 octet(s), fewer than its fields take')


def parse(octets: bytes, action: str = 'always') -> 'tuple[Optional[str], list[str]]':
    """Parse ``octets`` on its own as HIP, with its refusal and the messages it warns."""
    from pcapkit.protocols.internet.hip.protocol import HIP
    from pcapkit.utilities.exceptions import ProtocolError

    error = None
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter(action)
        try:
            HIP(octets)
        except ProtocolError as exc:
            error = str(exc)
    return error, [str(item.message) for item in caught]


class RefusalTests(unittest.TestCase):
    """Each header on its own, and behind IPv4."""

    def test_only_a_refused_header_is_quiet(self) -> None:
        from pcapkit.protocols.internet.hip.protocol import HIP
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.misc.raw.protocol import Raw

        for value in VALUES:
            for label, (octets, refusal) in REFUSED.items():
                with self.subTest(header=label, mimic=value), mimic(value):
                    self.assertEqual(parse(octets), (refusal, []))

        # Behind IPv4 a header refused is ``Raw``, and one kept reports what it warns there too.
        frames = [(label, octets, Raw, []) for label, (octets, _) in REFUSED.items()]
        frames.append(('kept', KEPT, HIP, [DISAGREES]))
        with mimic(None):
            self.assertEqual(parse(KEPT), (None, [DISAGREES]))
            for label, octets, layer, messages in frames:
                with self.subTest(header=label, behind='IPv4'):
                    with warnings.catch_warnings(record=True) as caught:
                        warnings.simplefilter('always')
                        payload = IPv4(ipv4(octets)).payload
                    self.assertIs(type(payload), layer)
                    self.assertEqual([str(item.message) for item in caught], messages)

    def test_an_error_filter_raises_the_refusal(self) -> None:
        with mimic(None):
            for label, (octets, refusal) in REFUSED.items():
                with self.subTest(header=label):
                    self.assertEqual(parse(octets, 'error'), (refusal, []))


if __name__ == '__main__':
    unittest.main()
