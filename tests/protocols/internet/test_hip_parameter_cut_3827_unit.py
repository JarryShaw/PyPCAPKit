# -*- coding: utf-8 -*-
"""GitHub issue #3827: parsed on its own, a HIP header cut inside its parameters reads short.

On its own the end of the data is a cut (#2880), at a parameter boundary as inside one:
the header reads short, records the cut and rebuilds as captured with the Header Length
it declared. The zeros a cut leaves are the short read's (#2727), a locator's Locator
Length among them, and a Length the cut leaves as zero sizes no field below zero.
Parameters declaring more than the Header Length are refused, as PPPoE's tags past its
Length are (#3800). Behind IPv6 the frame's lengths decide, so each cut stays ``Raw``. A
HIP_MAC is verified only where the data holds all of it, at the offset the Lengths before
it give.

Every case builds its own octets, so this belongs to the unit tier.

"""
from __future__ import annotations

import hmac
import ipaddress
import struct
import unittest
import warnings

#: The Initiator's and the Responder's HITs, and their integrity keys, as #2939's tests use.
HIT_I = ipaddress.IPv6Address('2001:21::1')
HIT_R = ipaddress.IPv6Address('2001:21::2')
KEY_GL, KEY_LG = bytes(range(32)), bytes(range(32, 64))

#: Packet types (RFC 7401 section 5.3).
R1, UPDATE = 2, 16
#: Parameter types (RFC 7401 section 5.2).
SEQ, HIP_MAC, ECHO_RESPONSE_UNSIGNED = 385, 61505, 63425


def param(code: int, contents: bytes, length: 'int | None' = None) -> bytes:
    """A HIP parameter of ``code``, padded to eight octets (RFC 7401, section 5.2.1)."""
    octets = struct.pack('!HH', code, len(contents) if length is None else length) + contents
    return octets + bytes(-len(octets) % 8)


def hip(ptype: int, *params: bytes) -> bytes:
    """A HIPv2 packet from HIT_R to HIT_I carrying ``params``, its Checksum zero (RFC 7401, section 5.1)."""
    body = b''.join(params)
    return bytes([59, 4 + len(body) // 8, ptype, 0x21]) + bytes(4) + HIT_R.packed + HIT_I.packed + body


def ipv6(payload: bytes, length: int) -> bytes:
    """An IPv6 header declaring ``length`` octets of HIP, then ``payload``."""
    return (bytes([0x60, 0, 0, 0]) + struct.pack('!HBB', length, 139, 64)
            + bytes(15) + b'\x01' + bytes(15) + b'\x02' + payload)


def mac(key: bytes, octets: bytes) -> bytes:
    """The HMAC over ``octets`` as RFC 7401 section 6.4.1 covers them, Header Length counting them."""
    scope = bytearray(octets)
    scope[1] = len(scope) // 8 - 1
    return hmac.new(key, bytes(scope), 'sha256').digest()


#: A locator of type 0, an IPv6 address, then one of type 1, an SPI and an IPv6 address
#: (RFC 8046, section 4): Traffic Type, Locator Type, Locator Length, flags, lifetime, locator.
LOCATORS = (bytes([0, 0, 4, 0]) + bytes(4) + bytes(range(16))
            + bytes([0, 1, 5, 1]) + bytes(4) + struct.pack('!I', 7) + bytes(range(16)))

#: One parameter of each kind whose fields its Length sizes, in ascending order of type.
PARAMS = (
    param(129, bytes(4) + bytes(range(1, 9))),                     # R1_COUNTER
    param(193, LOCATORS),                                          # LOCATOR_SET
    param(257, bytes([10, 37]) + b'\xab\xcd' + bytes(range(8))),   # PUZZLE
    param(321, bytes([10, 0]) + b'\xab\xcd' + bytes(range(16))),   # SOLUTION
    param(579, struct.pack('!H', 1)),                              # HIP_CIPHER, NULL-ENCRYPT
    param(641, bytes(4) + b'\xee' * 8),                            # ENCRYPTED
    param(768, bytes([1, 1, 1, 1]) + b'cert!'),                    # CERT
    param(832, bytes(2) + struct.pack('!H', 1) + b'msg'),          # NOTIFICATION
    param(930, bytes([1, 255, 1, 2])),                             # REG_INFO
    param(932, bytes([200, 1])),                                   # REG_REQUEST
    param(4095, bytes(2) + struct.pack('!H', 1)),                  # ESP_TRANSFORM
    param(4601, bytes(4) + bytes(range(16))),                      # ROUTE_DST
    param(61633, struct.pack('!H', 5) + b'sig!!!'),                # HIP_SIGNATURE_2
)
WHOLE = hip(R1, *PARAMS)

#: Where the LOCATOR_SET begins, and its first locator.
LOCATOR_SET = 40 + len(PARAMS[0])
LOCATOR = LOCATOR_SET + 4

#: Where the data ends, by name, as the octets of WHOLE kept.
CUTS = {
    'inside the fixed header': 20,
    'at a parameter boundary': LOCATOR_SET,
    'inside a Type': LOCATOR_SET + 1,
    'inside a Length': LOCATOR_SET + 3,
    "inside a locator's Locator Type": LOCATOR + 1,
    "inside a locator's Locator Length": LOCATOR + 2,
    "inside the second locator's Locator Length": LOCATOR + 26,
    'inside the last parameter': len(WHOLE) - 1,
}


class OnItsOwnTests(unittest.TestCase):
    """A header parsed on its own, the data ending inside its parameters."""

    def setUp(self) -> None:
        from pcapkit.protocols.internet.hip.protocol import HIP
        from pcapkit.utilities.exceptions import ProtocolError

        self.HIP, self.ProtocolError = HIP, ProtocolError

    def assertReadsShort(self, raw: bytes, length: int) -> None:
        """``raw`` reads short and quietly, declaring ``length`` octets, and rebuilds and packs as captured."""
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            layer = self.HIP(raw)
        self.assertEqual([str(item.message) for item in caught], [])
        self.assertEqual(layer.data, raw)
        self.assertIsNotNone(layer.info.get('__short_read__'))
        self.assertEqual(layer.info.length, length)
        again = self.HIP.from_data(layer.info)
        self.assertEqual(again.data, raw)
        self.assertEqual(again.info, layer.info)
        self.assertEqual(self.HIP.from_data(layer.info.to_dict()).data, raw)
        # The schema read packs back too, a locator the data ends inside the Locator Length of included.
        self.assertEqual(layer.schema.pack(), raw)

    def test_a_cut_reads_short_wherever_it_falls(self) -> None:
        # From the second octet, as a Header Length the cut leaves as zero is #2880's.
        for keep in range(2, len(WHOLE)):
            with self.subTest(keep=keep):
                self.assertReadsShort(WHOLE[:keep], len(WHOLE))

    def test_the_issue_reproductions(self) -> None:
        fixed = bytes([59, 6, 0x01, 0x21, 0, 0, 0, 0]) + bytes(range(32))  # 16 octets of parameters
        r1 = bytes.fromhex('0081000c' '00000000' '0000000000000001')        # R1_COUNTER
        self.assertEqual(self.HIP(fixed + r1).data, fixed + r1)
        # At the parameter boundary, inside R1_COUNTER, and inside a PUZZLE's Length.
        for raw in (fixed, fixed + r1[:8], fixed + bytes.fromhex('010100')):
            with self.subTest(raw=raw.hex()):
                self.assertReadsShort(raw, 56)

    def test_parameters_past_the_header_length_are_refused(self) -> None:
        fixed = bytes([59, 6, 0x01, 0x21, 0, 0, 0, 0]) + bytes(range(32))  # 16 octets of parameters
        # An R1_COUNTER whose Length fills them reads short; one running past them, or a
        # DIFFIE_HELLMAN that does, is refused quietly, each cut inside its fields.
        self.assertReadsShort(fixed + param(129, bytes(12))[:10], 56)
        for raw in (fixed + param(129, bytes(12), length=20)[:10],
                    fixed + bytes.fromhex('0201' '0064' '01' '0005' 'aabbcc')):
            with self.subTest(raw=raw.hex()):
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    with self.assertRaisesRegex(self.ProtocolError, r'^HIPv2: invalid format$'):
                        self.HIP(raw)
                self.assertEqual([str(item.message) for item in caught], [])

    def test_a_length_the_cut_leaves_as_zero_gives_no_hash_width(self) -> None:
        from pcapkit.const.hip.parameter import Parameter

        fixed = bytes([59, 6, 0x01, 0x21, 0, 0, 0, 0]) + bytes(range(32))  # 16 octets of parameters
        # The readers deriving a width from the Length: a PUZZLE's RHASH_len, and a SOLUTION's.
        for code in (Parameter.PUZZLE, Parameter.SOLUTION):
            for keep in (2, 3):  # the Type, then one octet of the Length
                raw = fixed + struct.pack('!HH', code, 12)[:keep]
                with self.subTest(code=code.name, keep=keep):
                    self.assertReadsShort(raw, 56)
                    self.assertEqual(self.HIP(raw).info.parameters[code].rhash_len, 0)

    def test_behind_ipv6_the_frame_decides(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.misc.raw.protocol import Raw

        for label, keep in CUTS.items():
            with self.subTest(cut=label):
                self.assertReadsShort(WHOLE[:keep], len(WHOLE))
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    self.assertIs(type(IPv6(ipv6(WHOLE[:keep], len(WHOLE))).payload), Raw)


class VerificationTests(unittest.TestCase):
    """A HIP_MAC the data ends inside, and one before the cut (RFC 7401, section 6.4.1)."""

    def test_only_a_hip_mac_the_data_holds_is_verified(self) -> None:
        from pcapkit.const.hip.parameter import Parameter
        from pcapkit.protocols.internet.hip.protocol import (HIP, HIPAssociation, HIPAuthStatus,
                                                             HIPContext)

        seq = struct.pack('!HHI', SEQ, 4, 7)
        octets = hip(UPDATE, seq, param(HIP_MAC, mac(KEY_GL, hip(UPDATE, seq))),
                     param(ECHO_RESPONSE_UNSIGNED, b'echo'))
        context = HIPContext(HIPAssociation(HIT_I, HIT_R, integrity_gl=KEY_GL, integrity_lg=KEY_LG))
        # Inside the HIP_MAC's Length, inside its HMAC, then inside the ECHO_RESPONSE_UNSIGNED after it.
        for keep, status in ((51, None), (70, None), (len(octets) - 2, HIPAuthStatus.VALID)):
            with self.subTest(keep=keep):
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    layer = HIP(octets[:keep], context=context)
                self.assertIs(layer.info.parameters[Parameter.HIP_MAC].get('hmac_status'), status)
                self.assertEqual([str(item.message) for item in caught], [])

    def test_a_hip_mac_after_a_length_past_its_fields_verifies(self) -> None:
        from pcapkit.const.hip.parameter import Parameter
        from pcapkit.protocols.internet.hip.protocol import (HIP, HIPAssociation, HIPAuthStatus,
                                                             HIPContext)

        # An R1_COUNTER whose Length declares 8 octets past its fields, which the list warns of.
        r1 = param(129, bytes(4) + bytes(range(1, 9)) + bytes(8), length=20)
        seq = struct.pack('!HHI', SEQ, 4, 7)
        octets = hip(UPDATE, r1, seq, param(HIP_MAC, mac(KEY_GL, hip(UPDATE, r1, seq))))
        context = HIPContext(HIPAssociation(HIT_I, HIT_R, integrity_gl=KEY_GL, integrity_lg=KEY_LG))
        # Whole, then cut anywhere inside the HIP_MAC past its Type.
        start = 40 + len(r1) + len(seq)
        for keep in (len(octets), *range(start + 2, len(octets))):
            with self.subTest(keep=keep):
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    layer = HIP(octets[:keep], context=context)
                status = HIPAuthStatus.VALID if keep == len(octets) else None
                self.assertIs(layer.info.parameters[Parameter.HIP_MAC].get('hmac_status'), status)
                self.assertEqual([str(item.message) for item in caught if 'HIP_MAC' in str(item.message)], [])


if __name__ == '__main__':
    unittest.main()
