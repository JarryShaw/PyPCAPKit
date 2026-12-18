# -*- coding: utf-8 -*-
"""ICMPv4 and ICMPv6 ``make()`` refuse a code their octet cannot carry. C.f. #3770.

Each wrote ``code`` modulo 256, so ``code=256`` built ``0x00`` and ``code=300`` built
``0x2c``, and the octets no longer read back as given (#2593). As for ``type`` (#2594,
#2617), a code past one octet, a negative one, a ``bool`` and a name are refused with
``ProtocolError`` before the body is built, for every registered type and an unassigned
one alike, while an ``int`` or a member of one octet builds and reads back.

Every case builds its own octets in memory and reads no capture. Classes are imported
inside each test.

"""
from __future__ import annotations

import io
import unittest
from typing import TYPE_CHECKING

from tests._support import collect_protocol_warnings
from tests.protocols._make_codes import RefusalChecks

if TYPE_CHECKING:
    from typing import Any, Iterator

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: An Extended Echo Request's identifier, sequence number and L bit, then a structure
#: holding an Interface Identification Object naming ``eth0`` (RFC 8335 section 2).
PROBE = bytes([0x12, 0x34, 1, 1, 0x20, 0, 0, 0]) + bytes.fromhex('00080301') + b'eth0'

#: Source and Target Link-layer Address options (RFC 4861 section 4.6.1), and a Target
#: Address List of one address (RFC 3122 section 4.3).
LLAS = bytes.fromhex('0101' '020000000001' '0201' '020000000002')
ADDRESSES = bytes([10, 3]) + bytes(6) + bytes.fromhex('20010db8000000000000000000000001')

#: ``(class, type): (code, body)`` for a type that reads back no code past ``code``, or
#: whose body a mapping of defaults does not build; any other takes ``(255, {})``.
SPECIAL = {
    # RFC 1256 section 3: a Router Advertisement of one address, its code 0 or 16 (RFC 2002).
    ('ICMPv4', 9): (16, bytes([1, 2, 0x07, 0x08, 192, 0, 2, 1]) + bytes(4)),
    ('ICMPv4', 10): (0, {}),
    ('ICMPv4', 42): (255, PROBE),
    # RFC 2710 section 3: an MLDv1 General Query.
    ('ICMPv6', 130): (255, bytes(20)),
    # RFC 4861 sections 4.1 to 4.5: code 0 alone.
    **{('ICMPv6', kind): (0, {}) for kind in range(133, 138)},
    ('ICMPv6', 141): (0, bytes(4) + LLAS),
    ('ICMPv6', 142): (0, bytes(4) + LLAS + ADDRESSES),
    # RFC 3971 sections 6.4.1 and 6.4.2: code 0 alone, a Solicitation's Identifier not zero.
    ('ICMPv6', 148): (0, {'id': 0x1234}),
    ('ICMPv6', 149): (0, {}),
    # RFC 9777 section 5.2.1 and RFC 4286 sections 4.1.2 and 5.1.2: the code is Reserved (#3808).
    **{('ICMPv6', kind): (0, {}) for kind in (143, 152, 153)},
    # RFC 4286 section 3.2: the code is the Advertisement Interval, 4 to 180 seconds.
    ('ICMPv6', 151): (180, {}),
    # RFC 6743 section 2: a Locator Update of one locator.
    ('ICMPv6', 156): (255, bytes([1, 1, 0, 0]) + bytes(7) + b'\x01' + bytes.fromhex('000a' '0e10')),
    # RFC 8505 section 4.2: the Code Prefix is reserved, the Code Suffix not (#3808).
    **{('ICMPv6', kind): (0x0f, {}) for kind in (157, 158)},
    ('ICMPv6', 160): (255, PROBE),
}


def samples() -> 'Iterator[tuple[Any, int, int, Any]]':
    """``(class, type, code, body)``: each registered type, then an unassigned one."""
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    for cls, unassigned in ((ICMPv4, 100), (ICMPv6, 170)):
        for kind in (*sorted(int(kind) for kind in cls.__type__), unassigned):
            yield (cls, kind, *SPECIAL.get((cls.__name__, kind), (255, {})))


class MakeCodeRangeTests(RefusalChecks, unittest.TestCase):
    """``make()`` takes a code of one octet and refuses any other."""

    def test_a_code_the_octet_cannot_carry_is_refused(self) -> None:
        for cls, kind, _, body in samples():
            def build(value: 'Any', cls: 'Any' = cls, kind: int = kind, body: 'Any' = body) -> bytes:
                return cls.from_fields(type=kind, code=value, body=body).data

            for value in (1 << 8, 300, -1, True, 'Port_Unreachable'):
                with self.subTest(protocol=cls.__name__, type=kind, value=value):
                    self.assertRefused(build, value, f'{cls.__name__}: invalid code: ')

    def test_the_widest_code_builds_and_reads_back(self) -> None:
        for cls, kind, code, body in samples():
            with self.subTest(protocol=cls.__name__, type=kind, code=code):
                with collect_protocol_warnings() as messages:
                    octets = cls.from_fields(type=kind, code=code, body=body).data
                    info = cls(io.BytesIO(octets), len(octets)).info
                    again = cls.from_fields(type=info.type, code=info.code, checksum=info.checksum, body=info)
                self.assertEqual((octets[:2], info.code, again.data.hex(), messages),
                                 (bytes([kind, code]), code, octets.hex(), []))

    def test_a_member_builds_as_its_code(self) -> None:
        from pcapkit.const.icmp.destination_unreachable_code import DestinationUnreachableCode as V4Code
        from pcapkit.const.icmpv6.destination_unreachable_code import DestinationUnreachableCode as V6Code
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        # Port Unreachable in each registry.
        for cls, kind, member in ((ICMPv4, 3, V4Code(3)), (ICMPv6, 1, V6Code(4))):
            with self.subTest(protocol=cls.__name__, member=member):
                octets = cls.from_fields(type=kind, code=member).data
                info = cls(io.BytesIO(octets), len(octets)).info
                self.assertEqual((octets.hex(), octets[1], info.code),
                                 (cls.from_fields(type=kind, code=int(member)).data.hex(), int(member), member))


if __name__ == '__main__':
    unittest.main()
