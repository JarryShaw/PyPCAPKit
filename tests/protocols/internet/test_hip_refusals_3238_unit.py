# -*- coding: utf-8 -*-
"""HIP refuses a parameter its Length gives no layout with ``ProtocolError`` (GitHub
issue #3238).

RFC 7401 section 5.2.1 bounds each parameter's contents by its Length. A Length short of
the fixed fields a parameter's list or data follows (REG_INFO, REG_REQUEST, REG_RESPONSE
and REG_FAILED of RFC 8003, NAT_TRAVERSAL_MODE of RFC 5770, ESP_TRANSFORM of RFC 7402,
HIP_TRANSPORT_MODE of RFC 6261, ENCRYPTED), one leaving part of a list entry, or a locator
whose type and length RFC 8046 section 4 gives no layout, leaves nothing to be read: a
structural refusal. The schema raised ``FieldValueError``, which a next-layer fallback
keeps loud (#2588); a ``ProtocolError`` keeps the HIP layer raw quietly. A real pcapkit
bug at the same site stays loud.

Every case builds its own octets, so this belongs to the unit tier.

"""
from __future__ import annotations

import struct
import unittest
from unittest import mock

from tests._support import reimport_once_per_class
from tests.foundation import _roundtrip as wire

#: Test tier (#1958): a per-protocol field-by-field table.
__tier__ = 'LATEST'


def param(code: int, contents: bytes, length: 'int | None' = None) -> bytes:
    """A HIP parameter of ``code``, padded to eight octets (RFC 7401, section 5.2.1)."""
    octets = struct.pack('!HH', code, len(contents) if length is None else length) + contents
    return octets + bytes(-len(octets) % 8)


def hip(*params: bytes, version: int = 2) -> bytes:
    """A HIP I1 packet carrying ``params``, its checksum zero (RFC 7401, section 5.1)."""
    body = b''.join(params)
    return bytes([59, (32 + len(body)) // 8, 0x01, (version << 4) | 1]) + bytes(36) + body


#: A locator (RFC 8046, section 4): traffic, type, length, flags, lifetime, then the value.
def locator(kind: int, length: int, value: bytes) -> bytes:
    return bytes([0, kind, length, 0]) + bytes(4) + value


#: Parameters refused, by name: the parameter and the error.
REFUSED = {
    'LOCATOR_SET, locator type 2': (param(193, locator(2, 4, bytes(16))),
                                    'HIP: invalid locator type or length: 2, 4'),
    'LOCATOR_SET, type 0 of length 5': (param(193, locator(0, 5, bytes(20))),
                                        'HIP: invalid locator type or length: 0, 5'),
    'LOCATOR_SET, part of a second locator': (param(193, locator(0, 4, bytes(16)) + bytes(6)),
                                              'HIP: invalid locator type or length: 0, 0'),
    'REG_INFO, Length 1': (param(930, b'\x01'), 'HIP: invalid parameter length: 1'),
    'REG_REQUEST, Length 0': (param(932, b''), 'HIP: invalid parameter length: 0'),
    'REG_RESPONSE, Length 0': (param(934, b''), 'HIP: invalid parameter length: 0'),
    'REG_FAILED, Length 0': (param(936, b''), 'HIP: invalid parameter length: 0'),
    'NAT_TRAVERSAL_MODE, Length 1': (param(608, b'\x00'), 'HIP: invalid parameter length: 1'),
    'ESP_TRANSFORM, Length 1': (param(4095, b'\x00'), 'HIP: invalid parameter length: 1'),
    'HIP_TRANSPORT_MODE, Length 1': (param(7680, b'\x00'), 'HIP: invalid parameter length: 1'),
    'ENCRYPTED, Length 2': (param(641, b'\x00\x00'), 'HIP: invalid parameter length: 2'),
}
#: Lists a Length leaves part of an entry of, by name: code, contents, entry width.
#: HIP_TRANSFORM is HIPv1's (RFC 5201, section 5.2.8), the rest HIPv2's.
LISTS = {
    'ACK': (449, bytes(6), 4),
    'HIP_TRANSFORM': (577, bytes.fromhex('000100'), 2),
    'HIP_CIPHER': (579, bytes.fromhex('000100'), 2),
    'NAT_TRAVERSAL_MODE': (608, bytes.fromhex('000000'), 2),
    'TRANSPORT_FORMAT_LIST': (2049, bytes.fromhex('000100'), 2),
    'ESP_TRANSFORM': (4095, bytes.fromhex('0000000100'), 2),
    'ACK_DATA': (4545, bytes(6), 4),
    'ROUTE_DST': (4601, bytes(12), 16),
    'HIP_TRANSPORT_MODE': (7680, bytes.fromhex('000000'), 2),
    'ROUTE_VIA': (64017, bytes(12), 16),
    'VIA_RVS': (65502, bytes(8), 16),
}
REFUSED.update({
    f'{name}, Length {len(contents)}': (
        param(code, contents),
        f'HIP: [ParamNo {code}] invalid parameter length: {len(contents)}, '
        f'not a whole number of {width}-octet entries',
    ) for name, (code, contents, width) in LISTS.items()
})


class HIPRefusalTests(unittest.TestCase):
    """A parameter its Length gives no layout is refused with ``ProtocolError``."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_direct_parse_raises_protocol_error(self) -> None:
        from pcapkit.protocols.internet.hip.protocol import HIP
        from pcapkit.utilities.exceptions import FieldValueError, ProtocolError

        for name, (octets, error) in REFUSED.items():
            raw = hip(octets)
            with self.subTest(case=name):
                with self.assertLogs('pcapkit', level='CRITICAL'):
                    with self.assertRaises(ProtocolError) as context:
                        HIP(raw, len(raw))
                self.assertNotIsInstance(context.exception, FieldValueError)
                self.assertEqual(str(context.exception), error)

    def test_refused_under_ipv6_is_quiet(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.misc.raw.protocol import Raw

        for name, (octets, error) in REFUSED.items():
            raw = wire.ipv6(hip(octets), nxt=139)
            with self.subTest(case=name):
                with self.assertNoLogs('pcapkit', level='DEBUG'):
                    ipv6 = IPv6(raw, len(raw))
                    rebuilt = IPv6.from_data(ipv6.info).data
                self.assertIs(type(ipv6.payload), Raw)
                self.assertEqual(ipv6.payload.info.error, error)
                self.assertEqual(rebuilt.hex(), raw.hex())

    def test_whole_lists_are_the_control(self) -> None:
        from pcapkit.protocols.internet.hip.protocol import HIP
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for name, (code, contents, width) in LISTS.items():
            whole = contents[:len(contents) - len(contents) % width]
            if name in ('ROUTE_DST', 'ROUTE_VIA'):
                whole = bytes(4) + bytes(16)
            raw = wire.ipv6(hip(param(code, whole), version=1 if name == 'HIP_TRANSFORM' else 2), nxt=139)
            with self.subTest(parameter=name):
                with self.assertNoLogs('pcapkit', level='DEBUG'):
                    ipv6 = IPv6(raw, len(raw))
                self.assertEqual([type(ext) for _, ext in ipv6.extension_headers.items(multi=True)], [HIP])
                self.assertEqual(IPv6.from_data(ipv6.info).data.hex(), raw.hex())

    def test_entries_len_on_its_own(self) -> None:
        from pcapkit.protocols.internet.hip.schema import entries_len
        from pcapkit.utilities.exceptions import ProtocolError

        packet = {'type': 449, 'len': 6}
        for value in (-1, 0, 4, 8):
            with self.subTest(value=value):
                self.assertEqual(entries_len(lambda _, value=value: value, 4)(packet), value)
        with self.assertRaises(ProtocolError) as context:
            entries_len(lambda pkt: pkt['len'], 4)(packet)
        self.assertEqual(str(context.exception), 'HIP: [ParamNo 449] invalid parameter length: 6, '
                                                 'not a whole number of 4-octet entries')

    def test_a_pcapkit_bug_at_the_site_stays_loud(self) -> None:
        # a FieldValueError the ACK reader raises is no input refusal, so it logs (#2588)
        from pcapkit.protocols.internet.hip.protocol import HIP
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities.exceptions import FieldValueError

        def broken(*args: object, **kwargs: object) -> None:
            raise FieldValueError('HIP: a schema bug')

        raw = wire.ipv6(hip(param(449, bytes(4))), nxt=139)
        with mock.patch.object(HIP, '_read_param_ack', broken):
            with self.assertLogs('pcapkit', level='CRITICAL') as logs:
                ipv6 = IPv6(raw, len(raw))
        self.assertIs(type(ipv6.payload), Raw)
        self.assertIn('FieldValueError: HIP: a schema bug', '\n'.join(logs.output))


if __name__ == '__main__':
    unittest.main()
