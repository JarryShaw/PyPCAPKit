# -*- coding: utf-8 -*-
"""GitHub issue #4143: every HIP ``ENCRYPTED`` takes the packet's one cipher suite.

RFC 7401 encrypts every ``ENCRYPTED`` parameter with one suite (sections 5.2.8 and
5.3.3), so each takes the first Cipher ID of the ``HIP_CIPHER`` before it, where the
second took the second Cipher ID, or a placeholder past the last, and read its IV as
data. Each case, whole or cut inside its second ``ENCRYPTED`` under every
``PCAPKIT_MIMIC`` value, parses to its construction's info and rebuilds to its parse. As an
I2's ``HIP_CIPHER`` carries the one suite (section 5.3.3), one of more Cipher IDs warns
alike on all three, and a construction given another cipher is refused.

Every case builds its own octets, so this belongs to the unit tier.

"""
from __future__ import annotations

import unittest
from typing import Any

from tests._support import VALUES, collect_warnings, mimic

#: Test tier (#1958): a sweep rebuilding cuts of a header under every mimic.
__tier__ = 'LATEST'

#: The warning of an ``ENCRYPTED`` parameter with no ``HIP_CIPHER`` before it.
MISSING = 'HIP: [ParamNo 641] missing HIP_CIPHER parameter'

#: The warning of an ``ENCRYPTED`` parameter under a ``HIP_CIPHER`` of more than one Cipher ID.
SEVERAL = 'HIP: [ParamNo 641] HIP_CIPHER parameter lists more than one Cipher ID'

#: An AES-128-CBC IV (RFC 7401, section 5.2.18).
IV = bytes(range(16))

#: Each case: its ``HIP_CIPHER``'s Cipher IDs, the first AES-128-CBC, and the data of
#: its AES-128-CBC ``ENCRYPTED`` parameters.
CASES = {
    'two': ([2], [b'AAAA', b'BBBB']),
    'three': ([2], [b'AAAA', b'BBBB', b'CCCC']),
    'several': ([2, 1, 4], [b'AAAA', b'BBBB']),
}


class EncryptedOneSuiteTests(unittest.TestCase):
    """Construct, parse and rebuild ``ENCRYPTED`` parameters under one ``HIP_CIPHER``."""

    def setUp(self) -> None:
        from pcapkit.const.hip.parameter import Parameter
        from pcapkit.protocols.internet.hip.protocol import HIP
        from pcapkit.utilities.exceptions import ProtocolError

        self.HIP = HIP
        self.Parameter = Parameter
        self.ProtocolError = ProtocolError

    def _build(self, ciphers: 'list[int]', data: 'list[bytes]') -> 'Any':
        """Build a HIP packet of a ``HIP_CIPHER`` of ``ciphers`` and an ``ENCRYPTED`` per ``data``."""
        return self.HIP.from_fields(next=59, packet=3, shit=1, rhit=2, parameters=[
            (self.Parameter.HIP_CIPHER, {'ciphers': ciphers}),
            *[(self.Parameter.ENCRYPTED, {'cipher': 2, 'iv': IV, 'data': item}) for item in data],
        ])

    def test_every_encrypted_reads_the_first_cipher_id(self) -> None:
        for name, (ciphers, data) in CASES.items():
            for value in VALUES:
                with self.subTest(case=name, mimic=value), mimic(value):
                    with collect_warnings() as made:
                        built = self._build(ciphers, data)
                    with collect_warnings() as parsed:
                        layer = self.HIP(built.data)
                    with collect_warnings() as rebuilt:
                        again = self.HIP.from_data(layer.info)
                    encrypted = layer.info.parameters.getlist(self.Parameter.ENCRYPTED)
                    self.assertEqual([(int(item.cipher), item.iv, item.data) for item in encrypted],
                                     [(2, IV, item) for item in data])
                    self.assertEqual((layer.info, again.info, again.data), (built.info, built.info, built.data))
                    expected = [SEVERAL] * len(data) if len(ciphers) > 1 else []
                    self.assertEqual((made, parsed, rebuilt), (expected, expected, expected))

    def test_a_hip_cipher_of_several_ids_warns_alike(self) -> None:
        AES = {'cipher': 2, 'iv': IV, 'data': b'AAAA'}
        cases = {  # the HIP_CIPHER parameters' Cipher IDs, and the warnings of each step
            'several': ([[2, 1]], [SEVERAL]),
            'one-then-several': ([[2], [1, 4]], []),
            'empty-then-several': ([[], [2, 4]], [SEVERAL]),
        }
        for name, (lists, expected) in cases.items():
            for value in VALUES:
                with self.subTest(case=name, mimic=value), mimic(value):
                    with collect_warnings() as made:
                        built = self.HIP.from_fields(next=59, packet=3, shit=1, rhit=2, parameters=[
                            *[(self.Parameter.HIP_CIPHER, {'ciphers': ids}) for ids in lists],
                            (self.Parameter.ENCRYPTED, AES),
                        ])
                    with collect_warnings() as parsed:
                        layer = self.HIP(built.data)
                    self.assertEqual((made, parsed), (expected, expected))
                    for form in ('info', 'dict'):
                        with collect_warnings() as rebuilt:
                            again = self.HIP.from_data(layer.info if form == 'info' else layer.info.to_dict())
                        self.assertEqual((again.data, again.info, rebuilt), (built.data, layer.info, expected), form)

    def _build_under_aes(self, encrypted: 'list[tuple[int, Any, bytes]]') -> 'Any':
        """Build ENCRYPTED parameters of each cipher, IV and data under a HIP_CIPHER of AES-128-CBC."""
        return self.HIP.from_fields(next=59, packet=3, shit=1, rhit=2, parameters=[
            (self.Parameter.HIP_CIPHER, {'ciphers': [2]}),
            *[(self.Parameter.ENCRYPTED, {'cipher': cipher, 'iv': iv, 'data': data}) for cipher, iv, data in encrypted],
        ])

    def test_another_cipher_is_refused_but_built_under_wireshark(self) -> None:
        cases = {  # each ENCRYPTED's cipher, IV and data; the last of a Length that holds the suite's IV
            'aes-256': [(4, IV, b'AAAA')],
            'second-differs': [(2, IV, b'AAAA'), (4, IV, b'BBBB')],
            'null-of-an-iv': [(1, None, IV)],
        }
        for name, encrypted in cases.items():
            for value in VALUES:
                with self.subTest(case=name, mimic=value), mimic(value):
                    if value != 'wireshark':
                        with self.assertRaisesRegex(self.ProtocolError, r'cipher .* is not the HIP_CIPHER suite'):
                            self._build_under_aes(encrypted)
                        continue
                    with collect_warnings() as made:
                        built = self._build_under_aes(encrypted)
                    with collect_warnings() as parsed:
                        layer = self.HIP(built.data)
                    encrypted_read = layer.info.parameters.getlist(self.Parameter.ENCRYPTED)
                    self.assertEqual({int(item.cipher) for item in encrypted_read}, {2})
                    for form in ('info', 'dict'):
                        again = self.HIP.from_data(layer.info if form == 'info' else layer.info.to_dict())
                        self.assertEqual((again.data, again.info), (built.data, layer.info), form)
                    self.assertEqual((made, parsed), ([], []))

    def test_a_rebuild_given_another_cipher_warns_but_under_wireshark(self) -> None:
        from pcapkit.const.hip.cipher import Cipher
        from pcapkit.corekit.multidict import OrderedMultiDict

        wrong = 'HIPv2: [ParamNo 641] cipher <Cipher.AES_256_CBC: 4> is not the HIP_CIPHER suite <Cipher.AES_128_CBC: 2>'
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                built = self._build_under_aes([(2, IV, b'AAAA')])
                with collect_warnings() as parsed:
                    layer = self.HIP(built.data)
                with collect_warnings() as rebuilt:
                    self.HIP.from_data(layer.info)
                self.assertEqual((parsed, rebuilt), ([], []))
                data = layer.info.to_dict()
                data['parameters'] = OrderedMultiDict([
                    (code, type(item)(**{**item.to_dict(), 'cipher': Cipher.AES_256_CBC})
                     if code == self.Parameter.ENCRYPTED else item)
                    for code, item in data['parameters'].items(multi=True)
                ])
                with collect_warnings() as edited:
                    again = self.HIP.from_data(data)
                self.assertEqual((edited, again.data), ([] if value == 'wireshark' else [wrong], built.data))

    def test_another_cipher_whose_iv_its_length_cannot_hold_is_refused_under_every_mimic(self) -> None:
        # a parse reads the suite's 16-octet IV, which a Length of 4 + 15 cannot hold
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                with self.assertRaisesRegex(self.ProtocolError, r'is not the HIP_CIPHER suite .*, whose IV a Length '
                                                                r'of 19 cannot hold'):
                    self._build_under_aes([(1, None, bytes(15))])

    def test_no_hip_cipher_keeps_its_placeholder(self) -> None:
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                with collect_warnings() as made:
                    built = self.HIP.from_fields(next=59, packet=3, shit=1, rhit=2, parameters=[
                        (self.Parameter.ENCRYPTED, {'cipher': 1, 'data': item}) for item in (b'AAAA', b'BBBB')
                    ])
                with collect_warnings() as parsed:
                    layer = self.HIP(built.data)
                with collect_warnings() as rebuilt:
                    again = self.HIP.from_data(layer.info)
                encrypted = layer.info.parameters.getlist(self.Parameter.ENCRYPTED)
                self.assertEqual([(int(item.cipher), item.iv, item.data) for item in encrypted],
                                 [(0xffff, None, b'AAAA'), (0xffff, None, b'BBBB')])
                self.assertEqual((again.data, again.info), (built.data, layer.info))
                self.assertEqual((made, parsed, rebuilt), ([MISSING] * 2,) * 3)

    def test_every_cut_inside_the_second_encrypted_rebuilds_as_parsed(self) -> None:
        for name, (ciphers, data) in CASES.items():
            with collect_warnings():
                built = self._build(ciphers, data)
            (hip_cipher,) = built.info.parameters.getlist(self.Parameter.HIP_CIPHER)
            first, second = built.info.parameters.getlist(self.Parameter.ENCRYPTED)[:2]
            start = 40 + hip_cipher.length + first.length
            for value in VALUES:
                for keep in range(start + 1, start + second.length):
                    raw = built.data[:keep]
                    with self.subTest(case=name, mimic=value, keep=keep), mimic(value):
                        with collect_warnings() as parsed:
                            layer = self.HIP(raw)
                        self.assertEqual(layer.data, raw)
                        encrypted = layer.info.parameters.getlist(self.Parameter.ENCRYPTED)
                        self.assertEqual(encrypted[0], first)
                        self.assertEqual({int(item.cipher) for item in encrypted}, {2})
                        self.assertEqual(set(parsed), {SEVERAL} if len(ciphers) > 1 else set())
                        for form in ('info', 'dict'):
                            with collect_warnings() as rebuilt:
                                again = self.HIP.from_data(layer.info if form == 'info' else layer.info.to_dict())
                            self.assertEqual((again.data, again.info, rebuilt), (raw, layer.info, parsed), form)


if __name__ == '__main__':
    unittest.main()
