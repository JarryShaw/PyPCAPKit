# -*- coding: utf-8 -*-
"""GitHub issues #4141 and #4142: HIP ``ENCRYPTED`` warns of its cipher as its parse does.

An ``ENCRYPTED`` parameter takes its cipher from the ``HIP_CIPHER`` parameters before
it. Its schema warned when none was there, or when the ``ENCRYPTED`` parameters before
it had taken each cipher ID, which a rebuild never reported: a whole one reads its made
schema, and a cut one unpacks quietly. Each round trip here, whole or cut at every
octet under every ``PCAPKIT_MIMIC`` value, gives the octets, the info and the warnings
of its parse back. A construction warns of a missing ``HIP_CIPHER`` too (#4142), but not
of a surplus, which #4143 reads.

Every case builds its own octets, so this belongs to the unit tier.

"""
from __future__ import annotations

import unittest

from tests._support import VALUES, collect_warnings, mimic

#: Test tier (#1958): a sweep rebuilding every cut of a header under every mimic.
__tier__ = 'LATEST'

#: The warnings a parse gives of an ``ENCRYPTED`` parameter's cipher.
MISSING = 'HIP: [ParamNo 641] missing HIP_CIPHER parameter'
TOO_MANY = 'HIP: [ParamNo 641] too many ENCRYPTED parameters'

#: An ``ENCRYPTED`` parameter carrying an AES-128-CBC IV (RFC 7401, section 5.2.18).
AES = {'cipher': 2, 'iv': bytes(range(16))}

#: Each case: its parameters, and the warnings their parse gives.
CASES = {
    'missing': ([('ENCRYPTED', {})], [MISSING]),
    'too-many': ([('HIP_CIPHER', {'ciphers': [2]}), ('ENCRYPTED', AES), ('ENCRYPTED', AES)], [TOO_MANY]),
    'one-each': ([('HIP_CIPHER', {'ciphers': [2]}), ('ENCRYPTED', AES)], []),
    'two-ciphers': ([('HIP_CIPHER', {'ciphers': [2, 4]}), ('ENCRYPTED', AES), ('ENCRYPTED', AES)], []),
}


class EncryptedWarningTests(unittest.TestCase):
    """Construct, parse and rebuild ``ENCRYPTED`` parameters, whole and cut."""

    def setUp(self) -> None:
        from pcapkit.const.hip.parameter import Parameter
        from pcapkit.protocols.internet.hip.protocol import HIP

        self.HIP = HIP
        self.built = {}
        self.made = {}
        for name, (params, _) in CASES.items():
            with collect_warnings() as made:
                self.built[name] = HIP.from_fields(next=59, packet=3, shit=1, rhit=2,
                                                   parameters=[(Parameter[code], args) for code, args in params])
            self.made[name] = made

    def test_a_construction_warns_of_a_missing_hip_cipher_alone(self) -> None:
        self.assertEqual(self.made, {'missing': [MISSING], 'too-many': [], 'one-each': [], 'two-ciphers': []})

    def test_a_parse_warns_as_the_schema_took_its_cipher(self) -> None:
        for name, (_, expected) in CASES.items():
            with self.subTest(case=name):
                with collect_warnings() as parsed:
                    layer = self.HIP(self.built[name].data)
                self.assertEqual(parsed, expected)
                ciphers = [param.cipher for param in layer.info.parameters.getlist(641)]
                self.assertEqual(ciphers, {'missing': [0xffff], 'too-many': [2, 0xfffe],
                                           'one-each': [2], 'two-ciphers': [2, 4]}[name])

    def test_a_rebuild_warns_as_its_parse(self) -> None:
        for name, (_, expected) in CASES.items():
            with collect_warnings():
                layer = self.HIP(self.built[name].data)
            for form in ('info', 'dict'):
                with self.subTest(case=name, form=form):
                    with collect_warnings() as rebuilt:
                        again = self.HIP.from_data(layer.info if form == 'info' else layer.info.to_dict())
                    self.assertEqual((again.data, again.info, rebuilt), (layer.data, layer.info, expected))
                    with collect_warnings() as twice:
                        self.HIP.from_data(again.info)
                    self.assertEqual(twice, expected)

    def test_every_cut_rebuilds_as_parsed_under_every_mimic(self) -> None:
        for name in CASES:
            whole = self.built[name].data
            for value in VALUES:
                for keep in range(1, len(whole) + 1):
                    raw = whole[:keep]
                    with self.subTest(case=name, mimic=value, keep=keep), mimic(value):
                        with collect_warnings() as parsed_warnings:
                            layer = self.HIP(raw)
                        self.assertEqual(layer.data, raw)
                        for form in ('info', 'dict'):
                            data = layer.info if form == 'info' else layer.info.to_dict()
                            with collect_warnings() as rebuilt_warnings:
                                again = self.HIP.from_data(data)
                            self.assertEqual((again.data, again.info, rebuilt_warnings),
                                             (raw, layer.info, parsed_warnings), form)


if __name__ == '__main__':
    unittest.main()
