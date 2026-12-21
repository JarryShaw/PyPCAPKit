# -*- coding: utf-8 -*-
"""GitHub issues #4141 and #4142: HIP ``ENCRYPTED`` warns of its cipher as its parse does.

An ``ENCRYPTED`` parameter takes its cipher from the ``HIP_CIPHER`` parameters before
it. Its schema warned when none was there, which a rebuild never reported: a whole one
reads its made schema, and a cut one unpacks quietly. Each round trip here, whole or cut
at every octet under every ``PCAPKIT_MIMIC`` value, gives the octets, the info and the
warnings of its parse back. A construction warns of a missing ``HIP_CIPHER`` too (#4142),
and of one listing more than one cipher ID (#4143).

Every case builds its own octets, so this belongs to the unit tier.

"""
from __future__ import annotations

import unittest

from tests._support import VALUES, collect_warnings, mimic

#: Test tier (#1958): a sweep rebuilding every cut of a header under every mimic.
__tier__ = 'LATEST'

#: The warnings a parse gives of an ``ENCRYPTED`` parameter's cipher.
MISSING = 'HIP: [ParamNo 641] missing HIP_CIPHER parameter'
SEVERAL = 'HIP: [ParamNo 641] HIP_CIPHER parameter lists more than one Cipher ID'

#: An ``ENCRYPTED`` parameter carrying an AES-128-CBC IV (RFC 7401, section 5.2.18).
AES = {'cipher': 2, 'iv': bytes(range(16))}

#: Each case: its parameters, and the warnings their parse gives.
CASES = {
    'missing': ([('ENCRYPTED', {})], [MISSING]),
    'one-suite': ([('HIP_CIPHER', {'ciphers': [2]}), ('ENCRYPTED', AES), ('ENCRYPTED', AES)], []),
    'one-each': ([('HIP_CIPHER', {'ciphers': [2]}), ('ENCRYPTED', AES)], []),
    'two-ciphers': ([('HIP_CIPHER', {'ciphers': [2, 4]}), ('ENCRYPTED', AES), ('ENCRYPTED', AES)], [SEVERAL] * 2),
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

    def test_a_construction_warns_as_its_parse(self) -> None:
        self.assertEqual(self.made, {name: expected for name, (_, expected) in CASES.items()})

    def test_a_parse_warns_as_the_schema_took_its_cipher(self) -> None:
        for name, (_, expected) in CASES.items():
            with self.subTest(case=name):
                with collect_warnings() as parsed:
                    layer = self.HIP(self.built[name].data)
                self.assertEqual(parsed, expected)
                ciphers = [param.cipher for param in layer.info.parameters.getlist(641)]
                self.assertEqual(ciphers, {'missing': [0xffff], 'one-suite': [2, 2],
                                           'one-each': [2], 'two-ciphers': [2, 2]}[name])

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
