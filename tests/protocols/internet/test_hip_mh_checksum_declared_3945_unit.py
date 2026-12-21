# -*- coding: utf-8 -*-
"""HIP and MH check their checksums through ``__checksum__``.

GitHub issue #3945 (item 4) moves the two onto
:class:`~pcapkit.corekit.checksum.spec.Checksum`, with no change in behaviour. Each
checksum covers its header alone, to its Header Length, behind the pseudo-header
carrying that length: HIP's over IPv4 or IPv6 (:rfc:`7401#section-5.1.1`), MH's over
IPv6 alone (:rfc:`6275#section-6.1.1`). The RFC examples are in
``test_mh_hip_checksum_2813_unit``; this module pins the declarations themselves.

"""
from __future__ import annotations

import dataclasses
import ipaddress
import unittest
from unittest import mock

from tests.foundation import _roundtrip as wire

#: Test tier (#1958): hand-built parse and make cases, no capture.
__tier__ = 'ALL'

V6_SRC, V6_DST = ipaddress.ip_address('2001:db8::1'), ipaddress.ip_address('2001:db8::2')

#: A Binding Update of 24 octets, Payload Proto 59, carrying a Binding Refresh Advice
#: and a PadN, its checksum left out.
MH_BU = bytes.fromhex('3b020500' '0000' '1234' 'c000' '0003' '02020010' '0106000000000000')


def ipv6(payload: bytes, nxt: int) -> bytes:
    """An IPv6 packet from V6_SRC to V6_DST."""
    return (b'\x60\x00\x00\x00' + len(payload).to_bytes(2, 'big') + bytes([nxt, 64])
            + V6_SRC.packed + V6_DST.packed + payload)


class DeclaredChecksumTests(unittest.TestCase):
    """Each declaration is what the IP layers and ``make()`` read."""

    def setUp(self) -> None:
        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.corekit.checksum.spec import INTERNET, Checksum
        from pcapkit.protocols.internet.hip.protocol import HIP
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo
        from pcapkit.utilities import config

        self.Checksum, self.INTERNET, self.Status, self.config = Checksum, INTERNET, ChecksumStatus, config
        self.HIP, self.MH, self.IPv6, self.IP_Pseudo = HIP, MH, IPv6, IP_Pseudo

    def spec(self, klass: type) -> object:
        """The checksum ``klass`` declares, failing where it declares none."""
        spec = vars(klass).get('__checksum__')
        self.assertIsInstance(spec, self.Checksum, f'{klass.__name__} declares no __checksum__')
        return spec

    def pseudo(self, protocol: int, src: object = V6_SRC, dst: object = V6_DST) -> object:
        return self.IP_Pseudo.from_fields(src=src, dst=dst, protocol=protocol, upper_length=0)

    def test_each_declares_its_checksum(self) -> None:
        for klass, field in ((self.HIP, 'checksum'), (self.MH, 'chksum')):
            with self.subTest(klass.__name__):
                spec = self.spec(klass)
                self.assertEqual((spec.field, spec.algorithm, spec.pseudo, spec.absent, spec.offload),
                                 (field, self.INTERNET, True, False, ()))

    def test_the_ip_layer_and_make_read_the_declaration(self) -> None:
        # NOTE: A declaration whose hooks give no verdict and compute nothing shows where it is read.
        cases = ((self.HIP, 139, {'next': 59}), (self.MH, 135, {'next': 59}))
        for klass, code, fields in cases:
            with self.subTest(klass.__name__):
                octets = klass.from_fields(pseudo=self.pseudo(code), **fields).data
                stub = dataclasses.replace(self.spec(klass), read=lambda *args: self.Status.NOT_COMPUTED,
                                           make=lambda *args: None)
                with mock.patch.object(klass, '__checksum__', stub), \
                        mock.patch.object(self.config, 'CHECKSUM_VERIFY', True):
                    ip = self.IPv6(ipv6(octets, code))
                    built = klass.from_fields(pseudo=self.pseudo(code), **fields).data
                self.assertIs(ip.extension_headers.getlist(code)[0].info.checksum_status, self.Status.NOT_COMPUTED)
                self.assertEqual(built[4:6], b'\x00\x00')
                self.assertNotEqual(octets[4:6], b'\x00\x00')

    def test_a_cut_header_computes_behind_its_header_length(self) -> None:
        # NOTE: Cut before the PadN, it rebuilds 16 octets; the pseudo-header still carries the
        # 24 its Header Len gives.
        ip = self.IPv6(ipv6(MH_BU, 135)[:56])
        info = ip.extension_headers.getlist(135)[0].info
        made = self.MH.from_data(info, checksum=None, pseudo=self.pseudo(135)).data
        prefix = V6_SRC.packed + V6_DST.packed + (24).to_bytes(4, 'big') + bytes([0, 0, 0, 135])
        self.assertEqual(len(made), 16)
        self.assertEqual(made[4:6], wire.checksum(prefix + made[:4] + bytes(2) + made[6:]).to_bytes(2, 'big'))


if __name__ == '__main__':
    unittest.main()
