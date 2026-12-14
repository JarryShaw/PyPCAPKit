# -*- coding: utf-8 -*-
"""SCTP dispatches the RFC-specified payload protocols by their PPIDs (#3010).

A DATA chunk at PPID 9 reads as TALI, whose base picks TALIv1 or TALIv2 by the
message, 11 and 12 as ASAP and ENRP, 15 as SIMCO, 16 and 17 as DDP, 21 to 23 as
ForCES, and 63, which IANA registers as HTTP/SCTP, as HTTP, whose base picks HTTP/1.1
by the request line and HTTP/2 by the connection preface or a frame header, as it does
over TCP. Each dispatched layer rebuilds its user data.

"""
from __future__ import annotations

import unittest

from tests._support import collect_protocol_warnings

#: Test tier (#1958): hand-picked round-trip cases, not a sweep.
__tier__ = 'ALL'


def sctp(raw: bytes, ppid: int) -> 'object':
    """The layer SCTP dispatches a DATA chunk of ``raw`` to."""
    from pcapkit.protocols.transport.sctp.protocol import SCTP

    chunk = bytes([0, 3]) + (16 + len(raw)).to_bytes(2, 'big') + bytes(8) + ppid.to_bytes(4, 'big') + raw
    packet = bytes.fromhex('0d0d0d0d' '00000001' '00000000') + chunk + bytes(-len(chunk) % 4)
    return SCTP(packet, len(packet)).payload


#: A ForCES Heartbeat from CE 0x40000001 to FE 2.
HEARTBEAT = bytes.fromhex('100f0006' '40000001' '00000002') + bytes(12)

#: An HTTP/2 SETTINGS frame of SETTINGS_MAX_CONCURRENT_STREAMS 100 (RFC 9113, section 6.5).
SETTINGS = bytes.fromhex('000006' '04' '00' '00000000' '0003' '00000064')

#: PPIDs, a user message of each, and the module and class it dispatches to.
DISPATCH = (
    (9, b'TALItest\x00\x00', 'taliv1', 'TALIv1'),
    (9, b'TALIsccp\x09\x00' + bytes(9), 'taliv2', 'TALIv2'),
    (11, bytes.fromhex('08000004'), 'asap', 'ASAP'),
    (12, bytes.fromhex('0500000c' '00000001' '00000000'), 'enrp', 'ENRP'),
    (15, bytes.fromhex('01010008' '00000001' '00010004' '03000000'), 'simco', 'SIMCO'),
    (16, bytes.fromhex('0007c140' '00001234' '00000000' '00000010') + b'payload', 'ddp', 'DDP'),
    (17, bytes.fromhex('0001' '0001'), 'ddp', 'DDP'),
    (21, HEARTBEAT, 'forces', 'ForCES'),
    (22, HEARTBEAT, 'forces', 'ForCES'),
    (23, HEARTBEAT, 'forces', 'ForCES'),
    (63, b'GET / HTTP/1.1\r\nHost: probe.invalid\r\n\r\n', 'httpv1', 'HTTPv1'),
    (63, SETTINGS, 'httpv2', 'HTTPv2'),
    (63, b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + SETTINGS, 'httpv2', 'HTTPv2'),
)


class SCTPPayloadProtocolTests(unittest.TestCase):
    """The PPIDs of the RFC-specified payload protocols."""

    def test_each_ppid_dispatches_to_its_dissector(self) -> None:
        import importlib

        from pcapkit.const.sctp.payload_protocol_identifier import PayloadProtocolIdentifier
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        for ppid, raw, module, name in DISPATCH:
            with self.subTest(ppid=ppid):
                expected = getattr(importlib.import_module(f'pcapkit.protocols.application.{module}.protocol'), name)
                with collect_protocol_warnings() as caught:
                    layer = sctp(raw, ppid)
                self.assertEqual(caught, [])
                self.assertIs(type(layer), expected)
                self.assertEqual(layer.data, raw)
                self.assertEqual(type(layer).from_data(layer.info).data, raw)
                self.assertNotEqual(SCTP.__proto__[PayloadProtocolIdentifier(ppid)].name, 'Raw')

    def test_tali_at_ppid_9_binds_the_tali_base(self) -> None:
        from pcapkit.const.sctp.payload_protocol_identifier import PayloadProtocolIdentifier
        from pcapkit.protocols.application.tali.protocol import TALI
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        descriptor = SCTP.__proto__[PayloadProtocolIdentifier.TALI]
        self.assertEqual((descriptor.module, descriptor.name), (TALI.__module__, 'TALI'))

    def test_http_at_ppid_63_binds_the_http_base(self) -> None:
        from pcapkit.const.sctp.payload_protocol_identifier import PayloadProtocolIdentifier
        from pcapkit.protocols.application.http.protocol import HTTP
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        descriptor = SCTP.__proto__[PayloadProtocolIdentifier.HTTP_SCTP]
        self.assertEqual((descriptor.module, descriptor.name), (HTTP.__module__, 'HTTP'))
        for ppid, raw, module, _ in DISPATCH:
            if ppid == 63:
                with self.subTest(module=module, raw=raw[:3]):
                    self.assertIsInstance(sctp(raw, 63), HTTP)


if __name__ == '__main__':
    unittest.main()
