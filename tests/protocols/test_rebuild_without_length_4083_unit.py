# -*- coding: utf-8 -*-
"""GitHub issue #4083: a link or application layer rebuilds from its ``to_dict()`` without ``length``.

The ``_make_data`` of EAP, EAPOL, L2F, L2TPv2, L2TPv3, PPPoE, RADIUS, BGP and RSVP
read ``data.length`` for the header's length field, so a :meth:`from_data` given a
``to_dict()`` without it raised :exc:`AttributeError`, where :meth:`make` computes
the field when given none. Each case is made from its fields and parsed: without
``length`` it rebuilds to the octets :meth:`make` builds from the same fields, and
with it to the octets parsed, a cut capture's too. A cut BGP message is kept as
:class:`~pcapkit.protocols.misc.raw.protocol.Raw`, so BGP has no cut case. An EAP,
RADIUS and L2TPv3 length that the fields held cannot give is kept as parsed, and so
is the Block Total Length of a PCAP-NG Decryption Secrets Block, whose
``_make_block_dsb`` read ``block.length``, the key log #1980 cuts included. A DTLS
unified header, whose ``length`` doubles as its ``L`` bit, takes the bit
:meth:`make` sets by default without it.

This module is unit tier: it constructs its own octets and reads no capture.

"""
from __future__ import annotations

import importlib
import struct
import unittest
import warnings
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any, Optional

#: An EAP Response of the Identity ``alice`` (RFC 3748 section 5.1), for EAPOL to carry.
IDENTITY = bytes((2, 7)) + struct.pack('!H', 10) + b'\x01alice'
#: An RSVP SESSION object to 198.51.100.1 port 5004 (RFC 2205 appendix A.1).
SESSION = struct.pack('!HBB', 12, 1, 1) + bytes((198, 51, 100, 1, 17, 1)) + struct.pack('!H', 5004)
#: A RADIUS Access-Request of a User-Name ``alice`` and a NAS-IP-Address 192.0.2.1 (RFC 2865 section 5).
ACCESS_REQUEST = (bytes((1, 3)) + struct.pack('!H', 33) + bytes(16) + bytes((1, 7)) + b'alice'
                  + bytes((4, 6, 192, 0, 2, 1)))
#: Secrets Type of a TLS Key Log, and one well-formed key log line.
TLS_KEY_LOG = 0x544C534B
KEY_LOG = b'CLIENT_RANDOM ' + b'ab' * 32 + b' ' + b'cd' * 48 + b'\n'


def dsb(secrets_length: int, secrets: bytes) -> bytes:
    """A little-endian TLS Key Log Decryption Secrets Block declaring ``secrets_length`` over ``secrets``."""
    body = struct.pack('<II', TLS_KEY_LOG, secrets_length) + secrets
    body += bytes(-len(body) % 4)
    return struct.pack('<II', 10, 12 + len(body)) + body + struct.pack('<I', 12 + len(body))


#: By layer: its module, class, :meth:`make` fields, and where a capture cuts it, past the length field.
CASES = (
    ('pcapkit.protocols.link.eap.protocol', 'EAP', {'identifier': 7, 'data': b'alice'}, 7),
    ('pcapkit.protocols.link.eapol.protocol', 'EAPOL', {'payload': IDENTITY}, 9),
    ('pcapkit.protocols.link.l2f.protocol', 'L2F', {'protocol': 2, 'mid': 1, 'payload': b'\xff\x03\x00\x21ab'}, 12),
    ('pcapkit.protocols.link.l2tpv2.protocol', 'L2TPv2', {'length_flag': True, 'payload': b'\xff\x03\x00\x21ab'}, 12),
    ('pcapkit.protocols.link.l2tpv3.protocol', 'L2TPv3', {'session_id': 1, 'payload': b'abcdef'}, 10),
    ('pcapkit.protocols.link.l2tpv3.protocol', 'L2TPv3', {'type': 1, 'ccid': 5, 'ns': 1, 'nr': 2}, 10),
    ('pcapkit.protocols.link.pppoe.protocol', 'PPPoE', {'session_id': 1, 'payload': b'\xc0\x21\x01\x01\x00\x04'}, 9),
    ('pcapkit.protocols.application.radius.protocol', 'RADIUS', {'identifier': 3}, 18),
    ('pcapkit.protocols.application.bgpv2.protocol', 'BGPv2', {}, None),
    ('pcapkit.protocols.application.bgpv3.protocol', 'BGPv3', {}, None),
    ('pcapkit.protocols.application.bgpv4.protocol', 'BGPv4', {}, None),
    ('pcapkit.protocols.application.rsvp.protocol', 'RSVP', {'ttl': 63}, 16),
)


class RebuildWithoutLengthTests(unittest.TestCase):
    """Each layer of :data:`CASES`, rebuilt without and with ``length``."""

    def _cases(self) -> 'list[tuple[Any, dict[str, Any], Optional[int]]]':
        """Each case's class, its fields, and its cut, an RSVP message given its SESSION."""
        cases = []
        for module, name, fields, cut in CASES:
            klass = getattr(importlib.import_module(module), name)
            if name == 'RSVP':
                message = bytes((0x10, 1, 0, 0, 63, 0)) + struct.pack('!H', 8 + len(SESSION)) + SESSION
                fields = {**fields, 'body': klass(message, len(message)).info.body}
            cases.append((klass, fields, cut))
        return cases

    def test_without_length_make_computes_the_field(self) -> None:
        for klass, fields, _ in self._cases():
            with self.subTest(layer=klass.__name__, fields=sorted(fields)), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                made = klass.from_fields(**fields).data
                parsed = klass(made, len(made))
                data = parsed.info.to_dict()
                del data['length']
                rebuilt = klass.from_data(data)
                self.assertEqual(rebuilt.data.hex(), klass.from_fields(**fields).data.hex())
                self.assertEqual(rebuilt.info, parsed.info)

    def test_with_length_rebuilds_as_parsed(self) -> None:
        for klass, fields, cut in self._cases():
            made = klass.from_fields(**fields).data
            for size in (len(made), cut):
                if size is None:
                    continue
                with self.subTest(layer=klass.__name__, size=size), warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    parsed = klass(made[:size], size)
                    self.assertIn('length', parsed.info.to_dict())
                    rebuilt = klass.from_data(parsed.info.to_dict())
                    self.assertEqual(rebuilt.data.hex(), made[:size].hex())
                    self.assertEqual(rebuilt.info, parsed.info)

    def test_with_length_keeps_one_the_fields_held_cannot_give(self) -> None:
        """An EAP Success of Length 2, an Access-Request of Length 19, and an L2TPv3 control message cut short."""
        from pcapkit.protocols.application.radius.protocol import RADIUS
        from pcapkit.protocols.link.eap.protocol import EAP
        from pcapkit.protocols.link.l2tpv3.protocol import L2TPv3

        # NOTE: Each parse is one extraction keeps, where a RADIUS packet short of its Length is Raw.
        control = L2TPv3.from_fields(type=1, ccid=5, ns=1, nr=2, payload=bytes(range(8))).data
        request = ACCESS_REQUEST[:2] + struct.pack('!H', 19) + ACCESS_REQUEST[4:]
        for klass, octets in ((EAP, bytes((3, 1)) + struct.pack('!H', 2)), (RADIUS, request),
                              (L2TPv3, control[:16])):
            with self.subTest(layer=klass.__name__), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                parsed = klass(octets, len(octets))
                data = parsed.info.to_dict()
                rebuilt = klass.from_data(data)
                self.assertEqual(rebuilt.data.hex(), octets.hex())
                self.assertEqual(rebuilt.info, parsed.info)
                del data['length']
                self.assertNotEqual(klass.from_data(data).data.hex(), octets.hex())

    def test_a_unified_header_without_length_takes_the_default_bit(self) -> None:
        """With ``length``, :data:`None` included, as parsed; without it, as ``make`` builds it by default."""
        from pcapkit.protocols.application.dtls.protocol import DTLS

        for present in (True, False):
            with self.subTest(length_present=present), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                made = DTLS.from_fields(ciphertext=True, length_present=present, content=b'x' * 20).data
                parsed = DTLS(made, len(made))
                data = parsed.info.to_dict()
                self.assertEqual(data['length'], 20 if present else None)
                rebuilt = DTLS.from_data(data)
                self.assertEqual(rebuilt.data.hex(), made.hex())
                self.assertEqual(rebuilt.info, parsed.info)
                del data['length']
                self.assertEqual(DTLS.from_data(data).data.hex(),
                                 DTLS.from_fields(ciphertext=True, content=b'x' * 20).data.hex())


class DecryptionSecretsBlockTests(unittest.TestCase):
    """A PCAP-NG Decryption Secrets Block, rebuilt without and with ``length``."""

    def test_without_length_make_computes_the_block_length(self) -> None:
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG
        from tests.protocols.misc._pcapng import make_context

        context = make_context()
        for fields in ({'secrets_type': TLS_KEY_LOG, 'secrets_data': KEY_LOG},
                       {'secrets_type': 0x12345678, 'secrets_data': b'abcde'}):
            with self.subTest(secrets_type=hex(fields['secrets_type'])), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                made = PCAPNG.from_fields(num=2, sct=1, ctx=context, type=10, block=fields).data
                data = PCAPNG(made, len(made), num=2, sct=1, ctx=context).info.to_dict()
                del data['length']
                self.assertEqual(PCAPNG.from_data(data, num=2, sct=1, ctx=context).data.hex(),
                                 PCAPNG.from_fields(num=2, sct=1, ctx=context, type=10, block=fields).data.hex())

    def test_with_length_rebuilds_as_parsed(self) -> None:
        """A well-formed block, and one whose Secrets Length runs past it, cutting its key log (#1980)."""
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG
        from tests.protocols.misc._pcapng import make_context

        context = make_context()
        cut = KEY_LOG + b'CLIENT_RA'
        for octets in (dsb(len(KEY_LOG), KEY_LOG), dsb(len(cut) + 60, cut)):
            with self.subTest(octets=octets[8:16].hex()), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                parsed = PCAPNG(octets, len(octets), num=2, sct=1, ctx=context)
                rebuilt = PCAPNG.from_data(parsed.info.to_dict(), num=2, sct=1, ctx=context)
                self.assertEqual(rebuilt.data.hex(), octets.hex())

    def test_a_cut_key_log_without_length_follows_its_secrets(self) -> None:
        """The key log #1980 cuts, without ``length``, is the block ``make`` builds from its parsed fields."""
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG
        from tests.protocols.misc._pcapng import make_context

        context = make_context()
        cut = KEY_LOG + b'CLIENT_RA'
        octets = dsb(len(cut) + 60, cut)
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            info = PCAPNG(octets, len(octets), num=2, sct=1, ctx=context).info
            data = info.to_dict()
            del data['length']
            rebuilt = PCAPNG.from_data(data, num=2, sct=1, ctx=context).data
            made = PCAPNG.from_fields(num=2, sct=1, ctx=context, type=10, block={
                'secrets_type': TLS_KEY_LOG, 'secrets_data': info.secrets_data}).data
        self.assertEqual(rebuilt.hex(), made.hex())
        # NOTE: The Secrets Length follows the octets the block held, short of the 0xF5 declared.
        self.assertEqual((len(rebuilt), struct.unpack('<I', rebuilt[12:16])[0]), (208, 0xBC))


if __name__ == '__main__':
    unittest.main()
