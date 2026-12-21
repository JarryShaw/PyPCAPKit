# -*- coding: utf-8 -*-
"""The SSL family's structures mark their reads through the shared short-read record (#3890).

A structure field of ``pcapkit.protocols.application.ssl.schema`` is made once, with its
class, and tells every read of its structure that its octets end there, through
``carry_cut``. The field only reads that packet, so one read cannot spend the mark for
the next.
"""
from __future__ import annotations

import unittest

from tests.protocols.application._tls import ext, vec

#: Test tier (#1958): hand-picked cases, not a sweep.
__tier__ = 'ALL'


def _client_hello(*extensions: bytes) -> bytes:
    body = b'\x03\x03' + bytes(32) + b'\x00' + b'\x00\x02\x13\x01' + b'\x01\x00'
    exts = b''.join(extensions)
    body += len(exts).to_bytes(2, 'big') + exts
    handshake = b'\x01' + len(body).to_bytes(3, 'big') + body
    return b'\x16\x03\x03' + len(handshake).to_bytes(2, 'big') + handshake


class StructureFieldTests(unittest.TestCase):
    """A structure field's mark holds from one read to the next."""

    def test_a_read_leaves_the_mark_as_made(self) -> None:
        from pcapkit.corekit.schema.short_read import carry_cut
        from pcapkit.protocols.application.ssl.schema import KeyShareClientHello
        from pcapkit.protocols.application.tls.protocol import TLS

        item = KeyShareClientHello.__fields__['client_shares']._item_type  # pylint: disable=protected-access
        # NOTE: An entry whose key_exchange runs past the vector, the cut its item records.
        body = vec(b'\x00\x1d' + vec(b'\x11\x22\x33\x44')[:3])
        wire = _client_hello(ext(51, body))
        for _ in range(2):
            extension, = TLS(wire, len(wire)).info.content[0].body.extensions
            self.assertEqual(extension.data, body)
            self.assertEqual(item._packet, carry_cut({}))  # pylint: disable=protected-access


if __name__ == '__main__':
    unittest.main()
