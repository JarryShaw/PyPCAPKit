# -*- coding: utf-8 -*-
"""Each fixed-set Mimic Mode verdict, under every engine and unset (#4198).

IMAP, POP3, NNTP, SSH, ForCES, ASAP and ENRP read and build a message breaking a rule
silently under the engines their tables name, and otherwise, as unset, warn on a
parse and on a rebuild and refuse a construction. HTTP's ``_conform`` reads its
member's table: a value every engine accepts warns only unset, one every engine
refuses is refused on a parse under each of them, and a callable entry is resolved
for the octets it is given.

"""
from __future__ import annotations

import importlib
import re
import unittest
from typing import TYPE_CHECKING

from tests._support import collect_protocol_warnings, mimic

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): hand-picked round-trip cases, not a sweep.
__tier__ = 'ALL'

#: Each value of ``PCAPKIT_MIMIC``, unset first.
ENGINES = (None, 'wireshark', 'dpkt', 'scapy')


def load(package: str, name: str) -> Any:
    """The protocol class ``name`` of :mod:`pcapkit.protocols.application` ``package``."""
    return getattr(importlib.import_module(f'pcapkit.protocols.application.{package}.protocol'), name)


class FixedSetVerdictTests(unittest.TestCase):
    """A message breaking a rule, read and built under each engine."""

    def assertVerdicts(self, cls: Any, raw: bytes, warned: str, accepting: tuple[str, ...]) -> None:
        """Pin ``cls``'s verdict on ``raw`` under each engine and unset."""
        from pcapkit.utilities.exceptions import ProtocolError

        for value in ENGINES:
            accepted = value in accepting
            with self.subTest(protocol=cls.__name__, mimic=value), mimic(value):
                with collect_protocol_warnings() as caught:
                    layer = cls(raw, len(raw))
                self.assertEqual(caught, [] if accepted else [warned])
                with collect_protocol_warnings() as caught:
                    self.assertEqual(cls.from_data(layer.info).data, raw)
                self.assertEqual(caught, [] if accepted else [warned])
                fields = cls._make_data(layer.info)
                if accepted:
                    with collect_protocol_warnings() as caught:
                        self.assertEqual(cls.from_fields(**fields).data, raw)
                    self.assertEqual(caught, [])
                else:
                    with self.assertRaisesRegex(ProtocolError, f'^{re.escape(warned)}$'):
                        cls.from_fields(**fields)

    def test_imap(self) -> None:
        self.assertVerdicts(load('imap', 'IMAP'), b'+\r\n',
                            'IMAP: invalid continuation request: no SP after "+"', ('wireshark',))

    def test_pop3(self) -> None:
        self.assertVerdicts(load('pop3', 'POP3'), b'+OK \xff\r\n', 'POP3: invalid status text: not UTF-8',
                            ('wireshark',))

    def test_nntp(self) -> None:
        self.assertVerdicts(load('nntp', 'NNTP'), b'200 \xff\r\n',
                            'NNTP: invalid response text: not UTF-8, or holds a NUL or DEL', ('wireshark',))

    def test_ssh(self) -> None:
        self.assertVerdicts(load('ssh', 'SSH'), b'SSH-2.0-Foo-1.0\r\n',
                            'SSH: invalid software version: not printable US-ASCII without whitespace '
                            'and the minus sign', ('wireshark', 'scapy'))

    def test_forces(self) -> None:
        self.assertVerdicts(load('forces', 'ForCES'), bytes.fromhex('110f0006' '40000001' '00000002')
                            + bytes(8) + bytes.fromhex('60000000'),
                            'ForCES: invalid rsvd field: 0x1, not zero', ('wireshark',))

    def test_rserpool(self) -> None:
        """The family's own rules, and ASAP's and ENRP's."""
        asap, enrp = load('asap', 'ASAP'), load('enrp', 'ENRP')
        self.assertVerdicts(enrp, bytes.fromhex('0101000c' '00000001' '00000000'),
                            'ENRP: invalid message flags: 0x01, none of which is defined', ('wireshark',))
        self.assertVerdicts(asap, bytes.fromhex('0a000018' '00000000' '00060010' '0f170000' '00010008' '0a000001'),
                            'ASAP: invalid ASAP_SERVER_ANNOUNCE message: holds UDP_Transport, '
                            'not SCTP and TCP transports', ('wireshark',))
        self.assertVerdicts(enrp, bytes.fromhex('04000018' '00000001' '00000002' '0002' '0000' '00090008')
                            + b'abcd', 'ENRP: invalid update action: 0x0002', ('wireshark',))

    def test_http(self) -> None:
        """A fixed entry and a callable one of HTTP/1, and a refusing entry of HTTP/2."""
        from pcapkit.utilities.exceptions import ProtocolError

        httpv1, httpv2 = load('httpv1', 'HTTPv1'), load('httpv2', 'HTTPv2')
        self.assertVerdicts(httpv1, b'HTTP/1.1 600 X\r\n\r\n', 'HTTP: invalid status code: 600', ENGINES[1:])
        self.assertVerdicts(httpv1, b'GET / HTTP/1.1\r\nHost: x\r\nfoo\r\n\r\n',
                            "HTTP: field line with no colon: b'foo'", ENGINES[1:])

        raw = bytes.fromhex('000003' '04' '00' '00000000' '000000')
        warned = 'HTTP/2: [Type 4] invalid length: 3, not a multiple of 6'
        with mimic(None):
            with collect_protocol_warnings() as caught:
                httpv2(raw, len(raw))
            self.assertEqual(caught, [warned])
        for value in ENGINES[1:]:
            with self.subTest(mimic=value), mimic(value), \
                    self.assertRaisesRegex(ProtocolError, f'^{re.escape(warned)}$'):
                httpv2(raw, len(raw))

    def test_http_base_registry_member(self) -> None:
        """The base whose ``_conform`` the members share answers TCP port 80."""
        from pcapkit.const.reg.apptype.tcp import TCP

        self.assertIs(load('http', 'HTTP').index_member(), TCP.http)


if __name__ == '__main__':
    unittest.main()
