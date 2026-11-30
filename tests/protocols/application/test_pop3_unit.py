# -*- coding: utf-8 -*-
"""POP3 over TCP port 110 (#2964).

A segment reads as a response (RFC 1939, section 3), a server challenge (RFC 5034,
section 4), a command (RFC 2449, section 3), or the end of a multi-line response,
and rebuilds byte for byte. The examples are the RFCs' own.

"""
from __future__ import annotations

import struct
import unittest
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): hand-picked round-trip cases, not a sweep.
__tier__ = 'ALL'

#: Pipelined commands and responses (RFC 2449, section 6.6), and a status line
#: with more lines but no end, which one segment reads as none of them.
PIPELINED = (b'STAT\r\nLIST\r\n', b'+OK\r\n+OK\r\n', b'+OK 2 messages\r\n1 120\r\n')


class POP3TestCase(unittest.TestCase):
    """Shared assertions."""

    def assertRoundTrip(self, raw: 'bytes') -> 'Any':  # pylint: disable=invalid-name
        """Parse ``raw``, check it rebuilds from its data model, and return the layer."""
        from pcapkit.protocols.application.pop3.protocol import POP3

        pop3 = POP3(raw)
        self.assertEqual(POP3.from_data(pop3.info).data, raw)
        self.assertEqual(POP3.from_data(pop3.info.to_dict()).data, raw)
        return pop3

    def assertMakes(self, raw: 'bytes', **fields: 'Any') -> 'None':  # pylint: disable=invalid-name
        """Check ``fields`` make ``raw``, which parses and rebuilds as made."""
        from pcapkit.protocols.application.pop3.protocol import POP3

        self.assertEqual(POP3.from_fields(**fields).data, raw)
        self.assertRoundTrip(raw)

    def assertRefuses(self, **fields: 'Any') -> 'None':  # pylint: disable=invalid-name
        """Check ``fields`` make nothing."""
        from pcapkit.protocols.application.pop3.protocol import POP3
        from pcapkit.utilities.exceptions import ProtocolError

        with self.subTest(fields=fields), self.assertRaises(ProtocolError):
            POP3.from_fields(**fields)

    def assertReadsOn(self, raw: 'bytes') -> 'Any':  # pylint: disable=invalid-name
        """Check ``raw`` breaks a format or value rule, so reads on with a warning (#3269)."""
        from pcapkit.protocols.application.pop3.protocol import POP3
        from pcapkit.utilities.warnings import ProtocolWarning

        with self.subTest(raw=raw[:16]), self.assertWarns(ProtocolWarning):
            pop3 = POP3(raw)
        self.assertEqual(pop3.data, raw)
        return pop3


class POP3ResponseTests(POP3TestCase):
    """A status line, alone or opening a multi-line response (RFC 1939, section 3)."""

    def test_single_line(self) -> None:
        from pcapkit.protocols.application.pop3.protocol import Status, Type

        for raw, status, text in (
                # RFC 1939, section 4: the greeting, with APOP's timestamp
                (b'+OK POP3 server ready <1896.697170952@dbc.mtview.ca.us>\r\n', Status.OK,
                 'POP3 server ready <1896.697170952@dbc.mtview.ca.us>'),
                (b'+OK 2 320\r\n', Status.OK, '2 320'),
                (b'-ERR no such message, only 2 messages in maildrop\r\n', Status.ERR,
                 'no such message, only 2 messages in maildrop'),
                (b'+OK\r\n', Status.OK, None),
                (b'-ERR \r\n', Status.ERR, ''),
                (b'+OK  two spaces\r\n', Status.OK, ' two spaces')):
            with self.subTest(raw=raw):
                info = self.assertRoundTrip(raw).info
                self.assertEqual((info.type, info.status, info.text, info.code, info.lines, info.body),
                                 (Type.RESPONSE, status, text, None, None, None))

    def test_multi_line(self) -> None:
        """RFC 1939, sections 5 and 7: the LIST and UIDL examples, and byte-stuffing."""
        for raw, lines, body in (
                (b'+OK 2 messages (320 octets)\r\n1 120\r\n2 200\r\n.\r\n', (b'1 120', b'2 200'),
                 (b'1 120', b'2 200')),
                (b'+OK\r\n1 whqtswO00WBw418f9t5JxYwZ\r\n2 QhdPYR:00WBw1Ph7x7\r\n.\r\n',
                 (b'1 whqtswO00WBw418f9t5JxYwZ', b'2 QhdPYR:00WBw1Ph7x7'),
                 (b'1 whqtswO00WBw418f9t5JxYwZ', b'2 QhdPYR:00WBw1Ph7x7')),
                (b'+OK 0 messages\r\n.\r\n', (), ()),
                (b'+OK 120 octets\r\n..dot\r\n\r\n.unstuffed\r\n\xff\r\n.\r\n',
                 (b'..dot', b'', b'.unstuffed', b'\xff'), (b'.dot', b'', b'unstuffed', b'\xff'))):
            with self.subTest(raw=raw):
                info = self.assertRoundTrip(raw).info
                self.assertEqual((info.lines, info.body), (lines, body))

    def test_response_codes(self) -> None:
        """RFC 2449, section 8, and RFC 3206: a code opens the text, its levels split by ``/``."""
        from pcapkit.const.pop3.response_code import ResponseCode

        for raw, code in (
                (b'-ERR [IN-USE] Do you have another POP session running?\r\n', ResponseCode.IN_USE),
                (b'-ERR [SYS/TEMP] Disk full\r\n', ResponseCode.SYS_TEMP),
                (b'-ERR [sys/perm]\r\n', ResponseCode.SYS_PERM),
                # a client ignores the levels it does not know
                (b'-ERR [AUTH/BAD-SECRET] no\r\n', ResponseCode.AUTH),
                (b'+OK [IN-USE]x\r\n', ResponseCode.IN_USE)):
            with self.subTest(raw=raw):
                info = self.assertRoundTrip(raw).info
                self.assertIs(info.code, code)
                self.assertEqual(info.text, raw[raw.index(b' ') + 1:-2].decode())

        info = self.assertRoundTrip(b'-ERR [X-LOCAL/A] no\r\n').info
        self.assertEqual((info.code.name, str(info.code)), ('X-LOCAL/A', 'X-LOCAL/A'))
        for raw in (b'-ERR [] no\r\n', b'-ERR [A B] no\r\n', b'-ERR [A//B] no\r\n', b'-ERR no [IN-USE]\r\n',
                    b'-ERR  [IN-USE] no\r\n'):
            with self.subTest(raw=raw):
                self.assertIsNone(self.assertRoundTrip(raw).info.code)

    def test_utf8_text(self) -> None:
        """RFC 6856, section 3.2: text after LANG is UTF-8; other octets warn, and a CR or LF is refused."""
        from pcapkit.protocols.application.pop3.protocol import POP3
        from pcapkit.utilities.exceptions import ProtocolError

        # RFC 6856, section 3.3's example, with a word beyond ASCII added
        self.assertEqual(self.assertRoundTrip('+OK es Idioma cambiado a español\r\n'.encode()).info.text,
                         'es Idioma cambiado a español')
        self.assertEqual(self.assertReadsOn(b'+OK \xe9t\xe9\r\n').info.text, b'\xe9t\xe9')
        for raw in (b'-ERR a\rb\r\n', b'-ERR a\nb\r\n'):
            with self.subTest(raw=raw), self.assertRaises(ProtocolError):
                POP3(raw)

    def test_status_line_length(self) -> None:
        """RFC 2449, section 4: 512 octets, CRLF included."""
        longest = b'+OK ' + b'x' * 506 + b'\r\n'
        self.assertEqual(len(longest), 512)
        self.assertRoundTrip(longest)
        self.assertRoundTrip(longest[:-2] + b'\r\n.\r\n')
        self.assertReadsOn(b'+OK ' + b'x' * 507 + b'\r\n')

    def test_make(self) -> None:
        from pcapkit.protocols.application.pop3.protocol import Status

        self.assertMakes(b'+OK\r\n', status=Status.OK)
        self.assertMakes(b'-ERR \r\n', status='-ERR', text='')
        self.assertMakes(b'-ERR [IN-USE] busy\r\n', status=Status.ERR, text=b'[IN-USE] busy')
        self.assertMakes('+OK é\r\n'.encode(), status='+OK', text='é')
        self.assertMakes(b'+OK 1\r\na\r\n..b\r\n.\r\n', status='+OK', text='1', lines=[b'a', bytearray(b'..b')])
        self.assertMakes(b'+OK\r\n.\r\n', status='+OK', lines=())

    def test_make_refuses_what_would_not_read_back(self) -> None:
        for fields in ({'status': 'OK'}, {'status': '+ok'}, {'status': '+'}, {'status': 1},
                       {'status': '+OK', 'text': 'a\r\nb'}, {'status': '+OK', 'text': b'\xff'},
                       {'status': '+OK', 'text': 42}, {'status': '+OK', 'text': 'x' * 507},
                       {'status': '+OK', 'text': '\udc80'},
                       {'status': '+OK', 'lines': [b'.']}, {'status': '+OK', 'lines': [b'a\r\nb']},
                       {'status': '+OK', 'lines': ['text']}, {'status': '+OK', 'lines': 5}):
            self.assertRefuses(**fields)


class POP3ChallengeTests(POP3TestCase):
    """A server challenge of the AUTH command (RFC 5034, section 4)."""

    def test_challenges(self) -> None:
        from pcapkit.protocols.application.pop3.protocol import Type

        # RFC 5034, section 6: the empty challenge, then a GSSAPI one
        for raw, challenge in ((b'+ \r\n', ''), (b'+ YGgGCSqGSIb3EgECAgIAb1kwV6ADAgEFoQMCAQ+iSzBJoAMC\r\n',
                                                  'YGgGCSqGSIb3EgECAgIAb1kwV6ADAgEFoQMCAQ+iSzBJoAMC'),
                               (b'+ YQ==\r\n', 'YQ=='), (b'+ YWI=\r\n', 'YWI=')):
            with self.subTest(raw=raw):
                info = self.assertRoundTrip(raw).info
                self.assertEqual((info.type, info.challenge), (Type.CHALLENGE, challenge))

    def test_refused(self) -> None:
        from pcapkit.protocols.application.pop3.protocol import POP3
        from pcapkit.utilities.exceptions import ProtocolError

        for raw in (b'+\r\n', b'+ YQ==\r\n+ YQ==\r\n'):
            with self.subTest(raw=raw), self.assertRaises(ProtocolError):
                POP3(raw)

    def test_not_base64(self) -> None:
        """RFC 5034, section 4: a challenge after ``+`` and a single SP that is not Base64 warns."""
        for raw, challenge in ((b'+ abc\r\n', 'abc'), (b'+ YQ=\r\n', 'YQ='), (b'+  YQ==\r\n', ' YQ==')):
            self.assertEqual(self.assertReadsOn(raw).info.challenge, challenge)

    def test_make(self) -> None:
        self.assertMakes(b'+ \r\n', challenge='')
        self.assertMakes(b'+ YQ==\r\n', challenge=b'YQ==')
        for challenge in ('abc', 'é', 42, 'YQ==\r\n+ YQ=='):
            self.assertRefuses(challenge=challenge)


class POP3CommandTests(POP3TestCase):
    """A keyword and its parameters (RFC 1939, section 3; RFC 2449, section 3)."""

    def test_commands(self) -> None:
        from pcapkit.const.pop3.command import Command
        from pcapkit.protocols.application.pop3.protocol import Type

        for raw, cmmd, args in (
                (b'USER mrose\r\n', Command.USER, ('mrose',)),
                (b'PASS secret\r\n', Command.PASS, ('secret',)),
                (b'APOP mrose c4c9334bac560ecc979e58001b3e22fb\r\n', Command.APOP,
                 ('mrose', 'c4c9334bac560ecc979e58001b3e22fb')),
                (b'STAT\r\n', Command.STAT, ()),
                (b'TOP 1 10\r\n', Command.TOP, ('1', '10')),
                (b'uidl 2\r\n', Command.UIDL, ('2',)),
                (b'CAPA\r\n', Command.CAPA, ()),
                (b'STLS\r\n', Command.STLS, ()),
                (b'AUTH PLAIN dGVzdAB0ZXN0AHRlc3Q=\r\n', Command.AUTH, ('PLAIN', 'dGVzdAB0ZXN0AHRlc3Q=')),
                (b'UTF8\r\n', Command.UTF8, ()),
                (b'LANG *\r\n', Command.LANG, ('*',))):
            with self.subTest(raw=raw):
                info = self.assertRoundTrip(raw).info
                self.assertEqual((info.type, info.cmmd, info.args, info.raw_cmmd),
                                 (Type.COMMAND, cmmd, args, raw.split(b'\r\n')[0].split(b' ')[0]))

    def test_a_keyword_no_rfc_defines(self) -> None:
        from pcapkit.const.pop3.command import Command

        info = self.assertRoundTrip(b'Xtnd XLIST\r\n').info
        self.assertEqual((info.cmmd.name, str(info.cmmd), info.args), ('XTND', 'Xtnd', ('XLIST',)))
        self.assertNotIn('XTND', Command.__members__)

    def test_utf8_parameters(self) -> None:
        """RFC 6856, section 2.2: USER, PASS and APOP alone take UTF-8."""
        for raw, args in (('USER josé\r\n'.encode(), ('josé',)), ('PASS clé\r\n'.encode(), ('clé',)),
                          ('APOP josé 0123\r\n'.encode(), ('josé', '0123'))):
            with self.subTest(raw=raw):
                self.assertEqual(self.assertRoundTrip(raw).info.args, args)
        # A parameter not in its encoding warns and keeps its octets (#3269).
        for raw in ('LIST é\r\n'.encode(), b'USER \xe9\r\n', b'Xtnd \xc3\xa9\r\n'):
            self.assertEqual(self.assertReadsOn(raw).info.args, (raw[5:-2],))

    def test_command_length(self) -> None:
        """RFC 2449, section 4: 255 octets, CRLF included."""
        longest = b'USER ' + b'x' * 248 + b'\r\n'
        self.assertEqual(len(longest), 255)
        self.assertRoundTrip(longest)
        self.assertReadsOn(b'USER ' + b'x' * 249 + b'\r\n')

    def test_refused(self) -> None:
        from pcapkit.protocols.application.pop3.protocol import POP3
        from pcapkit.utilities.exceptions import ProtocolError

        for raw in (b'US\r\n', b'USERS\r\n', b'USER  mrose\r\n', b'USER mrose \r\n', b'STAT \r\n',
                    b'USER\tmrose\r\n', b'US\x00R\r\n'):
            with self.subTest(raw=raw), self.assertRaises(ProtocolError):
                POP3(raw)

    def test_make(self) -> None:
        from pcapkit.const.pop3.command import Command

        self.assertMakes(b'QUIT\r\n', cmmd=Command.QUIT)
        self.assertMakes(b'USER mrose\r\n', cmmd='USER', args='mrose')
        self.assertMakes(b'top 1 10\r\n', cmmd=Command.TOP, raw_cmmd=b'top', args=['1', b'10'])
        self.assertMakes('USER josé\r\n'.encode(), cmmd='USER', args=('josé',))
        # A raw keyword that is not the keyword in another case is ignored.
        self.assertMakes(b'NOOP\r\n', cmmd='NOOP', raw_cmmd=b'QUIT')

    def test_make_refuses_what_would_not_read_back(self) -> None:
        for fields in ({'cmmd': 42}, {'cmmd': 'QU'}, {'cmmd': 'QUITS'}, {'cmmd': '+OK'}, {'cmmd': '-ERR'},
                       {'cmmd': 'USER', 'args': 'a b'}, {'cmmd': 'USER', 'args': ''},
                       {'cmmd': 'USER', 'args': [42]}, {'cmmd': 'USER', 'args': 42},
                       {'cmmd': 'LIST', 'args': 'é'}, {'cmmd': 'USER', 'args': 'a\r\nQUIT'},
                       {'cmmd': 'USER', 'args': 'x' * 249}):
            self.assertRefuses(**fields)


class POP3TailTests(POP3TestCase):
    """The end of a multi-line response an earlier segment opened (RFC 1939, section 3)."""

    def test_tails(self) -> None:
        from pcapkit.protocols.application.pop3.protocol import Type

        for raw, lines, body in ((b'Subject: hi\r\n\r\n..dot\r\nbody\r\n.\r\n',
                                  (b'Subject: hi', b'', b'..dot', b'body'), (b'Subject: hi', b'', b'.dot', b'body')),
                                 (b'.\r\n', (), ()),
                                 (b'+ YQ==\r\n.\r\n', (b'+ YQ==',), (b'+ YQ==',))):
            with self.subTest(raw=raw):
                info = self.assertRoundTrip(raw).info
                self.assertEqual((info.type, info.lines, info.body), (Type.TAIL, lines, body))

    def test_make(self) -> None:
        self.assertMakes(b'a\r\n..b\r\n.\r\n', lines=[b'a', bytearray(b'..b')])
        self.assertMakes(b'.\r\n', lines=())
        self.assertMakes(b'a\rb\n\r\n.\r\n', lines=[b'a\rb\n'])
        for lines in ([b'.'], [b'a\r\nb'], ['text'], [b'+OK hi'], [b'-ERR'], 42):
            self.assertRefuses(lines=lines)


class POP3RefusalTests(POP3TestCase):
    """What no response, challenge, command or end of a multi-line response reads as."""

    def test_refused(self) -> None:
        from pcapkit.protocols.application.pop3.protocol import POP3
        from pcapkit.utilities.exceptions import ProtocolError

        for raw in (b'STAT', b'\r\n', b'Hello there\r\nHow are you\r\n', b'a\r\n.\r\nSTAT\r\n',
                    b'+OK\r\na\r\n.\r\n.\r\n', *PIPELINED):
            with self.subTest(raw=raw), self.assertRaises(ProtocolError):
                POP3(raw)

    def test_make_takes_one_kind(self) -> None:
        for fields in ({}, {'status': '+OK', 'cmmd': 'QUIT'}, {'status': '+OK', 'challenge': ''},
                       {'status': '+OK', 'args': 'x'}, {'challenge': '', 'lines': []},
                       {'challenge': '', 'text': 'x'}, {'cmmd': 'QUIT', 'text': 'x'},
                       {'cmmd': 'QUIT', 'lines': []}, {'lines': [], 'args': 'x'}, {'text': 'x'},
                       {'args': 'x'}, {'raw_cmmd': b'QUIT'}):
            self.assertRefuses(**fields)

    def test_from_data_without_a_type(self) -> None:
        from pcapkit.protocols.application.pop3.protocol import POP3
        from pcapkit.utilities.exceptions import ProtocolError

        with self.assertRaises(ProtocolError):
            POP3.from_data({'args': ('x',)})


class POP3DispatchTests(POP3TestCase):
    """TCP port 110 (RFC 1939, section 3) dispatches to POP3."""

    @staticmethod
    def _segment(payload: 'bytes', port: 'int' = 110) -> 'bytes':
        return struct.pack('!HHIIBBHHH', 40000, port, 1, 0, 5 << 4, 0x18, 65535, 0, 0) + payload

    def test_port(self) -> None:
        from pcapkit.protocols.transport.tcp.protocol import TCP

        for payload in (b'+OK POP3 server ready\r\n', b'USER mrose\r\n', b'+ \r\n',
                        b'+OK 1 messages\r\n1 120\r\n.\r\n', b'body\r\n.\r\n'):
            with self.subTest(payload=payload):
                tcp = TCP(self._segment(payload))
                self.assertEqual(str(tcp.protochain), 'TCP:POP3')
                self.assertEqual(TCP.from_data(tcp.info).data, self._segment(payload))

    def test_refused_segment_keeps_the_error(self) -> None:
        from pcapkit.protocols.transport.tcp.protocol import TCP

        for payload in (b'\x16\x03\x01\x00\x05hello', *PIPELINED):
            with self.subTest(payload=payload):
                tcp = TCP(self._segment(payload))
                self.assertEqual(str(tcp.protochain), 'TCP:Raw')
                self.assertIn('POP3', str(tcp.payload.info.error))
                self.assertEqual(TCP.from_data(tcp.info).data, self._segment(payload))


class POP3ProtocolTests(unittest.TestCase):
    """The class's own members, and its enumerations."""

    def test_members(self) -> None:
        from pcapkit.protocols.application.pop3.protocol import POP3, Status, Type
        from pcapkit.utilities.exceptions import UnsupportedCall

        pop3 = POP3(b'QUIT\r\n')
        self.assertEqual((pop3.name, pop3.layer, POP3.id(), POP3.__index__()),
                         ('Post Office Protocol - Version 3', 'Application', ('POP3',), 110))
        with self.assertRaises(UnsupportedCall):
            _ = pop3.length
        self.assertEqual([(member.name, member.value) for member in Type],
                         [('COMMAND', 'command'), ('RESPONSE', 'response'), ('CHALLENGE', 'challenge'),
                          ('TAIL', 'tail')])
        self.assertEqual([(member.name, member.value) for member in Status], [('OK', '+OK'), ('ERR', '-ERR')])

    def test_command_lookup_ignores_case(self) -> None:
        """RFC 1939, section 3: keywords are not case-sensitive."""
        from pcapkit.const.pop3.command import Command
        from pcapkit.utilities.exceptions import EnumKeyError, EnumValueError

        self.assertIs(Command.get('user'), Command.USER)
        self.assertIs(Command('Retr'), Command.RETR)
        self.assertIs(Command.get(b'x', 'STAT'), Command.STAT)
        with self.assertRaises(EnumKeyError):
            Command.get('xtnd')
        with self.assertRaises(EnumValueError):
            Command.get(1)
        with self.assertRaises(ValueError):
            Command(1)
        self.assertIsNone(Command._validate_value('NOOP'))  # pylint: disable=protected-access

    def test_response_code_lookup(self) -> None:
        """RFC 2449, section 8: read case-insensitively, unknown levels ignored."""
        from pcapkit.const.pop3.response_code import ResponseCode
        from pcapkit.utilities.exceptions import EnumKeyError, EnumValueError

        self.assertIs(ResponseCode.get('in-use'), ResponseCode.IN_USE)
        self.assertIs(ResponseCode('Sys/Temp'), ResponseCode.SYS_TEMP)
        self.assertIs(ResponseCode('LOGIN-DELAY/300'), ResponseCode.LOGIN_DELAY)
        self.assertIs(ResponseCode.get(b'x', 'UTF8'), ResponseCode.UTF8)
        self.assertEqual(ResponseCode('SYS').name, 'SYS')
        self.assertNotIn('SYS', ResponseCode.__members__)
        with self.assertRaises(EnumKeyError):
            ResponseCode.get('sys/temp/disk')
        for value in ('', 'A B', 'A//B', 'A]', '/A', 1):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    ResponseCode(value)
                with self.assertRaises(EnumValueError):
                    ResponseCode._validate_value(value)  # pylint: disable=protected-access
        self.assertIsNone(ResponseCode._validate_value('AUTH'))  # pylint: disable=protected-access


if __name__ == '__main__':
    unittest.main()
