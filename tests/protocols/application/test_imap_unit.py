# -*- coding: utf-8 -*-
"""IMAP over TCP port 143 (#2972).

A layer reads as a command, a status response, server data, a command
continuation request or a client's continuation line (RFC 9051, section 2.2),
each with the literals it frames (RFC 9051, section 4.3; RFC 7888), and
rebuilds byte for byte. Further messages in a segment chain as further layers;
what opens no whole message stays raw.

"""
from __future__ import annotations

import struct
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import mimic

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): hand-picked round-trip cases, not a sweep.
__tier__ = 'ALL'

#: RFC 9051, section 6.2.3: a LOGIN whose two arguments are literals.
LOGIN = b'A001 LOGIN {11}\r\nFRED FOOBAR {7}\r\nfat man\r\n'

#: RFC 9051, section 6.3.2: the responses to a SELECT.
SELECT = (b'* 172 EXISTS\r\n* OK [UIDVALIDITY 3857529045] UIDs valid\r\n'
          b'A142 OK [READ-WRITE] SELECT completed\r\n')

#: A FETCH response with a message's header as a literal.
FETCH = b'* 12 FETCH (BODY[HEADER] {15}\r\nSubject: hi\r\n\r\n)\r\n'


class IMAPTestCase(unittest.TestCase):
    """Shared assertions."""

    def assertRoundTrip(self, raw: 'bytes') -> 'Any':  # pylint: disable=invalid-name
        """Parse ``raw``, check it rebuilds from its data model, and return the layer."""
        from pcapkit.protocols.application.imap.protocol import IMAP

        imap = IMAP(raw)
        self.assertEqual(IMAP.from_data(imap.info).data, raw)
        self.assertEqual(IMAP.from_data(imap.info.to_dict()).data, raw)
        return imap

    def assertClean(self, raw: 'bytes') -> 'Any':  # pylint: disable=invalid-name
        """Check ``raw`` reads and rebuilds without a warning, and return the layer."""
        with self.subTest(raw=raw[:32]), warnings.catch_warnings():
            warnings.simplefilter('error')
            return self.assertRoundTrip(raw)

    def assertMakes(self, raw: 'bytes', **fields: 'Any') -> 'None':  # pylint: disable=invalid-name
        """Check ``fields`` make ``raw``, which parses and rebuilds as made."""
        from pcapkit.protocols.application.imap.protocol import IMAP

        with self.subTest(fields=fields):
            self.assertEqual(IMAP.from_fields(**fields).data, raw)
            self.assertClean(raw)

    def assertRefuses(self, **fields: 'Any') -> 'None':  # pylint: disable=invalid-name
        """Check ``fields`` make nothing."""
        from pcapkit.protocols.application.imap.protocol import IMAP
        from pcapkit.utilities.exceptions import ProtocolError

        with self.subTest(fields=fields), self.assertRaises(ProtocolError):
            IMAP.from_fields(**fields)

    def assertNotRead(self, raw: 'bytes') -> 'None':  # pylint: disable=invalid-name
        """Check ``raw`` opens no whole message."""
        from pcapkit.protocols.application.imap.protocol import IMAP
        from pcapkit.utilities.exceptions import ProtocolError

        with self.subTest(raw=raw[:32]), self.assertRaises(ProtocolError):
            IMAP(raw)

    def assertReadsOn(self, raw: 'bytes', message: 'str') -> 'Any':  # pylint: disable=invalid-name
        """Check ``raw`` breaks the rule ``message`` names, so reads on with a warning."""
        from pcapkit.protocols.application.imap.protocol import IMAP
        from pcapkit.utilities.warnings import ProtocolWarning

        with self.subTest(raw=raw[:32]):
            with self.assertWarnsRegex(ProtocolWarning, message):
                imap = IMAP(raw)
            self.assertEqual(imap.data, raw)
            with self.assertWarnsRegex(ProtocolWarning, message):
                self.assertEqual(IMAP.from_data(imap.info).data, raw)
        return imap


class IMAPCommandTests(IMAPTestCase):
    """A command, its tag and its name (RFC 9051, section 2.2.1)."""

    def test_commands(self) -> None:
        from pcapkit.const.imap.command import Command
        from pcapkit.protocols.application.imap.protocol import Type

        for raw, tag, cmmd, raw_cmmd, args in (
                (b'a001 LOGIN SMITH SESAME\r\n', 'a001', Command.LOGIN, b'LOGIN', 'SMITH SESAME'),
                (b'A142 SELECT INBOX\r\n', 'A142', Command.SELECT, b'SELECT', 'INBOX'),
                (b'abcd capability\r\n', 'abcd', Command.CAPABILITY, b'capability', None),
                (b'a1 Uid FETCH 1:* (FLAGS)\r\n', 'a1', Command.UID, b'Uid', 'FETCH 1:* (FLAGS)'),
                (b'a1 LSUB "" "*"\r\n', 'a1', Command.LSUB, b'LSUB', '"" "*"'),
                (b'a1 ENABLE UTF8=ACCEPT\r\n', 'a1', Command.ENABLE, b'ENABLE', 'UTF8=ACCEPT'),
                (b'a1 SELECT \xe2\x9c\x93\r\n', 'a1', Command.SELECT, b'SELECT', '✓'),
                (b'a1 NOOP \r\n', 'a1', Command.NOOP, b'NOOP', '')):
            info = self.assertClean(raw).info
            self.assertEqual((info.type, info.tag, info.cmmd, info.raw_cmmd, info.args, info.literals),
                             (Type.COMMAND, tag, cmmd, raw_cmmd, args, ()))

    def test_an_unregistered_command(self) -> None:
        info = self.assertClean(b'a1 XAPPLEPUSHSERVICE aps-version 2\r\n').info
        self.assertEqual((info.cmmd.name, info.cmmd.value, info.raw_cmmd),
                         ('XAPPLEPUSHSERVICE', 'XAPPLEPUSHSERVICE', b'XAPPLEPUSHSERVICE'))

    def test_a_tagged_preauth_or_bye_is_a_command(self) -> None:
        """Only OK, NO and BAD complete a command (RFC 9051, section 7.1)."""
        from pcapkit.protocols.application.imap.protocol import Type

        for raw in (b'a1 PREAUTH x\r\n', b'a1 BYE\r\n'):
            self.assertEqual(self.assertClean(raw).info.type, Type.COMMAND)

    def test_literals(self) -> None:
        """RFC 9051, section 4.3: a literal is announced at the end of its line."""
        from pcapkit.protocols.application.imap.protocol import LiteralType

        literals = self.assertClean(LOGIN).info.literals
        self.assertEqual([(item.type, item.size, item.data, item.text) for item in literals],
                         [(LiteralType.SYNC, 11, b'FRED FOOBAR', ' {7}'), (LiteralType.SYNC, 7, b'fat man', '')])

        literals = self.assertClean(b'A001 LOGIN {11+}\r\nFRED FOOBAR {7+}\r\nfat man\r\n').info.literals
        self.assertEqual([(item.type, item.size) for item in literals],
                         [(LiteralType.NON_SYNC, 11), (LiteralType.NON_SYNC, 7)])

        for raw, kind in ((b'a1 APPEND INBOX ~{3}\r\na\x00b\r\n', LiteralType.LITERAL8),
                          (b'a1 APPEND INBOX ~{3+}\r\na\x00b\r\n', LiteralType.LITERAL8_NON_SYNC)):
            (item,) = self.assertClean(raw).info.literals
            self.assertEqual((item.type, item.size, item.data, item.text), (kind, 3, b'a\x00b', ''))

    def test_literal_octets_are_kept_undecoded(self) -> None:
        """A literal may hold CR LF and octets that are not UTF-8."""
        (item,) = self.assertClean(b'a1 APPEND INBOX {6}\r\na\r\n\xff\r\n (x)\r\n').info.literals
        self.assertEqual((item.data, item.text), (b'a\r\n\xff\r\n', ' (x)'))
        (item,) = self.assertClean(b'a1 LOGIN {0}\r\n x\r\n').info.literals
        self.assertEqual((item.size, item.data, item.text), (0, b'', ' x'))

    def test_a_pending_literal(self) -> None:
        """The octets of a literal announced at the end of the segment are yet to come."""
        from pcapkit.protocols.application.imap.protocol import LiteralType

        for raw, size in ((b'A001 LOGIN {11}\r\n', 11), (b'A001 LOGIN {11}\r\nFRED FOOBAR {7}\r\n', 7)):
            imap = self.assertClean(raw)
            last = imap.info.literals[-1]
            self.assertEqual((last.type, last.size, last.data, last.text), (LiteralType.SYNC, size, None, None))
            self.assertEqual(imap.length, len(raw))

    def test_refused(self) -> None:
        """No CRLF, a CR or LF alone, a cut literal, or a line of no command."""
        for raw in (b'a1 NOOP', b'a1 NOOP\n', b'a1 NOOP\r', b'a1 NO\rOP\r\n', b'a1 NOOP x\ny\r\n',
                    b'a1  NOOP\r\n', b'a+1 NOOP\r\n', b'"a" NOOP\r\n', b'{3} x\r\n', b'a1 NO(OP\r\n',
                    b'a1 LOGIN {5}\r\nab', b'a1 LOGIN {2}\r\nab', b'a1 LOGIN {2}\r\nab x',
                    b'a1 LOGIN {2}\r\nab x\ny\r\n', b'\x01\x02\r\n', b'a1 X {' + b'9' * 5000 + b'}\r\n'):
            self.assertNotRead(raw)


class IMAPResponseTests(IMAPTestCase):
    """Status responses, server data and continuation requests (RFC 9051, section 7)."""

    def test_status_responses(self) -> None:
        from pcapkit.const.imap.response_code import ResponseCode
        from pcapkit.protocols.application.imap.protocol import Status, Type

        for raw, tag, status, raw_status, text, code, code_args in (
                (b'* OK [CAPABILITY IMAP4rev2 STARTTLS AUTH=GSSAPI] Server ready\r\n', None, Status.OK, b'OK',
                 '[CAPABILITY IMAP4rev2 STARTTLS AUTH=GSSAPI] Server ready', ResponseCode.CAPABILITY,
                 'IMAP4rev2 STARTTLS AUTH=GSSAPI'),
                (b'A142 OK [READ-WRITE] SELECT completed\r\n', 'A142', Status.OK, b'OK',
                 '[READ-WRITE] SELECT completed', ResponseCode.READ_WRITE, None),
                (b'a1 no LOGIN failed\r\n', 'a1', Status.NO, b'no', 'LOGIN failed', None, None),
                (b'a1 BAD \r\n', 'a1', Status.BAD, b'BAD', '', None, None),
                (b'* BYE Autologout; idle for too long\r\n', None, Status.BYE, b'BYE',
                 'Autologout; idle for too long', None, None),
                (b'* PREAUTH IMAP4rev2 server logged in as Smith\r\n', None, Status.PREAUTH, b'PREAUTH',
                 'IMAP4rev2 server logged in as Smith', None, None),
                (b'* OK [ALERT]\r\n', None, Status.OK, b'OK', '[ALERT]', None, None),
                (b'* NO [ALERT] \xc3\xa9\r\n', None, Status.NO, b'NO', '[ALERT] \xe9', ResponseCode.ALERT, None)):
            info = self.assertClean(raw).info
            self.assertEqual((info.type, info.tag, info.status, info.raw_status, info.text, info.code,
                              info.code_args), (Type.STATUS, tag, status, raw_status, text, code, code_args))

    def test_an_unregistered_response_code(self) -> None:
        info = self.assertClean(b'* OK [x-Foo 1 2] hi\r\n').info
        self.assertEqual((info.code.name, info.code.value, info.code_args), ('X-FOO', 'x-Foo', '1 2'))

    def test_server_data(self) -> None:
        from pcapkit.protocols.application.imap.protocol import Type

        for raw, number, name, args in (
                (b'* 172 EXISTS\r\n', 172, 'EXISTS', None), (b'* 0 EXISTS\r\n', 0, 'EXISTS', None),
                (b'* 4294967295 EXPUNGE\r\n', 2 ** 32 - 1, 'EXPUNGE', None),
                (b'* CAPABILITY IMAP4rev2 IDLE\r\n', None, 'CAPABILITY', 'IMAP4rev2 IDLE'),
                (b'* LIST () "/" INBOX\r\n', None, 'LIST', '() "/" INBOX'),
                (b'* search 2 3\r\n', None, 'search', '2 3'),
                (b'* ENABLED\r\n', None, 'ENABLED', None)):
            info = self.assertClean(raw).info
            self.assertEqual((info.type, info.number, info.name, info.args, info.literals),
                             (Type.SERVER_DATA, number, name, args, ()))

    def test_a_count_with_leading_zeros(self) -> None:
        """RFC 9051, section 9: the ``number`` leading ``EXISTS``, and ``RECENT`` in RFC 3501, is ``1*DIGIT``."""
        for raw, number, raw_number in ((b'* 007 EXISTS\r\n', 7, b'007'), (b'* 00 EXISTS\r\n', 0, b'00'),
                                        (b'* 010 Recent\r\n', 10, b'010'), (b'* 7 EXISTS\r\n', 7, b'7'),
                                        (b'* ' + b'0' * 5000 + b'7 EXISTS\r\n', 7, b'0' * 5000 + b'7')):
            info = self.assertClean(raw).info
            self.assertEqual((info.number, info.raw_number, info.args), (number, raw_number, None))
        self.assertIsNone(self.assertClean(b'* CAPABILITY IMAP4rev2\r\n').info.raw_number)

    def test_server_data_literals(self) -> None:
        from pcapkit.protocols.application.imap.protocol import LiteralType

        info = self.assertClean(FETCH).info
        self.assertEqual((info.number, info.name, info.args), (12, 'FETCH', '(BODY[HEADER] {15}'))
        self.assertEqual([(item.type, item.size, item.data, item.text) for item in info.literals],
                         [(LiteralType.SYNC, 15, b'Subject: hi\r\n\r\n', ')')])
        (item,) = self.assertClean(b'* 1 FETCH (BINARY[1] ~{3}\r\na\x00b)\r\n').info.literals
        self.assertEqual((item.type, item.data, item.text), (LiteralType.LITERAL8, b'a\x00b', ')'))

    def test_continuation_requests(self) -> None:
        from pcapkit.const.imap.response_code import ResponseCode
        from pcapkit.protocols.application.imap.protocol import Type

        for raw, text, code in ((b'+ Ready for additional command text\r\n', 'Ready for additional command text', None),
                                (b'+ \r\n', '', None), (b'+ YGgGCSqGSIb3EgECAgIBAAD/////6jcyG4GE3KkTzmeTGE+i==\r\n',
                                                        'YGgGCSqGSIb3EgECAgIBAAD/////6jcyG4GE3KkTzmeTGE+i==', None),
                                (b'+ [ALERT] go\r\n', '[ALERT] go', ResponseCode.ALERT)):
            info = self.assertClean(raw).info
            self.assertEqual((info.type, info.text, info.code), (Type.CONTINUE_REQ, text, code))

    def test_refused(self) -> None:
        """Leading zeros before a name given no number, a name opening with no letter, or a cut literal."""
        for raw in (b'* 007 FLAGS (\\Seen)\r\n', b'* 007 EXISTSX\r\n', b'* 1 2EXISTS\r\n', b'*  OK\r\n', b'* \r\n',
                    b'* 1 FETCH (BODY[] {300}\r\nshort', b'* ' + b'1' * 5000 + b' EXISTS\r\n'):
            self.assertNotRead(raw)


class IMAPContinuationTests(IMAPTestCase):
    """A client's continuation line (RFC 9051, sections 6.2.2 and 6.3.13)."""

    def test_lines(self) -> None:
        from pcapkit.protocols.application.imap.protocol import Type

        for raw, line in ((b'DONE\r\n', 'DONE'), (b'dGVzdA==\r\n', 'dGVzdA=='), (b'dGVzdDE=\r\n', 'dGVzdDE='),
                          (b'*\r\n', '*'), (b'\r\n', '')):
            info = self.assertClean(raw).info
            self.assertEqual((info.type, info.line), (Type.CONTINUATION, line))

    def test_what_is_no_base64_is_refused(self) -> None:
        for raw in (b'abc\r\n', b'dGVzdA=\r\n', b'**\r\n', b'DONE \r\n'):
            self.assertNotRead(raw)


class IMAPConformanceTests(IMAPTestCase):
    """The format and value rules, which warn on a parse and refuse a construction."""

    def test_null_character(self) -> None:
        """RFC 9051, section 9: no NUL but in a ``literal8``."""
        self.assertReadsOn(b'a1 NOOP x\x00y\r\n', 'null character')
        self.assertReadsOn(b'* OK a\x00b\r\n', 'null character')
        imap = self.assertReadsOn(b'a1 LOGIN {3}\r\na\x00b\r\n', 'null character outside literal8')
        self.assertEqual(imap.info.literals[0].data, b'a\x00b')
        self.assertRefuses(tag='a1', cmmd='NOOP', args='x\x00y')
        self.assertRefuses(tag='a1', cmmd='LOGIN', args='{3}', literals=[(b'a\x00b', '')])

    def test_text_that_is_not_utf_8(self) -> None:
        imap = self.assertReadsOn(b'* OK \xff\r\n', 'not UTF-8')
        self.assertEqual(imap.info.text, b'\xff')
        imap = self.assertReadsOn(b'a1 LOGIN {1}\r\na \xff\r\n', 'not UTF-8')
        self.assertEqual(imap.info.literals[0].text, b' \xff')
        self.assertRefuses(status='OK', text=b'\xff')
        self.assertRefuses(name='CAPABILITY', args=b'\xff')

    def test_non_synchronizing_literal_in_server_data(self) -> None:
        """RFC 9051, section 4.3: a server MUST NOT send one."""
        self.assertReadsOn(b'* 1 FETCH (BODY[] {3+}\r\nabc)\r\n', 'non-synchronizing literal in server data')
        self.assertRefuses(name='FETCH', number=1, args='(BODY[] {3+}', literals=[(b'abc', ')')])

    def test_no_sp(self) -> None:
        """The ``continue-req`` and ``resp-cond-*`` grammars of RFC 9051, section 9."""
        imap = self.assertReadsOn(b'+\r\n', 'no SP after "\\+"')
        self.assertIsNone(imap.info.text)
        imap = self.assertReadsOn(b'a1 ok\r\n', "no SP after 'ok'")
        self.assertIsNone(imap.info.text)
        self.assertRefuses(type='continue_req')
        self.assertRefuses(status='OK', tag='a1')

    def test_a_message_number_that_is_no_nz_number(self) -> None:
        """RFC 9051, section 9: the ``nz-number`` leading ``EXPUNGE`` and ``FETCH`` has no zero, leading or alone."""
        for raw, number in ((b'* 007 FETCH (FLAGS ())\r\n', b'007'), (b'* 0 EXPUNGE\r\n', b'0'),
                            (b'* 01 expunge\r\n', b'01')):
            imap = self.assertReadsOn(raw, f'invalid number: {number.decode()!r} before .* is not an nz-number')
            self.assertEqual((imap.info.number, imap.info.raw_number), (int(number), number))
        self.assertClean(b'* 10 FETCH (FLAGS ())\r\n')
        self.assertRefuses(name='FETCH', number=7, raw_number=b'007', args='(FLAGS ())')
        self.assertRefuses(name='EXPUNGE', number=0)

    def test_numbers(self) -> None:
        """RFC 9051, section 9: a number is 32 bits, a literal's octet count 63."""
        self.assertReadsOn(b'* 4294967296 EXISTS\r\n', 'invalid number: 4294967296')
        self.assertReadsOn(b'a1 X {9223372036854775808}\r\n', 'invalid literal octet count: 9223372036854775808')
        self.assertClean(b'a1 X {9223372036854775807}\r\n')
        self.assertRefuses(name='EXISTS', number=2 ** 32)
        self.assertRefuses(tag='a1', cmmd='X', args='{9223372036854775808}')


class IMAPMakeTests(IMAPTestCase):
    """What :meth:`IMAP.make` builds, and refuses."""

    def test_commands(self) -> None:
        from pcapkit.const.imap.command import Command

        self.assertMakes(b'a1 LOGIN alice bob\r\n', tag='a1', cmmd='LOGIN', args='alice bob')
        self.assertMakes(b'a2 CAPABILITY\r\n', tag=b'a2', cmmd=Command.CAPABILITY)
        self.assertMakes(b'a2 CAPABILITY\r\n', type='command', tag=bytearray(b'a2'), cmmd=Command.CAPABILITY)
        self.assertMakes(b'a1 login x\r\n', tag='a1', cmmd='LOGIN', raw_cmmd=b'login', args=b'x')
        self.assertMakes(b'a1 LOGIN x\r\n', tag='a1', cmmd='LOGIN', raw_cmmd=b'logout', args=bytearray(b'x'))
        self.assertMakes(b'a1 SELECT \xe2\x9c\x93\r\n', tag='a1', cmmd='SELECT', args='✓')

    def test_literals(self) -> None:
        from pcapkit.protocols.application.imap.data import StringLiteral
        from pcapkit.protocols.application.imap.protocol import LiteralType

        self.assertMakes(LOGIN, tag='A001', cmmd='LOGIN', args='{11}',
                         literals=[(b'FRED FOOBAR', ' {7}'), {'data': bytearray(b'fat man'), 'text': None}])
        self.assertMakes(LOGIN, tag='A001', cmmd='LOGIN', args='{11}',
                         literals=(StringLiteral(type=LiteralType.SYNC, size=11, data=b'FRED FOOBAR', text=' {7}'),
                                   StringLiteral(type=LiteralType.SYNC, size=7, data=b'fat man', text='')))
        self.assertMakes(b'A001 LOGIN {11}\r\n', tag='A001', cmmd='LOGIN', args='{11}')
        self.assertMakes(b'A001 LOGIN {11}\r\n', tag='A001', cmmd='LOGIN', args='{11}', literals=[(None, None)])
        self.assertMakes(b'A001 LOGIN {11}\r\nFRED FOOBAR {7}\r\n', tag='A001', cmmd='LOGIN', args='{11}',
                         literals=[(b'FRED FOOBAR', ' {7}')])
        self.assertMakes(b'A001 LOGIN {11}\r\nFRED FOOBAR {7}\r\n', tag='A001', cmmd='LOGIN', args='{11}',
                         literals=[(b'FRED FOOBAR', ' {7}'), (None, None)])
        self.assertMakes(FETCH, name='FETCH', number=12, args='(BODY[HEADER] {15}',
                         literals=[(b'Subject: hi\r\n\r\n', ')')])

    def test_responses(self) -> None:
        from pcapkit.protocols.application.imap.protocol import Status, Type

        self.assertMakes(b'* OK hi\r\n', status='ok', text='hi')
        self.assertMakes(b'* ok hi\r\n', status=Status.OK, raw_status=b'ok', text='hi')
        self.assertMakes(b'* OK hi\r\n', status='OK', raw_status=b'NO', text='hi')
        self.assertMakes(b'a1 NO [ALERT] failed\r\n', tag='a1', status=Status.NO, text='[ALERT] failed')
        self.assertMakes(b'* BYE bye\r\n', type=Type.STATUS, status='BYE', text=b'bye')
        self.assertMakes(b'* 3 EXISTS\r\n', name='EXISTS', number=3)
        self.assertMakes(b'* CAPABILITY IMAP4rev2\r\n', name=b'CAPABILITY', args='IMAP4rev2')
        self.assertMakes(b'* ENABLED\r\n', type='server_data', name='ENABLED')
        self.assertMakes(b'+ go ahead\r\n', text='go ahead')
        self.assertMakes(b'+ \r\n', type='continue_req', text='')

    def test_a_count_with_leading_zeros(self) -> None:
        """``raw_number`` is written in place of ``number`` where it is its digits."""
        from pcapkit.protocols.application.imap.protocol import IMAP

        for raw, fields in ((b'* 007 EXISTS\r\n', {'number': 7, 'raw_number': b'007'}),
                            (b'* 00 RECENT\r\n', {'name': 'RECENT', 'number': 0, 'raw_number': b'00'}),
                            (b'* 7 EXISTS\r\n', {'number': 7, 'raw_number': b'7'}),
                            (b'* 7 EXISTS\r\n', {'number': 7, 'raw_number': b'008'}),
                            (b'* 7 EXISTS\r\n', {'number': 7, 'raw_number': b'+7'}),
                            (b'* EXISTS\r\n', {'raw_number': b'007'})):
            fields = {'name': 'EXISTS', **fields}
            self.assertMakes(raw, **fields)
            info = IMAP(IMAP.from_fields(**fields).data).info
            self.assertEqual((info.number, info.raw_number),
                             (fields.get('number'), None if fields.get('number') is None else raw.split()[1]))
        self.assertRefuses(name='FLAGS', number=7, raw_number=b'007', args='()')

    def test_continuation_lines(self) -> None:
        self.assertMakes(b'DONE\r\n', line='DONE')
        self.assertMakes(b'dGVzdA==\r\n', type='continuation', line=b'dGVzdA==')
        self.assertMakes(b'\r\n', line='')

    def test_payload(self) -> None:
        from pcapkit.protocols.application.imap.protocol import IMAP

        imap = IMAP.from_fields(name='EXISTS', number=1, payload=b'a1 OK done\r\n')
        self.assertEqual(imap.data, b'* 1 EXISTS\r\na1 OK done\r\n')
        self.assertEqual(str(imap.protochain), 'IMAP:IMAP')

    def test_make_takes_one_kind(self) -> None:
        for fields in ({}, {'type': 'bogus'}, {'type': 5}, {'tag': 'a1'}, {'number': 1}, {'args': 'x'},
                       {'literals': []}, {'text': 'x', 'tag': 'a1'}, {'raw_status': b'OK', 'text': 'x'},
                       {'tag': 'a1', 'cmmd': 'NOOP', 'status': 'OK'}, {'tag': 'a1', 'cmmd': 'NOOP', 'text': 'x'},
                       {'status': 'OK', 'args': 'x'}, {'name': 'EXISTS', 'tag': 'a1'}, {'line': 'DONE', 'text': 'x'},
                       {'type': 'continue_req', 'line': 'DONE'}, {'type': 'continuation'}, {'raw_number': b'1'},
                       {'tag': 'a1', 'cmmd': 'NOOP', 'raw_number': b'1'}):
            self.assertRefuses(**fields)

    def test_make_refuses_what_would_not_read_back(self) -> None:
        for fields in ({'cmmd': 'LOGIN'}, {'tag': 'a+1', 'cmmd': 'NOOP'}, {'tag': '*', 'cmmd': 'NOOP'},
                       {'tag': 'a 1', 'cmmd': 'NOOP'}, {'tag': 1, 'cmmd': 'NOOP'}, {'tag': 'a1', 'cmmd': 5},
                       {'tag': 'a1', 'cmmd': ''}, {'tag': 'a1', 'cmmd': 'NO OP'}, {'tag': 'a1', 'cmmd': 'LOGIN x'},
                       {'tag': 'a1', 'cmmd': 'OK'},
                       {'tag': 'a1', 'cmmd': 'NOOP', 'args': 'x\r\ny'}, {'tag': 'a1', 'cmmd': 'NOOP', 'args': 5},
                       {'status': 'MAYBE', 'text': 'x'}, {'status': 1, 'text': 'x'},
                       {'status': 'PREAUTH', 'tag': 'a1', 'text': 'x'}, {'status': 'OK', 'text': 'a\nb'},
                       {'name': 'EXISTS', 'number': -1}, {'name': 'EXISTS', 'number': True},
                       {'name': 'EXISTS', 'number': '1'}, {'name': 'EXISTS', 'number': 10 ** 5000},
                       {'type': 'server_data', 'number': 1}, {'name': '1abc'}, {'name': 'A B'}, {'name': 'EXISTS', 'args': '\ud800'},
                       {'text': '\ud800'}, {'text': 'a\r\n'}, {'line': 'hello world'}, {'line': 'a\r\nb'},
                       {'line': 'abc'}, {'type': 'continuation', 'line': None}):
            self.assertRefuses(**fields)

    def test_make_refuses_literals_that_would_not_read_back(self) -> None:
        for args, literals in (('{5}', [(b'abc', '')]), ('x', [(b'abc', '')]), ('{1}', [(None, None), (b'a', '')]),
                               ('{1}', [(None, 'x')]), ('{1}', [('a', '')]), ('{1}', 5), ('{1}', [5]),
                               ('{1}', [(b'a',)]), ('{1}', [(b'a', '\r\n')]), ('{1}', [(b'a', ' {2}'), (b'b', ''), (b'c', '')]),
                               ('{1}', [(b'a', ''), (b'b', '')]), ('{1}', [(b'a', 'x\n')])):
            self.assertRefuses(tag='a1', cmmd='LOGIN', args=args, literals=literals)

    def test_from_data_without_a_type(self) -> None:
        from pcapkit.protocols.application.imap.protocol import IMAP
        from pcapkit.utilities.exceptions import ProtocolError

        with self.assertRaises(ProtocolError):
            IMAP.from_data({'text': 'x'})


class IMAPChainTests(IMAPTestCase):
    """Further messages in a segment."""

    def test_responses_in_one_segment(self) -> None:
        from pcapkit.protocols.application.imap.protocol import Type

        imap = self.assertRoundTrip(SELECT)
        self.assertEqual(str(imap.protochain), 'IMAP:IMAP:IMAP')
        self.assertEqual(imap.length, len(b'* 172 EXISTS\r\n'))
        self.assertEqual([imap.info.type, imap.payload.info.type, imap.payload.payload.info.type],
                         [Type.SERVER_DATA, Type.STATUS, Type.STATUS])
        self.assertEqual(self.assertRoundTrip(FETCH + b'a3 OK done\r\n').payload.info.tag, 'a3')
        self.assertEqual(str(self.assertRoundTrip(LOGIN + LOGIN).protochain), 'IMAP:IMAP')

    def test_what_opens_no_message_stays_raw(self) -> None:
        """A continuation line is read only as a segment's first message."""
        for tail in (b'DONE\r\n', b'\x01\x02', b'* 2 FETCH (BODY[] {10}\r\nabc', b'a1 NOOP'):
            with self.subTest(tail=tail):
                imap = self.assertRoundTrip(b'* 1 EXISTS\r\n' + tail)
                self.assertEqual(str(imap.protochain), 'IMAP:Raw')
                self.assertEqual(imap.payload.data, tail)

    def test_a_stop_at_the_layer(self) -> None:
        from pcapkit.protocols.application.imap.protocol import IMAP

        self.assertEqual(str(IMAP(SELECT, layer='Application').protochain), 'IMAP:Raw')


class IMAPDispatchTests(IMAPTestCase):
    """TCP port 143 (RFC 9051, section 2.1) dispatches to IMAP."""

    @staticmethod
    def _segment(payload: 'bytes', srcport: 'int' = 40000, dstport: 'int' = 143) -> 'bytes':
        return struct.pack('!HHIIBBHHH', srcport, dstport, 1, 0, 5 << 4, 0x18, 65535, 0, 0) + payload

    def test_port(self) -> None:
        from pcapkit.protocols.transport.tcp.protocol import TCP

        for segment, chain in ((self._segment(b'a001 CAPABILITY\r\n'), 'TCP:IMAP'),
                               (self._segment(SELECT, 143, 40000), 'TCP:IMAP:IMAP:IMAP'),
                               (self._segment(b'A001 LOGIN {11}\r\n'), 'TCP:IMAP'),
                               (self._segment(b'DONE\r\n'), 'TCP:IMAP')):
            with self.subTest(segment=segment[20:36]):
                tcp = TCP(segment)
                self.assertEqual(str(tcp.protochain), chain)
                self.assertEqual(TCP.from_data(tcp.info).data, segment)

    def test_what_is_no_imap_keeps_the_error(self) -> None:
        """As a TLS record after STARTTLS, or a literal's octets sent alone."""
        from pcapkit.protocols.transport.tcp.protocol import TCP

        for payload in (b'\x17\x03\x03\x00\x05hello', b'FRED FOOBAR'):
            with self.subTest(payload=payload):
                tcp = TCP(self._segment(payload))
                self.assertEqual(str(tcp.protochain), 'TCP:Raw')
                self.assertEqual(tcp.payload.info.error,
                                 'IMAP: invalid packet format: no whole command or response')
                self.assertEqual(TCP.from_data(tcp.info).data, self._segment(payload))


class IMAPMimicTests(IMAPTestCase):
    """The rules under :data:`~pcapkit.utilities.config.MIMIC`."""

    #: Each message breaking a rule.
    BROKEN = (b'a1 NOOP x\x00y\r\n', b'a1 LOGIN {3}\r\na\x00b\r\n', b'* OK \xff\r\n',
              b'* 1 FETCH (BODY[] {3+}\r\nabc)\r\n', b'+\r\n', b'a1 ok\r\n', b'* 4294967296 EXISTS\r\n',
              b'a1 X {9223372036854775808}\r\n', b'* 007 FETCH (FLAGS ())\r\n', b'* 0 EXPUNGE\r\n')

    def test_wireshark_reads_and_builds_them(self) -> None:
        from pcapkit.protocols.application.imap.protocol import IMAP
        from pcapkit.utilities.warnings import ProtocolWarning

        with mimic('wireshark'), warnings.catch_warnings():
            warnings.simplefilter('error', ProtocolWarning)
            for raw in self.BROKEN:
                with self.subTest(raw=raw[:32]):
                    self.assertRoundTrip(raw)
            self.assertEqual(IMAP.from_fields(type='continue_req').data, b'+\r\n')
            self.assertEqual(IMAP.from_fields(name='EXISTS', number=2 ** 32).data, b'* 4294967296 EXISTS\r\n')
            self.assertEqual(IMAP.from_fields(name='FETCH', number=7, raw_number=b'007', args='(FLAGS ())').data,
                             b'* 007 FETCH (FLAGS ())\r\n')

    def test_dpkt_and_scapy_are_as_unset(self) -> None:
        """Neither dissects IMAP."""
        from pcapkit.protocols.application.imap.protocol import IMAP
        from pcapkit.utilities.exceptions import ProtocolError
        from pcapkit.utilities.warnings import ProtocolWarning

        for value in ('dpkt', 'scapy'):
            with self.subTest(mimic=value), mimic(value):
                for raw in self.BROKEN:
                    with self.subTest(raw=raw[:32]), self.assertWarns(ProtocolWarning):
                        IMAP(raw)
                with self.assertRaises(ProtocolError):
                    IMAP.from_fields(type='continue_req')


class IMAPProtocolTests(unittest.TestCase):
    """The class's own members, and its enumerations."""

    def test_members(self) -> None:
        from pcapkit.const.reg.apptype.tcp import TCP
        from pcapkit.protocols.application.imap.protocol import IMAP, LiteralType, Status, Type

        imap = IMAP(b'a001 CAPABILITY\r\n')
        self.assertEqual((imap.name, imap.alias, imap.layer, imap.length, IMAP.id(), IMAP.__index__()),
                         ('Internet Message Access Protocol', 'IMAP', 'Application', 17, ('IMAP',), 143))
        # the member is the base's to turn into the port, as for every protocol (#3613)
        self.assertIs(IMAP.index_member(), TCP.imap)
        self.assertNotIn('__index__', vars(IMAP))
        self.assertEqual((imap.packet.header, imap.packet.payload), (b'a001 CAPABILITY\r\n', b''))
        self.assertEqual([(member.name, member.value) for member in Type],
                         [('COMMAND', 'command'), ('STATUS', 'status'), ('SERVER_DATA', 'server_data'),
                          ('CONTINUE_REQ', 'continue_req'), ('CONTINUATION', 'continuation')])
        self.assertEqual([member.value for member in Status], ['OK', 'NO', 'BAD', 'PREAUTH', 'BYE'])
        self.assertEqual([(member.name, member.value) for member in LiteralType],
                         [('SYNC', 'sync'), ('NON_SYNC', 'non_sync'), ('LITERAL8', 'literal8'),
                          ('LITERAL8_NON_SYNC', 'literal8_non_sync')])

    def test_schema_packs_without_its_match(self) -> None:
        from pcapkit.protocols.application.imap.schema import IMAP as Schema_IMAP

        self.assertEqual(Schema_IMAP(data=b'* 1 EXISTS\r\n', payload=b'DONE\r\n').pack(),
                         b'* 1 EXISTS\r\nDONE\r\n')

    def test_package_exports(self) -> None:
        import pcapkit.protocols.application.imap as package
        from pcapkit.protocols.application.imap import data, schema

        self.assertEqual(package.__all__, ['IMAP'])
        self.assertIs(package.Schema_IMAP, schema.IMAP)
        for name in data.__all__:
            with self.subTest(name=name):
                self.assertIs(getattr(package, f'Data_{name}'), getattr(data, name))


if __name__ == '__main__':
    unittest.main()
