# -*- coding: utf-8 -*-
"""NNTP over TCP port 119 (#2980).

A segment reads as a response (RFC 3977, section 3.2), a command (section 3.1), or a
multi-line data block (section 3.1.1), and rebuilds byte for byte. The examples are
the RFCs' own.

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

#: Pipelined commands and responses (RFC 3977, section 3.5), a multi-line response
#: with no end, and a single-line one with a block, which one segment reads as none.
REFUSED = (b'GROUP misc.test\r\nLISTGROUP\r\n', b'223 1 <a@b>\r\n223 2 <c@d>\r\n',
           b'215 list follows\r\nmisc.test 3002322 3000234 y\r\n', b'QUIT\r\na\r\n',
           b'TAKETHIS <a@b>\r\nPath: a\r\n', b'a\r\n.\r\nQUIT\r\n', b'101 x\r\na\r\n.\r\n.\r\n')


class NNTPTestCase(unittest.TestCase):
    """Shared assertions."""

    def assertRoundTrip(self, raw: 'bytes') -> 'Any':  # pylint: disable=invalid-name
        """Parse ``raw``, check it rebuilds from its data model, and return the layer."""
        from pcapkit.protocols.application.nntp.protocol import NNTP

        nntp = NNTP(raw)
        self.assertEqual(NNTP.from_data(nntp.info).data, raw)
        self.assertEqual(NNTP.from_data(nntp.info.to_dict()).data, raw)
        return nntp

    def assertMakes(self, raw: 'bytes', **fields: 'Any') -> 'None':  # pylint: disable=invalid-name
        """Check ``fields`` make ``raw``, which parses and rebuilds as made."""
        from pcapkit.protocols.application.nntp.protocol import NNTP

        self.assertEqual(NNTP.from_fields(**fields).data, raw)
        self.assertRoundTrip(raw)

    def assertRefuses(self, **fields: 'Any') -> 'None':  # pylint: disable=invalid-name
        """Check ``fields`` make nothing."""
        from pcapkit.protocols.application.nntp.protocol import NNTP
        from pcapkit.utilities.exceptions import ProtocolError

        with self.subTest(fields=fields), self.assertRaises(ProtocolError):
            NNTP.from_fields(**fields)

    def assertReadsOn(self, raw: 'bytes', message: 'str') -> 'Any':  # pylint: disable=invalid-name
        """Check ``raw`` breaks the rule ``message`` names, so reads on with a warning and rebuilds."""
        from pcapkit.protocols.application.nntp.protocol import NNTP
        from pcapkit.utilities.warnings import ProtocolWarning

        with self.subTest(raw=raw[:32]):
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                nntp = NNTP(raw)
            found = [str(item.message) for item in caught if issubclass(item.category, ProtocolWarning)]
            self.assertTrue(any(message in text for text in found), found)
            with warnings.catch_warnings():
                warnings.simplefilter('ignore', ProtocolWarning)
                self.assertEqual(NNTP.from_data(nntp.info).data, raw)
        return nntp


class NNTPResponseTests(NNTPTestCase):
    """An initial response line, alone or followed by a multi-line data block (RFC 3977, section 3.2)."""

    def test_single_line(self) -> None:
        from pcapkit.const.nntp.response_code import ResponseCode
        from pcapkit.protocols.application.nntp.protocol import Type

        for raw, code, text, args in (
                (b'200 NNTP Service Ready, posting permitted\r\n', ResponseCode.CODE_200,
                 'NNTP Service Ready, posting permitted', ()),
                (b'111 19990623135624\r\n', ResponseCode.CODE_111, '19990623135624', ('19990623135624',)),
                (b'211 1234 3000234 3002322 misc.test\r\n', ResponseCode.CODE_211, '1234 3000234 3002322 misc.test',
                 ('1234', '3000234', '3002322', 'misc.test')),
                (b'211 5 1 20 secret.group selected\r\n', ResponseCode.CODE_211, '5 1 20 secret.group selected',
                 ('5', '1', '20', 'secret.group')),
                (b'223 3000234 <45223423@example.com> retrieved\r\n', ResponseCode.CODE_223,
                 '3000234 <45223423@example.com> retrieved', ('3000234', '<45223423@example.com>')),
                (b'401 XHOST Not on this virtual host\r\n', ResponseCode.CODE_401,
                 'XHOST Not on this virtual host', ('XHOST',)),
                # RFC 4643, section 2.4.3, and RFC 4644, section 2.4.3
                (b'383 =\r\n', ResponseCode.CODE_383, '=', ('=',)),
                (b'283 dGVzdA==\r\n', ResponseCode.CODE_283, 'dGVzdA==', ('dGVzdA==',)),
                (b'238 <i.am.an.article.you.will.want@example.com>\r\n', ResponseCode.CODE_238,
                 '<i.am.an.article.you.will.want@example.com>', ('<i.am.an.article.you.will.want@example.com>',)),
                # a newsgroup name may be UTF-8 (RFC 3977, section 9.8)
                ('211 0 0 0 grüße.test\r\n'.encode(), ResponseCode.CODE_211, '0 0 0 grüße.test',
                 ('0', '0', '0', 'grüße.test')),
                (b'205\r\n', ResponseCode.CODE_205, None, ()),
                (b'480 \r\n', ResponseCode.CODE_480, '', ()),
                (b'500  two spaces\r\n', ResponseCode.CODE_500, ' two spaces', ())):
            with self.subTest(raw=raw):
                info = self.assertRoundTrip(raw).info
                self.assertEqual((info.type, info.code, info.text, info.args, info.lines, info.body),
                                 (Type.RESPONSE, code, text, args, None, None))
                self.assertIs(info.code, code)

    def test_unregistered_codes(self) -> None:
        """RFC 3977, section 3.2: x9x codes are for private use."""
        for raw, name in ((b'290 Password for fred accepted\r\n', 'Reserved_for_Private_Use'),
                          (b'600 future\r\n', 'Unassigned'), (b'000\r\n', 'Unassigned')):
            with self.subTest(raw=raw):
                info = self.assertRoundTrip(raw).info
                self.assertEqual((info.code.name, info.code.value, info.args), (name, int(raw[:3]), ()))

    def test_multi_line(self) -> None:
        """RFC 3977, sections 5.2.3 and 6.2.1.3, and dot-stuffing (section 3.1.1)."""
        for raw, lines, body in (
                (b'101 Capability list:\r\nVERSION 2\r\nREADER\r\nLIST ACTIVE NEWSGROUPS\r\n.\r\n',
                 (b'VERSION 2', b'READER', b'LIST ACTIVE NEWSGROUPS'),
                 (b'VERSION 2', b'READER', b'LIST ACTIVE NEWSGROUPS')),
                (b'220 3000234 <45223423@example.com>\r\nPath: pathost!demo!whitehouse!not-for-mail\r\n\r\n'
                 b'..dot\r\n.\r\n', (b'Path: pathost!demo!whitehouse!not-for-mail', b'', b'..dot'),
                 (b'Path: pathost!demo!whitehouse!not-for-mail', b'', b'.dot')),
                (b'211 2000 3000234 3002322 misc.test list follows\r\n3000234\r\n3000237\r\n.\r\n',
                 (b'3000234', b'3000237'), (b'3000234', b'3000237')),
                (b'230 list follows\r\n.\r\n', (), ()),
                (b'222 0 <a@b>\r\n\xff\r\n.\r\n', (b'\xff',), (b'\xff',))):
            with self.subTest(raw=raw):
                info = self.assertRoundTrip(raw).info
                self.assertEqual((info.lines, info.body), (lines, body))

        # the initial line alone, the block in a later segment
        info = self.assertRoundTrip(b'215 list of newsgroups follows\r\n').info
        self.assertEqual((info.lines, info.body), (None, None))

    def test_rules_read_on(self) -> None:
        for raw, message in (
                (b'220 nonsense\r\n', 'invalid response arguments for code 220'),
                (b'223\r\n', 'invalid response arguments for code 223'),
                (b'211 1 2 3 a,b\r\n', 'invalid response arguments for code 211'),
                (b'211 1 2 3 \xff\r\n', 'invalid response arguments for code 211'),
                (b'111 1999062313562\r\n', 'invalid response arguments for code 111'),
                (b'238 <>\r\n', 'invalid response arguments for code 238'),
                (b'283 Encrypted link established\r\n', 'invalid response arguments for code 283'),
                (b'200 ' + b'x' * 507 + b'\r\n', 'invalid initial response line length: 513'),
                (b'200 \xff\r\n', 'invalid response text'),
                (b'200 a\x00b\r\n', 'invalid response text'),
                (b'200 a\x7fb\r\n', 'invalid response text'),
                (b'101 x\r\na\x00b\r\n.\r\n', 'invalid multi-line data block')):
            info = self.assertReadsOn(raw, message).info
            if 'arguments' in message:
                self.assertIsNone(info.args)
        info = self.assertReadsOn(b'200 \xff\r\n', 'invalid response text').info
        self.assertEqual(info.text, b'\xff')

    def test_limits(self) -> None:
        """RFC 3977, section 3.1, and RFC 4643, section 2.4: a 283 or 383 may run past 512 octets."""
        from pcapkit.utilities.warnings import ProtocolWarning

        with warnings.catch_warnings():
            warnings.simplefilter('error', ProtocolWarning)
            for raw in (b'200 ' + b'x' * 506 + b'\r\n', b'283 ' + b'QUFB' * 200 + b'\r\n',
                        b'383 ' + b'QUFB' * 200 + b'\r\n'):
                with self.subTest(raw=raw[:8]):
                    self.assertRoundTrip(raw)

    def test_make(self) -> None:
        from pcapkit.const.nntp.response_code import ResponseCode

        self.assertMakes(b'200 ok\r\n', code=200, text='ok')
        self.assertMakes(b'200 ok\r\n', code=ResponseCode.CODE_200, text=b'ok')
        self.assertMakes(b'205\r\n', code=205)
        self.assertMakes(b'005 x\r\n', code=5, text=bytearray(b'x'))
        self.assertMakes('200 é\r\n'.encode(), code=200, text='é')
        self.assertMakes(b'220 1 <a@b>\r\n..x\r\n.\r\n', code=220, text='1 <a@b>', lines=[b'..x'])
        self.assertMakes(b'230 x\r\n.\r\n', code=230, text='x', lines=())
        for fields in ({'code': True}, {'code': 1000}, {'code': -1}, {'code': '200'}, {'code': 200.0},
                       {'code': 200, 'lines': []}, {'code': 200, 'text': 'a\r\nb'}, {'code': 200, 'text': 1},
                       {'code': 200, 'text': '\ud800'}, {'code': 220, 'lines': [b'.']},
                       {'code': 220, 'lines': [b'a\r\nb']}, {'code': 220, 'lines': 42},
                       {'code': 220, 'lines': ['text']}):
            self.assertRefuses(**fields)
        # a value rule refuses on a construction
        for fields in ({'code': 220, 'text': 'nonsense'}, {'code': 200, 'text': b'\xff'},
                       {'code': 200, 'text': 'x' * 507}, {'code': 101, 'lines': [b'a\x00']}):
            self.assertRefuses(**fields)


class NNTPCommandTests(NNTPTestCase):
    """A command line (RFC 3977, section 3.1), and TAKETHIS's article (RFC 4644, section 2.5)."""

    def test_command(self) -> None:
        from pcapkit.const.nntp.command import Command
        from pcapkit.protocols.application.nntp.protocol import Type

        for raw, cmmd, args, seps, trail in (
                (b'CAPABILITIES\r\n', Command.CAPABILITIES, (), (), b''),
                (b'ARTICLE <45223423@example.com>\r\n', Command.ARTICLE, ('<45223423@example.com>',), (b' ',), b''),
                (b'NEWNEWS alt.* 19990624 000000 GMT\r\n', Command.NEWNEWS, ('alt.*', '19990624', '000000', 'GMT'),
                 (b' ',) * 4, b''),
                (b'LIST ACTIVE.TIMES tx.*\r\n', Command.LIST, ('ACTIVE.TIMES', 'tx.*'), (b' ', b' '), b''),
                (b'MODE STREAM\r\n', Command.MODE, ('STREAM',), (b' ',), b''),
                # RFC 3977, section 3.1: SP and TAB runs, and the EOL grammar's (section 9.8)
                (b'GROUP\t \tmisc.test \t\r\n', Command.GROUP, ('misc.test',), (b'\t \t',), b' \t'),
                (b'QUIT   \r\n', Command.QUIT, (), (), b'   '),
                ('GROUP grüße.test\r\n'.encode(), Command.GROUP, ('grüße.test',), (b' ',), b''),
                # RFC 4643, section 3.1: AUTHINFO's arguments are any octets but NUL, CR and LF
                (b'AUTHINFO PASS \x01\xff\r\n', Command.AUTHINFO, ('PASS', b'\x01\xff'), (b' ', b' '), b'')):
            with self.subTest(raw=raw):
                info = self.assertRoundTrip(raw).info
                self.assertEqual((info.type, info.cmmd, info.args, info.raw_cmmd, info.seps, info.trail,
                                  info.lines, info.body),
                                 (Type.COMMAND, cmmd, args, raw.split()[0].rstrip(b'\r\n'), seps, trail,
                                  None, None))

    def test_keyword_case_and_extensions(self) -> None:
        """RFC 3977, section 3.1: keywords are not case-sensitive; RFC 2980's are no members."""
        from pcapkit.const.nntp.command import Command

        info = self.assertRoundTrip(b'article 1\r\n').info
        self.assertEqual((info.cmmd, info.raw_cmmd), (Command.ARTICLE, b'article'))
        for raw in (b'XOVER 1-10\r\n', b'xhdr subject 1-\r\n', b'MAIL\r\n'):
            with self.subTest(raw=raw):
                info = self.assertRoundTrip(raw).info
                self.assertEqual((info.cmmd.name, info.cmmd.value), (raw.split()[0].decode().upper(),
                                                                     raw.split()[0].decode()))
                self.assertNotIn(info.cmmd.name, Command.__members__)

    def test_takethis_streams_an_article(self) -> None:
        from pcapkit.const.nntp.command import Command

        raw = (b'TAKETHIS <i.am.an.article.you.will.want@example.com>\r\nPath: pathost!demo!somewhere!not-for-mail\r\n'
               b'\r\n..This is just a test article.\r\n.\r\n')
        info = self.assertRoundTrip(raw).info
        self.assertEqual((info.cmmd, info.lines, info.body),
                         (Command.TAKETHIS, (b'Path: pathost!demo!somewhere!not-for-mail', b'',
                                             b'..This is just a test article.'),
                          (b'Path: pathost!demo!somewhere!not-for-mail', b'', b'.This is just a test article.')))
        info = self.assertRoundTrip(b'TAKETHIS <a@b>\r\n').info
        self.assertEqual((info.lines, info.body), (None, None))

    def test_rules_read_on(self) -> None:
        for raw, message in (
                (b'GROUP ' + b'x' * 505 + b'\r\n', 'invalid command line length: 513'),
                (b'GROUP ' + b'x' * 498 + b'\r\n', 'invalid argument length'),
                (b'GROUP a\x01b\r\n', 'not a token of UTF-8'),
                (b'GROUP \xff\r\n', 'not a token of UTF-8'),
                (b'GROUP a\x7f\r\n', 'not a token of UTF-8'),
                (b'TAKETHIS <a@b>\r\na\nb\r\n.\r\n', 'invalid multi-line data block')):
            self.assertReadsOn(raw, message)
        self.assertEqual(self.assertReadsOn(b'GROUP \xff\r\n', 'not a token').info.args, (b'\xff',))

    def test_limits(self) -> None:
        """RFC 3977, section 3.1: 512 and 497 octets bind its own commands only."""
        from pcapkit.utilities.warnings import ProtocolWarning

        with warnings.catch_warnings():
            warnings.simplefilter('error', ProtocolWarning)
            for raw in (b'GROUP ' + b'x' * 497 + b'\r\n', b'AUTHINFO SASL PLAIN ' + b'QUFB' * 200 + b'\r\n',
                        b'XFOO ' + b'x' * 600 + b'\r\n'):
                with self.subTest(raw=raw[:16]):
                    self.assertRoundTrip(raw)

    def test_make(self) -> None:
        from pcapkit.const.nntp.command import Command

        self.assertMakes(b'QUIT\r\n', cmmd=Command.QUIT)
        self.assertMakes(b'group misc.test\r\n', cmmd='GROUP', args='misc.test', raw_cmmd=b'group')
        self.assertMakes(b'GROUP misc.test\r\n', cmmd='GROUP', args=b'misc.test', raw_cmmd=b'QUIT')
        self.assertMakes(b'LIST ACTIVE *\r\n', cmmd=Command.LIST, args=('ACTIVE', bytearray(b'*')))
        self.assertMakes(b'LIST\tACTIVE  *\t\r\n', cmmd='LIST', args=['ACTIVE', '*'],
                         seps=[b'\t', bytearray(b'  ')], trail=bytearray(b'\t'))
        self.assertMakes(b'TAKETHIS <a@b>\r\n..x\r\n.\r\n', cmmd='TAKETHIS', args='<a@b>', lines=[b'..x'])
        self.assertMakes(b'AUTHINFO USER \x01\r\n', cmmd='AUTHINFO', args=['USER', b'\x01'])
        for fields in ({'cmmd': 1}, {'cmmd': 'QUIT', 'args': 1}, {'cmmd': 'A B'}, {'cmmd': '200'},
                       {'cmmd': 'QUIT', 'args': ['a b']}, {'cmmd': 'QUIT', 'args': ['']},
                       {'cmmd': 'QUIT', 'args': ['x'], 'seps': [b' ', b' ']}, {'cmmd': 'QUIT', 'seps': 1},
                       {'cmmd': 'QUIT', 'args': ['x'], 'seps': ['\t']}, {'cmmd': 'QUIT', 'args': ['x'], 'seps': [b'x']},
                       {'cmmd': 'QUIT', 'args': ['x'], 'seps': [b'']}, {'cmmd': 'QUIT', 'trail': ' '},
                       {'cmmd': 'QUIT', 'trail': b'x'}, {'cmmd': 'QUIT', 'lines': [b'x']},
                       {'cmmd': 'TAKETHIS', 'args': '<a@b>', 'lines': [b'.']}):
            self.assertRefuses(**fields)
        for fields in ({'cmmd': 'GROUP', 'args': 'a\x01'}, {'cmmd': 'GROUP', 'args': 'x' * 498}):
            self.assertRefuses(**fields)


class NNTPBlockTests(NNTPTestCase):
    """A multi-line data block whose initial line, if any, an earlier segment carried (RFC 3977, section 3.1.1)."""

    def test_block(self) -> None:
        from pcapkit.protocols.application.nntp.protocol import Type

        for raw, lines, body in ((b'From: "Demo User" <nobody@example.net>\r\n\r\n..dot\r\n.\r\n',
                                  (b'From: "Demo User" <nobody@example.net>', b'', b'..dot'),
                                  (b'From: "Demo User" <nobody@example.net>', b'', b'.dot')),
                                 (b'.\r\n', (), ()),
                                 # a single-line code with lines after it is no response
                                 (b'200 ok\r\n.\r\n', (b'200 ok',), (b'200 ok',))):
            with self.subTest(raw=raw):
                info = self.assertRoundTrip(raw).info
                self.assertEqual((info.type, info.lines, info.body), (Type.BLOCK, lines, body))
        self.assertReadsOn(b'a\x00b\r\n.\r\n', 'invalid multi-line data block')

    def test_make(self) -> None:
        self.assertMakes(b'a\r\n..b\r\n.\r\n', lines=[b'a', bytearray(b'..b')])
        self.assertMakes(b'.\r\n', lines=())
        self.assertMakes(b'200 ok\r\n.\r\n', lines=[b'200 ok'])
        for lines in ([b'.'], [b'a\r\nb'], ['text'], [b'220 1 <a@b>'], [b'TAKETHIS <a@b>'], 42):
            self.assertRefuses(lines=lines)
        self.assertRefuses(lines=[b'a\rb'])


class NNTPRefusalTests(NNTPTestCase):
    """What no response, command or multi-line data block reads as."""

    def test_refused(self) -> None:
        from pcapkit.protocols.application.nntp.protocol import NNTP
        from pcapkit.utilities.exceptions import ProtocolError

        for raw in (b'QUIT', b'\r\n', b'Path: a\r\n', b'* x\r\n', b'AB\r\n', b'GROUP\x00\r\n', b'20 x\r\n',
                    b'200\tx\r\n', *REFUSED):
            with self.subTest(raw=raw), self.assertRaises(ProtocolError):
                NNTP(raw)

    def test_make_takes_one_kind(self) -> None:
        for fields in ({}, {'code': 200, 'cmmd': 'QUIT'}, {'code': 200, 'args': 'x'}, {'code': 200, 'seps': []},
                       {'code': 200, 'trail': b''}, {'code': 200, 'raw_cmmd': b'QUIT'}, {'cmmd': 'QUIT', 'text': 'x'},
                       {'lines': [], 'args': 'x'}, {'lines': [], 'text': 'x'}, {'text': 'x'}, {'args': 'x'},
                       {'raw_cmmd': b'QUIT'}, {'seps': []}, {'trail': b''}):
            self.assertRefuses(**fields)

    def test_from_data_without_a_type(self) -> None:
        from pcapkit.protocols.application.nntp.protocol import NNTP
        from pcapkit.utilities.exceptions import ProtocolError

        with self.assertRaises(ProtocolError):
            NNTP.from_data({'args': ('x',)})


class NNTPDispatchTests(NNTPTestCase):
    """TCP port 119 (RFC 3977, section 3.1) dispatches to NNTP."""

    @staticmethod
    def _segment(payload: 'bytes', port: 'int' = 119) -> 'bytes':
        return struct.pack('!HHIIBBHHH', 40000, port, 1, 0, 5 << 4, 0x18, 65535, 0, 0) + payload

    def test_port(self) -> None:
        from pcapkit.protocols.transport.tcp.protocol import TCP

        for payload in (b'200 NNTP Service Ready, posting permitted\r\n', b'CAPABILITIES\r\n',
                        b'101 Capability list:\r\nVERSION 2\r\n.\r\n', b'body\r\n.\r\n'):
            with self.subTest(payload=payload):
                tcp = TCP(self._segment(payload))
                self.assertEqual(str(tcp.protochain), 'TCP:NNTP')
                self.assertEqual(TCP.from_data(tcp.info).data, self._segment(payload))

    def test_refused_segment_keeps_the_error(self) -> None:
        from pcapkit.protocols.transport.tcp.protocol import TCP

        for payload in (b'\x16\x03\x01\x00\x05hello', *REFUSED):
            with self.subTest(payload=payload):
                tcp = TCP(self._segment(payload))
                self.assertEqual(str(tcp.protochain), 'TCP:Raw')
                self.assertIn('NNTP', str(tcp.payload.info.error))
                self.assertEqual(TCP.from_data(tcp.info).data, self._segment(payload))


class NNTPMimicTests(NNTPTestCase):
    """The rules under :data:`~pcapkit.utilities.config.MIMIC`."""

    #: Each message breaking a rule.
    BROKEN = (b'220 nonsense\r\n', b'200 ' + b'x' * 507 + b'\r\n', b'200 \xff\r\n', b'GROUP ' + b'x' * 505 + b'\r\n',
              b'GROUP ' + b'x' * 498 + b'\r\n', b'GROUP a\x01\r\n', b'a\x00\r\n.\r\n')

    def test_wireshark_reads_and_builds_them(self) -> None:
        from pcapkit.protocols.application.nntp.protocol import NNTP
        from pcapkit.utilities.warnings import ProtocolWarning

        with mimic('wireshark'), warnings.catch_warnings():
            warnings.simplefilter('error', ProtocolWarning)
            for raw in self.BROKEN:
                with self.subTest(raw=raw[:32]):
                    self.assertRoundTrip(raw)
            self.assertEqual(NNTP.from_fields(code=220, text='nonsense').data, b'220 nonsense\r\n')
            self.assertEqual(NNTP.from_fields(cmmd='GROUP', args='a\x01').data, b'GROUP a\x01\r\n')
            self.assertEqual(NNTP.from_fields(lines=[b'a\x00']).data, b'a\x00\r\n.\r\n')

    def test_dpkt_and_scapy_are_as_unset(self) -> None:
        """Neither dissects NNTP."""
        from pcapkit.protocols.application.nntp.protocol import NNTP
        from pcapkit.utilities.exceptions import ProtocolError
        from pcapkit.utilities.warnings import ProtocolWarning

        for value in ('dpkt', 'scapy'):
            with self.subTest(mimic=value), mimic(value):
                for raw in self.BROKEN:
                    with self.subTest(raw=raw[:32]), self.assertWarns(ProtocolWarning):
                        NNTP(raw)
                with self.assertRaises(ProtocolError):
                    NNTP.from_fields(code=220, text='nonsense')


class NNTPProtocolTests(unittest.TestCase):
    """The class's own members, and its enumerations."""

    def test_members(self) -> None:
        from pcapkit.const.reg.apptype.tcp import TCP
        from pcapkit.protocols.application.nntp.protocol import NNTP, Type
        from pcapkit.utilities.exceptions import UnsupportedCall

        nntp = NNTP(b'QUIT\r\n')
        self.assertEqual((nntp.name, nntp.layer, NNTP.id(), NNTP.__index__()),
                         ('Network News Transfer Protocol', 'Application', ('NNTP',), 119))
        self.assertIs(NNTP.index_member(), TCP.nntp)
        with self.assertRaises(UnsupportedCall):
            _ = nntp.length
        self.assertEqual([(member.name, member.value) for member in Type],
                         [('RESPONSE', 'response'), ('COMMAND', 'command'), ('BLOCK', 'block')])

    def test_package_exports(self) -> None:
        import pcapkit
        import pcapkit.protocols.application.nntp as package
        from pcapkit.protocols.application.nntp import data, schema

        self.assertEqual(package.__all__, ['NNTP'])
        self.assertIs(pcapkit.NNTP, package.NNTP)
        self.assertIs(package.Schema_NNTP, schema.NNTP)
        for name in data.__all__:
            with self.subTest(name=name):
                self.assertIs(getattr(package, f'Data_{name}'), getattr(data, name))

    def test_command_lookup_ignores_case(self) -> None:
        """RFC 3977, section 3.1: keywords are not case-sensitive."""
        from pcapkit.const.nntp.command import Command
        from pcapkit.utilities.exceptions import EnumKeyError, EnumValueError

        self.assertIs(Command.get('takethis'), Command.TAKETHIS)
        self.assertIs(Command('ListGroup'), Command.LISTGROUP)
        self.assertIs(Command.get(b'x', 'STAT'), Command.STAT)
        with self.assertRaises(EnumKeyError):
            Command.get('xover')
        with self.assertRaises(EnumValueError):
            Command.get(1)
        with self.assertRaises(ValueError):
            Command(1)
        self.assertIsNone(Command._validate_value('QUIT'))  # pylint: disable=protected-access
        with self.assertRaises(EnumValueError):
            Command._validate_value(1)  # pylint: disable=protected-access

    def test_response_code_lookup(self) -> None:
        """RFC 3977, section 3.2: three digits, x9x for private use."""
        from pcapkit.const.nntp.response_code import ResponseCode
        from pcapkit.utilities.exceptions import EnumValueError

        self.assertIs(ResponseCode(382), ResponseCode.CODE_382)
        self.assertIs(ResponseCode.get(206), ResponseCode.CODE_206)
        self.assertEqual((ResponseCode(190).name, ResponseCode(999).name, ResponseCode(299).name),
                         ('Reserved_for_Private_Use',) * 3)
        self.assertEqual((ResponseCode(0).name, ResponseCode(284).name), ('Unassigned', 'Unassigned'))
        for value in (-1, 1000, '200'):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    ResponseCode(value)
                with self.assertRaises(EnumValueError):
                    ResponseCode._validate_value(value)  # pylint: disable=protected-access
        self.assertIsNone(ResponseCode._validate_value(200))  # pylint: disable=protected-access


if __name__ == '__main__':
    unittest.main()
