# -*- coding: utf-8 -*-
"""#4407: an entry check derives the keys an entry takes from its data model.

:meth:`ProtocolBase._check_entry <pcapkit.protocols.protocol.ProtocolBase._check_entry>`
takes the fields of the entry's data model, so the check cannot drift from the model
(#3600), and DHCPv6's ``_check_dhcpv6_entry`` takes the metadata keys too. A set a
protocol still writes out by hand says why in a ``# NOTE:``.

"""

import ast
import pathlib
import unittest
import unittest.mock
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): pure-Python control flow over octets built here, the same on every interpreter.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]

#: Calls of ``_check_keywords`` with a set that ``_check_entry`` could derive, left for a later step of #4407,
#: by file and builder.
PENDING = {
    ('pcapkit/protocols/internet/icmpv6/protocol.py', '_make_opt_cga'): 'Data_CGAParameters, the ICMPv6 step',
}


def icmp() -> 'Any':
    """A protocol to check entries with."""
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

    return ICMPv4.from_fields()


class DerivedSetTests(unittest.TestCase):
    """The keys an entry takes are its data model's fields."""

    def test_every_field_is_taken(self) -> 'None':
        from pcapkit.protocols.internet.icmp.data import Extension, LabelStackEntry

        # NOTE: An ICMP extension annotates ``excess``, ``data`` and ``checksum_status`` for the type checkers alone.
        for model, fields in ((LabelStackEntry, ('label', 'exp', 's', 'ttl')),
                              (Extension, ('version', 'reserved', 'checksum', 'objects', 'excess', 'data',
                                           'checksum_status'))):
            with self.subTest(model=model.__name__):
                icmp()._check_entry(dict.fromkeys(fields), model, name='[entry]')

    def test_a_field_the_model_gains_is_taken(self) -> 'None':
        from pcapkit.protocols.data import Data
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        class Entry(Data):
            """A data model, as written when its check was."""

            #: A field.
            kind: 'int'

        class Grown(Data):
            """The same data model, gaining a field."""

            #: A field.
            kind: 'int'
            #: A field ``Entry`` lacks.
            grown: 'int'

        icmp()._check_entry({'kind': 1, 'grown': 1}, Grown, name='[entry]')
        with self.assertRaisesRegex(UnexpectedKeyword, r"unexpected keyword\(s\): 'grown'$"):
            icmp()._check_entry({'kind': 1, 'grown': 1}, Entry, name='[entry]')

    def test_an_unknown_key_is_refused(self) -> 'None':
        from pcapkit.protocols.internet.icmp.data import LabelStackEntry
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        with self.assertRaises(UnexpectedKeyword) as caught:
            icmp()._check_entry({'lable': 1, 'ttl': 2}, LabelStackEntry, name='[ClassNum 2] [entry]')
        self.assertEqual(str(caught.exception),
                         "ICMPv4: [ClassNum 2] [entry] unexpected keyword(s): 'lable' (did you mean 'label'?)")

    def test_a_missing_key_is_taken(self) -> 'None':
        from pcapkit.protocols.internet.icmp.data import LabelStackEntry

        for entry in ({}, {'ttl': 2}):
            with self.subTest(entry=entry):
                icmp()._check_entry(entry, LabelStackEntry, name='[entry]')

    def test_a_metadata_key_is_taken_only_if_asked(self) -> 'None':
        from pcapkit.protocols.internet.icmp.data import LabelStackEntry
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        with self.assertRaisesRegex(UnexpectedKeyword, r"unexpected keyword\(s\): '__short_read__'$"):
            icmp()._check_entry({'__short_read__': True}, LabelStackEntry, name='[entry]')
        icmp()._check_entry({'__short_read__': True}, LabelStackEntry, name='[entry]', metadata=True)

    def test_a_model_of_unread_source_takes_its_runtime_fields(self) -> 'None':
        from pcapkit.protocols.internet.icmp.data import LabelStackEntry
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        # NOTE: As in an install of bytecode alone, which no ``inspect.getsource`` can read.
        with unittest.mock.patch('pcapkit.protocols.protocol._fields_of', return_value=None):
            icmp()._check_entry({'label': 1, 'ttl': 2}, LabelStackEntry, name='[entry]')
            icmp()._check_entry({'__short_read__': True}, LabelStackEntry, name='[entry]', metadata=True)
            with self.assertRaises(UnexpectedKeyword) as caught:
                icmp()._check_entry({'lable': 1}, LabelStackEntry, name='[ClassNum 2] [entry]')
            self.assertEqual(str(caught.exception),
                             "ICMPv4: [ClassNum 2] [entry] unexpected keyword(s): 'lable' (did you mean 'label'?)")
            with self.assertRaisesRegex(UnexpectedKeyword, r"unexpected keyword\(s\): '__short_read__'$"):
                icmp()._check_entry({'__short_read__': True}, LabelStackEntry, name='[entry]')

    def test_an_icmp_extension_takes_its_type_checking_fields_of_unread_source(self) -> 'None':
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        def build(**extension: 'Any') -> 'bytes':
            objects = [{'class_num': 1, 'entries': [{'label': 16, 's': True, 'ttl': 1}]}]
            return ICMPv4.from_fields(type=11, code=0, body={'data': bytes(128), 'extension': {
                'checksum': b'\x00\x00', 'objects': objects, **extension}}).data

        with unittest.mock.patch('pcapkit.protocols.protocol._fields_of', return_value=None):
            self.assertEqual(build(excess=b'', data=b'', checksum_status=None), build())
            with self.assertRaisesRegex(UnexpectedKeyword, r"\[extension\] unexpected keyword\(s\): 'exces' "):
                build(exces=b'')

class LayoutTests(unittest.TestCase):
    """An entry of several layouts takes the fields of the one it is built in."""

    def test_rsvp_label_request(self) -> 'None':
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        def build(c_type: 'int', contents: 'Any') -> 'bytes':
            return RSVP.from_fields(type=1, checksum=bytes(2), body=[
                {'class_num': 19, 'c_type': c_type, 'contents': contents}]).data

        build(2, {'merge': True, 'min_vpi': 1})
        build(3, {'dli': 0, 'min_dlci': 16})
        for c_type, contents in ((1, {'merge': True}), (3, {'merge': True}), (2, {'dli': 0})):
            with self.subTest(c_type=c_type, contents=contents), self.assertRaisesRegex(
                    UnexpectedKeyword, rf"^RSVP: \[Class-Num 19\] unexpected keyword\(s\): '{next(iter(contents))}'$"):
                build(c_type, contents)

    def test_tcp_eno_suboption(self) -> 'None':
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        def build(suboption: 'Any') -> 'bytes':
            return TCP.from_fields(srcport=1, dstport=2, syn=True, options=[(69, {'suboptions': [suboption]})]).data

        build({'passive': True, 'aware': True})
        build({'tep': 0x21, 'data': b'\x01', 'explicit': True})
        for suboption, key in (({'tep': 0x21, 'passive': True}, 'passive'), ({'aware': True, 'data': b'\x01'}, 'data')):
            with self.subTest(suboption=suboption), self.assertRaisesRegex(
                    UnexpectedKeyword, rf"^TCP: \[OptNo 69\] suboption 0 unexpected keyword\(s\): '{key}'$"):
                build(suboption)


class DHCPv6PathTests(unittest.TestCase):
    """DHCPv6's entry check is ``_check_entry`` taking the metadata keys too."""

    def setUp(self) -> 'None':
        from pcapkit.protocols.application.dhcpv6 import protocol

        self.proto = protocol.DHCPv6.from_fields()
        self.model = protocol.Data_VendorOption

    def test_it_calls_check_entry(self) -> 'None':
        from pcapkit.protocols.protocol import ProtocolBase

        with unittest.mock.patch.object(ProtocolBase, '_check_entry') as check:
            self.proto._check_dhcpv6_entry(17, {'code': 1}, self.model, name='vendor option')
        check.assert_called_once_with({'code': 1}, self.model, name='[Option 17] vendor option', metadata=True)

    def test_what_it_takes_and_refuses(self) -> 'None':
        from pcapkit.utilities.exceptions import ProtocolError, UnexpectedKeyword

        self.proto._check_dhcpv6_entry(17, {'code': 1, '__declared__': b''}, self.model, name='vendor option')
        self.proto._check_dhcpv6_entry(17, self.model(code=1, data=b''), self.model, name='vendor option')
        with self.assertRaises(UnexpectedKeyword) as caught:
            self.proto._check_dhcpv6_entry(17, {'cdoe': 1}, self.model, name='vendor option')
        self.assertEqual(str(caught.exception),
                         "DHCPv6: [Option 17] vendor option unexpected keyword(s): 'cdoe' (did you mean 'code'?)")
        with self.assertRaisesRegex(ProtocolError, r'^DHCPv6: \[Option 17\] invalid vendor option: 1$'):
            self.proto._check_dhcpv6_entry(17, 1, self.model, name='vendor option')


class HandWrittenSetTests(unittest.TestCase):
    """A protocol checking an entry against a set it writes out says why."""

    @staticmethod
    def calls() -> 'dict[tuple[str, str], bool]':
        """Every ``_check_keywords`` call of a protocol module, by file and function: whether a ``# NOTE:`` leads it."""
        found = {}  # type: dict[tuple[str, str], bool]
        for path in sorted((ROOT / 'pcapkit' / 'protocols').rglob('*.py')):
            rel = path.relative_to(ROOT).as_posix()
            if rel == 'pcapkit/protocols/protocol.py':
                continue
            text = path.read_text(encoding='utf-8')
            lines = text.splitlines()
            for func in ast.walk(ast.parse(text)):
                if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                for node in ast.walk(func):
                    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                            and node.func.attr == '_check_keywords'):
                        found[(rel, func.name)] = lines[node.lineno - 2].strip().startswith('# NOTE:')
        return found

    def test_a_hand_written_set_says_why(self) -> 'None':
        silent = sorted(key for key, noted in self.calls().items() if not noted and key not in PENDING)
        self.assertEqual(silent, [], 'derive the set with _check_entry, or say why not in a # NOTE: above the call')

    def test_pending_entries_name_real_calls(self) -> 'None':
        self.assertEqual(sorted(set(PENDING) - set(self.calls())), [])


if __name__ == '__main__':
    unittest.main()
