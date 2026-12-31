# -*- coding: utf-8 -*-
"""#4407: a protocol declares how its data model rebuilds in ``__rebuild_aliases__``.

:meth:`ProtocolBase._make_data <pcapkit.protocols.protocol.ProtocolBase._make_data>`
derives the keywords for :meth:`make` from the table, in the syntax of
:func:`~pcapkit.utilities.functools.keyword_aliases`, and
:meth:`ProtocolBase.__init_subclass__ <pcapkit.protocols.protocol.ProtocolBase.__init_subclass__>`
checks the table as the class is made. A class with no table keeps the pass-through.

"""

import types
import unittest
import warnings
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): pure-Python control flow over octets built here, the same on every interpreter.
__tier__ = 'LATEST'


def probe(base: 'type', table: 'Any') -> 'type':
    """Make a subclass of ``base`` declaring ``table``."""
    return types.new_class('Probe', (base,), exec_body=lambda ns: ns.update(__rebuild_aliases__=table))


class TableCheckTests(unittest.TestCase):
    """A table that is wrong fails as its class is made."""

    def test_a_bad_entry_is_refused(self) -> 'None':
        from pcapkit.protocols.link.ethernet.protocol import Ethernet
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        bad = {
            'no mapping': (['dst'], 'aliases must be a mapping'),
            'no name': ({1: 'dst'}, 'alias 1 is no name'),
            'no keyword': ({'dst': 5}, "alias 'dst' stands for 5"),
            'a lone keyword': ({'dst': ('dst',)}, "alias 'dst' stands for ('dst',)"),
            'no function': ({'dst': ('dst', 'src')}, "alias 'dst' stands for ('dst', 'src')"),
            'a bad spread': ({'dst': {'x': 5}}, "alias 'dst.x' stands for 5"),
            'a keyword make lacks': ({'dst': 'nosuch'}, "Probe.make() takes no keyword 'nosuch'"),
            'one keyword twice': ({'dst': 'type', 'src': 'type'}, "'dst' and 'src' both stand for 'type'"),
            'a field given as well': ({'dst': 'src'}, "field(s) 'src' are given as they are"),
        }
        for name, (table, message) in bad.items():
            with self.subTest(name=name):
                with self.assertRaises(UnexpectedKeyword) as caught:
                    probe(Ethernet, table)
                self.assertIn(message, str(caught.exception))


class DerivedRebuildTests(unittest.TestCase):
    """What each kind of entry gives :meth:`make`."""

    @classmethod
    def setUpClass(cls) -> 'None':
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        cls.ethernet = Ethernet.from_fields(dst='00:11:22:33:44:55', src='66:77:88:99:aa:bb',
                                            type=0x88B5, payload=b'abcd')

    def test_a_rename(self) -> 'None':
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        made = probe(Ethernet, {'dst': None, 'src': 'dst'})._make_data(self.ethernet.info)
        self.assertEqual(made['dst'], '66:77:88:99:aa:bb')
        self.assertNotIn('src', made)

    def test_a_conversion(self) -> 'None':
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        made = probe(Ethernet, {'type': ('type', int)})._make_data(self.ethernet.info)
        self.assertIs(type(made['type']), int)
        self.assertEqual(made['type'], 0x88B5)

    def test_a_skip(self) -> 'None':
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        made = probe(Ethernet, {'src': None})._make_data(self.ethernet.info)
        self.assertEqual(sorted(made), ['dst', 'payload', 'type'])

    def test_a_spread_names_only_its_keys(self) -> 'None':
        from pcapkit.protocols.link.c_tag.protocol import C_Tag

        tag = C_Tag.from_fields(pcp=3, dei=True, vid=7, type=0x0800)
        made = probe(C_Tag, {'tci': {'vid': 'vid', 'pcp': 'pcp'}})._make_data(tag.info)
        self.assertEqual((made['vid'], int(made['pcp'])), (7, 3))
        self.assertNotIn('tci', made)
        self.assertNotIn('dei', made)

    def test_a_spread_of_no_mapping_gives_nothing(self) -> 'None':
        from pcapkit.protocols.link.c_tag.protocol import C_Tag

        tag = C_Tag.from_fields(vid=7, type=0x0800)
        data = C_Tag.__data__.from_dict({**tag.info.to_dict(), 'tci': None})
        made = probe(C_Tag, {'tci': {'vid': 'vid'}})._make_data(data)
        self.assertEqual(sorted(made), ['payload', 'type'])

    def test_the_payload_is_rebuilt(self) -> 'None':
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        made = probe(Ethernet, {})._make_data(self.ethernet.info)
        self.assertEqual(bytes(made['payload']), b'abcd')
        self.assertNotIn('raw', made)
        self.assertNotIn('packet', made)

    def test_an_absent_field_is_left_out(self) -> 'None':
        from pcapkit.protocols.link.ieee802_11.protocol import IEEE802_11

        frame = IEEE802_11.from_fields()
        self.assertNotIn('body', frame.info)
        made = IEEE802_11._make_data(frame.info)
        for name in ('body', 'fcs', 'trailer'):
            with self.subTest(name=name):
                self.assertNotIn(name, made)
        self.assertEqual(bytes(IEEE802_11.from_data(frame.info)), bytes(frame))

    def test_the_trailer_is_left_to_from_data(self) -> 'None':
        from pcapkit.protocols.link.eapol.protocol import EAPOL
        from pcapkit.utilities.warnings import TrailerWarning

        # An EAPOL-Start, its empty body followed by two octets of trailer.
        octets = bytes.fromhex('0201' '0000' '0000')
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', TrailerWarning)
            parsed = EAPOL(octets)
            self.assertEqual(parsed.info.trailer, b'\x00\x00')
            self.assertNotIn('trailer', EAPOL._make_data(parsed.info))
            self.assertEqual(bytes(EAPOL.from_data(parsed.info)), octets)

    def test_the_table_is_read_only(self) -> 'None':
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        table = {'src': None}
        klass = probe(Ethernet, table)
        table['dst'] = None
        self.assertEqual(dict(klass.__rebuild_aliases__), {'src': None})
        with self.assertRaises(TypeError):
            klass.__rebuild_aliases__['type'] = None

    def test_no_table_passes_every_field(self) -> 'None':
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        made = probe(Ethernet, None)._make_data(self.ethernet.info)
        expected = self.ethernet.info.to_dict()
        expected.pop('packet')
        self.assertEqual(made, expected)


class MigratedRebuildTests(unittest.TestCase):
    """A migrated protocol rebuilds from its table as its override did."""

    def test_it_declares_a_table_rather_than_an_override(self) -> 'None':
        from pcapkit.protocols.link.l2tpv2.protocol import L2TPv2

        self.assertNotIn('_make_data', vars(L2TPv2))
        self.assertIn('tunnelid', vars(L2TPv2)['__rebuild_aliases__'])

    def test_it_rebuilds_as_captured(self) -> 'None':
        from pcapkit.protocols.link.l2tpv2.protocol import L2TPv2

        # A data message without L, then a control message with L, S and a zero-length body.
        for octets in (bytes.fromhex('0002' '0001' '0002') + b'xy',
                       bytes.fromhex('c802' '000c' '0003' '0004' '0005' '0006')):
            with self.subTest(octets=octets.hex()):
                parsed = L2TPv2(octets)
                made = L2TPv2._make_data(parsed.info)
                self.assertEqual((made['tunnel_id'], made['session_id']),
                                 (parsed.info.tunnelid, parsed.info.sessionid))
                self.assertEqual(made['length_flag'], parsed.info.flags.len)
                self.assertNotIn('flags', made)
                self.assertEqual(bytes(L2TPv2.from_data(parsed.info)), octets)
                self.assertEqual(bytes(L2TPv2.from_data(parsed.info.to_dict())), octets)

    def test_the_tag_control_is_a_dict(self) -> 'None':
        from pcapkit.protocols.link.c_tag.protocol import C_Tag
        from pcapkit.protocols.link.s_tag.protocol import S_Tag
        from pcapkit.protocols.link.vlan.protocol import VLAN

        octets = bytes.fromhex('2008' '0800') + b'xy'
        for klass in (VLAN, C_Tag, S_Tag):
            with self.subTest(klass=klass.__name__):
                made = klass._make_data(C_Tag(octets).info)
                self.assertIs(type(made['tci']), dict)
                self.assertEqual(list(made['tci']), ['pcp', 'dei', 'vid'])
                made['tci']['vid'] = 9
                self.assertEqual(bytes(C_Tag.from_fields(**made))[:2], bytes.fromhex('2009'))


if __name__ == '__main__':
    unittest.main()
