# -*- coding: utf-8 -*-
"""TALI at SCTP payload protocol identifier 9 (#3010).

A layer reads one message of RFC 3094, section 3.1, its LENGTH least significant octet
first, with the PRIMITIVE of a version 2.0 message and the Primitive Operation of an
``mgmt`` one (RFC 3094, sections 4.4 and 4.5.1), and rebuilds byte for byte. ``TALI``
is the base of ``TALIv1`` and ``TALIv2``, which check a message against the LENGTH
values of Table 3 and Table 11. Through the base, a ``TALIContext`` names the member;
without one, the member is the one whose values take the message, version 1.0 where
both do (RFC 3094, section 4.3), on a parse, a construction and a rebuild alike. A
member refuses a ``TALIContext`` naming another version, as OSPF refuses a foreign
``version``, and a context given as an iterator is read once and kept. A
LENGTH outside the member's values, and an OPCODE of version 2.0 in version 1.0, warn
on a parse and on a rebuild and are refused on a construction, under every
``MIMIC``, as no engine dissects TALI at a PPID. A message whose structure breaks,
one too short for its PRIMITIVE among them, is refused under any context, and kept
as ``Raw`` behind SCTP.

"""
from __future__ import annotations

import io
import re
import unittest

from tests._support import VALUES, collect_protocol_warnings, mimic

#: Test tier (#1958): hand-picked round-trip cases, not a sweep.
__tier__ = 'ALL'


def sctp(raw: bytes, ppid: int = 9, context: 'object' = None) -> 'object':
    """The layer SCTP dispatches a DATA chunk of ``raw`` to, given ``context``."""
    from pcapkit.protocols.transport.sctp.protocol import SCTP

    chunk = bytes([0, 3]) + (16 + len(raw)).to_bytes(2, 'big') + bytes(8) + ppid.to_bytes(4, 'big') + raw
    packet = bytes.fromhex('0d0d0d0d' '00000001' '00000000') + chunk + bytes(-len(chunk) % 4)
    return SCTP(packet, len(packet), context=context).payload


def message(opcode: bytes, payload: bytes = b'') -> bytes:
    """A TALI message of ``opcode`` carrying ``payload``."""
    return b'TALI' + opcode + len(payload).to_bytes(2, 'little') + payload


def member(version: str) -> type:
    """The member reading TALI ``version``."""
    from pcapkit.protocols.application.taliv1.protocol import TALIv1
    from pcapkit.protocols.application.taliv2.protocol import TALIv2

    return {'1.0': TALIv1, '2.0': TALIv2}[version]


#: Messages, the version of the member each reads as, the fields each reads, and the
#: ``make()`` keywords that build it.
MESSAGES = (
    (message(b'test'), '1.0', {'opcode': 'test', 'length': 0, 'data': b''}, {'opcode': 'test'}),
    (message(b'sccp', bytes(range(12))), '1.0', {'opcode': 'sccp', 'length': 12, 'data': bytes(range(12))},
     {'opcode': 'sccp', 'data': bytes(range(12))}),
    (message(b'xsrv', b'abcdxy'), '2.0', {'opcode': 'xsrv', 'length': 6, 'primitive': b'abcd', 'data': b'xy'},
     {'opcode': 'xsrv', 'primitive': b'abcd', 'data': b'xy'}),
    (message(b'mgmt', b'abcd' + (7).to_bytes(4, 'little') + b'xy'), '2.0',
     {'opcode': 'mgmt', 'length': 10, 'primitive': b'abcd', 'operation': 7, 'data': b'xy'},
     {'opcode': 'mgmt', 'primitive': b'abcd', 'operation': 7, 'data': b'xy'}),
    (message(b'mgmt', b'abcdxy'), '2.0', {'opcode': 'mgmt', 'length': 6, 'primitive': b'abcd', 'data': b'xy'},
     {'opcode': 'mgmt', 'primitive': b'abcd', 'data': b'xy'}),
)

#: Messages only one version's LENGTH values take, by that version (RFC 3094, Tables 3
#: and 11).
ONE_VERSION = (
    ('1.0', message(b'mtp3', bytes(5))),
    ('1.0', message(b'mtp3', bytes(7))),
    ('2.0', message(b'sccp', bytes(9))),
    ('2.0', message(b'sccp', bytes(11))),
    ('2.0', message(b'saal', bytes(8))),
    ('2.0', message(b'saal', bytes(10))),
    ('2.0', message(b'mgmt', b'abcd')),
    ('2.0', message(b'xsrv', b'abcd')),
    ('2.0', message(b'spcl', b'abcd')),
)

#: Messages both versions' LENGTH values take, which read as version 1.0.
BOTH_VERSIONS = (
    message(b'test'), message(b'moni', bytes(200)), message(b'sccp', bytes(12)), message(b'isot', bytes(8)),
    message(b'mtp3', bytes(8)), message(b'saal', bytes(11)), message(b'saal', bytes(280)),
)

#: Messages neither version's LENGTH values take, the version of the member each reads
#: as, and what each warns.
NONCONFORMING = (
    (message(b'test', b'x'), '1.0', "TALI: invalid length: 1 of 'test', not 0 to 0 in version 1.0"),
    (message(b'moni', bytes(201)), '1.0', "TALI: invalid length: 201 of 'moni', not 0 to 200 in version 1.0"),
    (message(b'sccp', bytes(8)), '1.0', "TALI: invalid length: 8 of 'sccp', not 12 to 265 in version 1.0"),
    (message(b'mgmt', b'abcd' + bytes(4093)), '2.0',
     "TALI: invalid length: 4097 of 'mgmt', not 4 to 4096 in version 2.0"),
)

#: Messages one version takes but the one a ``TALIContext`` names does not, by that
#: version and what each warns (RFC 3094, Tables 3 and 11).
VERSIONED = (
    ('1.0', message(b'sccp', bytes(9)), "TALI: invalid length: 9 of 'sccp', not 12 to 265 in version 1.0"),
    ('1.0', message(b'saal', bytes(8)), "TALI: invalid length: 8 of 'saal', not 11 to 280 in version 1.0"),
    ('1.0', message(b'mgmt', b'abcd'), "TALI: invalid opcode: 'mgmt', with its primitive, not of version 1.0"),
    ('1.0', message(b'xsrv', b'abcd'), "TALI: invalid opcode: 'xsrv', with its primitive, not of version 1.0"),
    ('1.0', message(b'spcl', b'abcd'), "TALI: invalid opcode: 'spcl', with its primitive, not of version 1.0"),
    ('2.0', message(b'mtp3', bytes(5)), "TALI: invalid length: 5 of 'mtp3', not 8 to 280 in version 2.0"),
    ('2.0', message(b'mtp3', bytes(7)), "TALI: invalid length: 7 of 'mtp3', not 8 to 280 in version 2.0"),
)

#: Messages whose structure breaks, by what each refusal reads.
MALFORMED = (
    (b'TALJtest\x00\x00', "TALI: invalid sync: b'TALJ'"),
    (b'TALIabcd\x00\x00', "TALI: unsupported opcode: b'abcd'"),
    (b'TALItest\x01\x00', 'TALI: invalid length: 1, of 0 octet(s)'),
    (message(b'xsrv', b'ab'), "TALI: invalid length: 2 of 'xsrv', too short for the primitive"),
    (message(b'mgmt', b'ab'), "TALI: invalid length: 2 of 'mgmt', too short for the primitive"),
    (message(b'spcl', b''), "TALI: invalid length: 0 of 'spcl', too short for the primitive"),
    (b'TALItest', 'TALI: invalid format: 8 octet(s) for the header'),
)


class TALITests(unittest.TestCase):
    """TALI messages."""

    def test_each_message_round_trips(self) -> None:
        from pcapkit.protocols.application.tali.protocol import TALI

        for raw, version, fields, keywords in MESSAGES:
            with self.subTest(fields=fields):
                with collect_protocol_warnings() as caught:
                    layer = sctp(raw)
                self.assertEqual(caught, [])
                self.assertIs(type(layer), member(version))
                self.assertEqual(layer.info_name, 'tali')
                self.assertEqual({key: layer.info[key] for key in fields}, fields)
                for key in ('primitive', 'operation'):
                    if key not in fields:
                        self.assertNotIn(key, layer.info)
                for data in (layer.info, layer.info.to_dict()):
                    self.assertEqual(TALI.from_data(data).data, raw)
                self.assertEqual(TALI.from_fields(**keywords).data, raw)

    def test_a_construction_names_what_its_opcode_carries(self) -> None:
        from pcapkit.protocols.application.tali.protocol import TALI
        from pcapkit.utilities.exceptions import ProtocolError

        for keywords in ({'opcode': 'test', 'primitive': b'abcd'}, {'opcode': 'xsrv'},
                         {'opcode': 'mgmt', 'primitive': b'abcd', 'data': b'wxyz'}, {}, {'opcode': 'nope'},
                         {'opcode': ['test']}):
            with self.subTest(keywords=keywords), self.assertRaises(ProtocolError):
                TALI.from_fields(**keywords)

    def test_data_or_fields_of_no_opcode_are_refused_on_every_path(self) -> None:
        from pcapkit.protocols.application.tali.protocol import TALI, TALIContext
        from pcapkit.utilities.exceptions import ProtocolError

        for given, refused in (({}, 'None'), ({'data': b''}, 'None'), ({'opcode': None, 'data': b'x'}, 'None'),
                               ({'opcode': 'nope', 'data': b''}, "'nope'"), ({'opcode': 1}, '1')):
            for version in (None, '1.0', '2.0'):
                context = None if version is None else TALIContext(version)
                classes = (TALI,) if version is None else (TALI, member(version))
                for klass in classes:
                    calls = {
                        'from_data': lambda: klass.from_data(given, context=context),
                        'from_fields': lambda: klass.from_fields(context=context, **given),
                        'construction': lambda: klass(context=context, **given),
                    }
                    for path, call in calls.items():
                        with self.subTest(given=given, version=version, klass=klass.__name__, path=path):
                            with self.assertRaisesRegex(ProtocolError, f'^TALI: unsupported opcode: {re.escape(refused)}$'):
                                call()

    def test_a_dict_without_data_builds_a_message_of_none(self) -> None:
        from pcapkit.protocols.application.tali.protocol import TALI

        for klass in (TALI, member('1.0')):
            with self.subTest(klass=klass.__name__):
                layer = klass.from_data({'opcode': 'test'})
                self.assertIs(type(layer), member('1.0'))
                self.assertEqual(layer.data, message(b'test'))

    def test_a_construction_is_refused_what_it_cannot_make(self) -> None:
        from pcapkit.protocols.application.tali.protocol import TALI
        from pcapkit.utilities.exceptions import ProtocolError

        for keywords, refused in (
                ({'opcode': 'sccp', 'data': 'x'}, "invalid data: 'x'"),
                ({'opcode': 'xsrv', 'primitive': b'abcd', 'operation': 1}, "invalid operation: 1 for 'xsrv'"),
                ({'opcode': 'mgmt', 'primitive': b'abcd', 'operation': -1}, 'invalid operation: -1'),
                ({'opcode': 'xsrv', 'primitive': b'abc'}, "invalid primitive: b'abc'"),
                ({'opcode': 'sccp', 'data': bytes(0x10000)}, 'invalid length: 65536 octet(s)'),
        ):
            with self.subTest(refused=refused), self.assertRaisesRegex(ProtocolError, f'^TALI: {re.escape(refused)}$'):
                TALI.from_fields(**keywords)

    def test_a_rule_neither_version_takes_warns_and_is_refused_on_a_construction(self) -> None:
        from pcapkit.protocols.application.tali.protocol import TALI
        from pcapkit.utilities.exceptions import ProtocolError

        for value in VALUES:
            for raw, version, warned in NONCONFORMING:
                with self.subTest(mimic=value, warned=warned), mimic(value):
                    with collect_protocol_warnings() as caught:
                        layer = TALI(raw, len(raw))
                    self.assertEqual(caught, [warned])
                    self.assertIs(type(layer), member(version))
                    with collect_protocol_warnings() as caught:
                        self.assertEqual(TALI.from_data(layer.info).data, raw)
                    self.assertEqual(caught, [warned])
                    with self.assertRaisesRegex(ProtocolError, f'^{re.escape(warned)}$'):
                        TALI.from_fields(**TALI._make_data(layer.info))

    def test_a_context_names_the_version_whose_rules_apply(self) -> None:
        from pcapkit.protocols.application.tali.protocol import TALI, TALIContext
        from pcapkit.utilities.exceptions import ProtocolError

        for version, raw, warned in VERSIONED:
            context = TALIContext(version)
            with self.subTest(version=version, warned=warned):
                with collect_protocol_warnings() as caught:
                    layer = sctp(raw)
                    self.assertEqual(TALI.from_fields(**TALI._make_data(layer.info)).data, raw)
                self.assertEqual(caught, [])
                self.assertIsNot(type(layer), member(version))
                for value in VALUES:
                    with mimic(value):
                        with collect_protocol_warnings() as caught:
                            layer = sctp(raw, context=context)
                            self.assertIs(type(layer), member(version))
                            self.assertEqual(TALI.from_data(layer.info, context=context).data, raw)
                        self.assertEqual(caught, [warned, warned])
                        with self.assertRaisesRegex(ProtocolError, f'^{re.escape(warned)}$'):
                            TALI.from_fields(context=context, **TALI._make_data(layer.info))

    def test_a_context_names_the_member_on_every_path(self) -> None:
        from pcapkit.corekit.context import ContextRegistry
        from pcapkit.protocols.application.tali.protocol import TALI, TALIContext

        raw = message(b'test')
        for version in ('1.0', '2.0'):
            for context in (TALIContext(version), ContextRegistry(TALIContext(version)),
                            {'TALI': TALIContext(version)}, [TALIContext(version)]):
                with self.subTest(version=version, context=context):
                    built = (TALI(raw, context=context), TALI(io.BytesIO(raw), context=context),
                             TALI(opcode='test', context=context), TALI.from_fields(opcode='test', context=context),
                             TALI.from_data(TALI(raw).info, context=context), sctp(raw, context=context))
                    self.assertEqual([type(layer) for layer in built], [member(version)] * len(built))
                    self.assertEqual([layer.data for layer in built], [raw] * len(built))
                    self.assertEqual(built[0].name, f'Transport Adapter Layer Interface version {version}')

    def test_without_a_context_the_member_is_the_one_whose_values_take_the_message(self) -> None:
        from pcapkit.protocols.application.tali.protocol import TALI

        cases = [*ONE_VERSION, *(('1.0', raw) for raw in BOTH_VERSIONS)]
        for version, raw in cases:
            with self.subTest(version=version, raw=raw[4:10]), collect_protocol_warnings() as caught:
                info = TALI(raw).info
                built = (TALI(raw), TALI(io.BytesIO(raw)), sctp(raw), TALI(**TALI._make_data(info)),
                         TALI.from_fields(**TALI._make_data(info)), TALI.from_data(info),
                         TALI.from_data(info.to_dict()))
                self.assertEqual([type(layer) for layer in built], [member(version)] * len(built))
                self.assertEqual([layer.data for layer in built], [raw] * len(built))
            self.assertEqual(caught, [])

    def test_a_from_data_keyword_takes_precedence_in_picking_the_member(self) -> None:
        from pcapkit.protocols.application.tali.protocol import TALI

        info = TALI(message(b'sccp', bytes(12))).info
        layer = TALI.from_data(info, data=bytes(9))
        self.assertIs(type(layer), member('2.0'))
        self.assertEqual(layer.data, message(b'sccp', bytes(9)))

    def test_each_member_reads_and_builds_by_its_own_version(self) -> None:
        for version, raw, warned in VERSIONED:
            klass = member(version)
            with self.subTest(version=version, raw=raw[4:10]):
                with collect_protocol_warnings() as caught:
                    layer = klass(raw)
                    self.assertIs(type(klass.from_data(layer.info)), klass)
                self.assertEqual(caught, [warned, warned])
                self.assertIs(type(layer), klass)
        for version, raw in ONE_VERSION:
            klass = member(version)
            with self.subTest(version=version, raw=raw[4:10]), collect_protocol_warnings() as caught:
                built = (klass(raw), klass(**klass._make_data(klass(raw).info)),
                         klass.from_fields(**klass._make_data(klass(raw).info)))
                self.assertEqual([type(layer) for layer in built], [klass] * len(built))
            self.assertEqual(caught, [])

    def test_a_member_refuses_a_context_naming_another_version(self) -> None:
        from pcapkit.corekit.context import ContextRegistry
        from pcapkit.protocols.application.tali.data import TALI as Data_TALI
        from pcapkit.protocols.application.tali.protocol import TALI, TALIContext
        from pcapkit.protocols.application.tali.schema import TALI as Schema_TALI
        from pcapkit.utilities.exceptions import ProtocolError

        class Outside(TALI, schema=Schema_TALI, data=Data_TALI):
            _version = '1.0'

        raw = message(b'test')
        info = TALI(raw).info
        for klass, own, other in ((member('1.0'), '1.0', '2.0'), (member('2.0'), '2.0', '1.0'),
                                  (Outside, '1.0', '2.0')):
            calls = {
                'parse': lambda context: klass(raw, context=context),
                'stream': lambda context: klass(io.BytesIO(raw), context=context),
                'construction': lambda context: klass(opcode='test', context=context),
                'from_fields': lambda context: klass.from_fields(opcode='test', context=context),
                'from_data': lambda context: klass.from_data(info, context=context),
            }
            refused = f"^{klass.__name__}: no version of its own to match TALIContext\\('{other}'\\)$"
            for path, call in calls.items():
                for shape in (lambda version: TALIContext(version), lambda version: [TALIContext(version)],
                              lambda version: ContextRegistry(TALIContext(version)),
                              lambda version: {'TALI': TALIContext(version)}):
                    with self.subTest(member=klass.__name__, path=path, context=shape(other)):
                        with self.assertRaisesRegex(ProtocolError, refused):
                            call(shape(other))
                        self.assertIs(type(call(shape(own))), klass)
                        self.assertIs(type(call(None)), klass)

    def test_a_context_given_as_an_iterator_is_read_once_and_kept(self) -> None:
        from pcapkit.protocols.application.tali.protocol import TALI, TALIContext

        raw = message(b'test')
        info = TALI(raw).info
        for version in ('1.0', '2.0'):
            klass = member(version)
            calls = {
                'parse': lambda context: TALI(raw, context=context),
                'stream': lambda context: TALI(io.BytesIO(raw), context=context),
                'construction': lambda context: TALI(opcode='test', context=context),
                'from_fields': lambda context: TALI.from_fields(opcode='test', context=context),
                'from_data': lambda context: TALI.from_data(info, context=context),
                'sctp': lambda context: sctp(raw, context=context),
                'member parse': lambda context: klass(raw, context=context),
                'member from_fields': lambda context: klass.from_fields(opcode='test', context=context),
                'member from_data': lambda context: klass.from_data(info, context=context),
            }
            for path, call in calls.items():
                context = TALIContext(version)
                with self.subTest(version=version, path=path):
                    layer = call(iter([context]))
                    self.assertIs(type(layer), klass)
                    self.assertIs(layer.context.match(TALIContext.protocol()), context)
                    self.assertNotIn('_probed_context', vars(layer))

    def test_a_subclass_of_the_base_is_built_as_itself(self) -> None:
        from pcapkit.protocols.application.tali.data import TALI as Data_TALI
        from pcapkit.protocols.application.tali.protocol import TALI
        from pcapkit.protocols.application.tali.schema import TALI as Schema_TALI

        class Outside(TALI, schema=Schema_TALI, data=Data_TALI):
            _version = '1.0'

        outside = Outside
        raw = message(b'test')
        built = (outside(raw), outside(opcode='test'), outside.from_fields(opcode='test'),
                 outside.from_data(TALI(raw).info))
        self.assertEqual([type(layer) for layer in built], [outside] * len(built))

    def test_the_base_is_given_octets_or_fields(self) -> None:
        from pcapkit.protocols.application.tali.protocol import TALI

        with self.assertRaisesRegex(TypeError, r'^TALI: nothing to parse; build one with TALI\.from_fields\(\)$'):
            TALI(None)  # type: ignore[arg-type]

    def test_a_context_names_version_1_0_or_2_0(self) -> None:
        from pcapkit.protocols.application.tali.protocol import TALIContext
        from pcapkit.utilities.exceptions import ProtocolError

        context = TALIContext('2.0')
        self.assertEqual((context.version, context.protocol(), repr(context)), ('2.0', ('TALI',), "TALIContext('2.0')"))
        for version in ('3.0', '1', 1, 2.0, None, b'1.0'):
            with self.subTest(version=version), self.assertRaisesRegex(ProtocolError, '^TALI: invalid version: '):
                TALIContext(version)  # type: ignore[arg-type]

    def test_a_broken_structure_is_refused(self) -> None:
        from pcapkit.protocols.application.tali.protocol import TALI, TALIContext
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities.exceptions import ProtocolError

        for version in (None, '1.0', '2.0'):
            context = None if version is None else TALIContext(version)
            for raw, refused in MALFORMED:
                with self.subTest(refused=refused, version=version):
                    with self.assertRaisesRegex(ProtocolError, f'^{re.escape(refused)}$'):
                        TALI(raw, len(raw), context=context)
                    with collect_protocol_warnings() as caught:
                        self.assertIsInstance(sctp(raw, context=context), Raw)
                    self.assertEqual(caught, [])

    def test_the_base_lists_its_members_and_each_member_itself(self) -> None:
        from pcapkit.protocols.application.tali.protocol import TALI
        from pcapkit.utilities.exceptions import IntError

        self.assertEqual(TALI.id(), ('TALIv1', 'TALIv2'))
        for version, name in (('1.0', 'TALIv1'), ('2.0', 'TALIv2')):
            with self.subTest(member=name):
                self.assertTrue(issubclass(member(version), TALI))
                self.assertEqual(member(version).id(), (name,))
                with self.assertRaises(IntError):
                    member(version).index_member()


if __name__ == '__main__':
    unittest.main()
