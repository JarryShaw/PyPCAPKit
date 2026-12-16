# -*- coding: utf-8 -*-
"""A key of a nested mapping a builder spreads over its keywords is refused, not dropped (#3626).

A builder taking a data model's nested ``flags`` as a mapping, through a mapping
alias of :func:`~pcapkit.utilities.functools.keyword_aliases` (#3602), spread
the keys its map names over its keywords and dropped any other, so a misspelt
flag built the item from its default. Each case below misspells one key, and
expects the :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword` the item's
keyword check raises.

A key the nested data model defines is still taken, a derived one included, so
a parsed item still rebuilds from its ``to_dict()``.

"""
from __future__ import annotations

import collections.abc
import unittest
import warnings
from typing import TYPE_CHECKING, NamedTuple

from tests.protocols import _model_items

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): hand-picked builds, one per mapping alias.
__tier__ = 'ALL'


class Case(NamedTuple):
    """One item whose builder spreads a nested mapping, and a misspelt key of it."""

    #: Generator family label, e.g. ``'tcp-mptcp'``.
    family: 'str'
    #: Generator case name of the item's code, e.g. ``'MP_CAPABLE'``.
    name: 'str'
    #: The item's builder, as ``TCP._make_mptcp_capable``.
    builder: 'str'
    #: Keywords the item needs besides the mapping.
    common: 'dict[str, Any]'
    #: The field the builder spreads.
    alias: 'str'
    #: The nested mapping, under the data model's names.
    fields: 'dict[str, Any]'
    #: A misspelling of one of :attr:`fields`, and the key it misspells.
    typo: 'tuple[str, str]'

    @property
    def label(self) -> 'str':
        """``family/name``."""
        return f'{self.family}/{self.name}'


def _cases() -> 'list[Case]':
    ipv6 = []  # type: list[Case]
    for family, proto in (('hopopt-option', 'HOPOPT'), ('ipv6-opts-option', 'IPv6_Opts')):
        ipv6 += [
            Case(family, 'MPL_Option', f'{proto}._make_opt_mpl', {'seq': 3}, 'flags', {'max': True, 'drop': True},
                 ('dorp', 'drop')),
            Case(family, 'RPL_Option_0x63', f'{proto}._make_opt_rpl', {'id': 4, 'rank': 5}, 'flags',
                 {'down': True, 'fwd_err': True}, ('fwd_eror', 'fwd_err')),
            Case(family, 'IP_DFF', f'{proto}._make_opt_ip_dff', {'seq': 6}, 'flags', {'dup': True, 'ret': True},
                 ('rett', 'ret')),
        ]
    return [
        *ipv6,
        Case('ipv6-route-type', 'Segment_Routing_Header', 'IPv6_Route._make_data_type_srh',
             {'segments': ['2001:db8::1']}, 'flags', {'oam': True}, ('oma', 'oam')),
        Case('tcp-mptcp', 'MP_CAPABLE', 'TCP._make_mptcp_capable', {'skey': 0x0102030405060708}, 'flags',
             {'req': True, 'hsa': True}, ('hsaa', 'hsa')),
        Case('hip-parameter', 'ROUTE_DST', 'HIP._make_param_route_dst', {}, 'flags',
             {'symmetric': True, 'must_follow': True}, ('symetric', 'symmetric')),
        Case('hip-parameter', 'ROUTE_VIA', 'HIP._make_param_route_via', {}, 'flags',
             {'symmetric': True, 'reserved': 5}, ('reservd', 'reserved')),
        Case('hip-parameter', 'REG_INFO', 'HIP._make_param_reg_info', {'reg_type': [1, 2]}, 'lifetime',
             {'min_exponent': 3, 'max_exponent': 9}, ('max_exponnet', 'max_exponent')),
        Case('mh-option', 'Timestamp_Option', 'MH._make_opt_timestamp', {}, 'pmip_timestamp',
             {'seconds': 0x01020304, 'fraction': 5}, ('fracton', 'fraction')),
        Case('sctp-chunk', 'Payload_Data', 'SCTP._make_chunk_data', {'data': b'\x01\x02\x03', 'tsn': 1}, 'flags',
             {'I': True, 'U': True, 'B': False}, ('UU', 'U')),
        Case('sctp-chunk', 'Payload_Data_supporting_Interleaving', 'SCTP._make_chunk_i_data',
             {'data': b'\x01\x02\x03', 'tsn': 1, 'mid': 2}, 'flags', {'I': True, 'E': False}, ('EE', 'E')),
        Case('sctp-chunk', 'Abort', 'SCTP._make_chunk_abort', {}, 'flags', {'T': True}, ('TT', 'T')),
        Case('sctp-chunk', 'Shutdown_Complete', 'SCTP._make_chunk_shutdown_complete', {}, 'flags', {'T': True},
             ('TT', 'T')),
        Case('httpv2-frame', 'DATA', 'HTTPv2._make_http_data', {'data': b'ab'}, 'flags',
             {'END_STREAM': True, 'PADDED': True}, ('END_STREM', 'END_STREAM')),
        Case('httpv2-frame', 'HEADERS', 'HTTPv2._make_http_headers', {'fragment': b'ab'}, 'flags',
             {'END_STREAM': True, 'END_HEADERS': True}, ('END_HEADER', 'END_HEADERS')),
        Case('httpv2-frame', 'SETTINGS', 'HTTPv2._make_http_settings', {'settings': []}, 'flags', {'ACK': True},
             ('ACKK', 'ACK')),
        Case('httpv2-frame', 'PUSH_PROMISE', 'HTTPv2._make_http_push_promise', {'promised_sid': 2}, 'flags',
             {'END_HEADERS': True, 'PADDED': True}, ('PADDDED', 'PADDED')),
        Case('httpv2-frame', 'PING', 'HTTPv2._make_http_ping', {'opaque_data': bytes(range(1, 9))}, 'flags',
             {'ACK': True}, ('ACK_', 'ACK')),
        Case('httpv2-frame', 'CONTINUATION', 'HTTPv2._make_http_continuation', {'fragment': b'ab'}, 'flags',
             {'END_HEADERS': True}, ('END_HEADRES', 'END_HEADERS')),
    ]


class MappingAliasKeywordTests(unittest.TestCase):
    """Each nested mapping refuses a key that neither its builder nor its data model names."""

    generator = None  # type: Any
    codes = {}  # type: dict[tuple[str, str], Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.generator = _model_items.generator()
        cls.codes = {(case.family, case.name): case.code for case in cls.generator.cases()}

    def build(self, case: 'Case', fields: 'Any') -> 'bytes':
        """The octets of ``case``'s item, built from ``fields``."""
        family = self.generator.FAMILY_MAP[case.family]
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            return bytes(family.build(self.codes[case.family, case.name], fields))

    def test_every_mapping_alias_has_a_case(self) -> None:
        """Each mapping alias of a builder pcapkit ships has a case here."""
        import importlib
        import pkgutil

        import pcapkit.protocols
        from pcapkit.protocols.protocol import ProtocolBase

        found = set()
        for module in pkgutil.walk_packages(pcapkit.protocols.__path__, 'pcapkit.protocols.'):
            if not module.name.endswith('.protocol'):
                continue
            for cls in vars(importlib.import_module(module.name)).values():
                if isinstance(cls, type) and issubclass(cls, ProtocolBase) and cls.__module__ == module.name:
                    found.update((f'{cls.__name__}.{name}', alias) for name, func in vars(cls).items()
                                 for alias, target in getattr(func, '__keyword_aliases__', {}).items()
                                 if isinstance(target, collections.abc.Mapping))
        # NOTE: HIP's locator builder takes a locator's address or its mapping, and its suite is #3628's.
        found.discard(('HIP._make_locator', 'locator'))
        self.assertEqual(sorted(found), sorted((case.builder, case.alias) for case in _cases()))

    def test_a_misspelt_key_is_refused(self) -> None:
        """A key the map does not name and the nested data model does not define raises."""
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        for case in _cases():
            wrong, right = case.typo
            fields = {(wrong if key == right else key): value for key, value in case.fields.items()}
            with self.subTest(case.label):
                pattern = rf"\[{case.alias}\] unexpected keyword\(s\): '{wrong}' \(did you mean '{right}'\?\)"
                with self.assertRaisesRegex(UnexpectedKeyword, pattern):
                    self.build(case, {**case.common, case.alias: fields})

    def test_the_spelt_keys_build_as_before(self) -> None:
        """The keys the map names build the item, as they did."""
        for case in _cases():
            with self.subTest(case.label):
                self.assertNotEqual(self.build(case, {**case.common, case.alias: case.fields}),
                                    self.build(case, case.common))

    def test_a_parsed_item_rebuilds_from_its_to_dict(self) -> None:
        """The nested ``to_dict()``, its derived fields and metadata included, is taken."""
        for case in _cases():
            with self.subTest(case.label):
                octets = self.build(case, {**case.common, case.alias: case.fields})
                family = self.generator.FAMILY_MAP[case.family]
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    rebuilt = _model_items.rebuilds(family, self.codes[case.family, case.name], octets)[1]
                self.assertEqual(rebuilt.hex(), octets.hex())

    def test_a_field_the_nested_model_derives_is_taken(self) -> None:
        """A REG_INFO's ``lifetime`` holds ``min`` and ``max``, derived from the exponents the map names."""
        case = next(case for case in _cases() if case.label == 'hip-parameter/REG_INFO')
        octets = self.build(case, {**case.common, case.alias: case.fields})
        family = self.generator.FAMILY_MAP[case.family]
        nested = _model_items.item(family, self.codes[case.family, case.name], octets).to_dict()[case.alias]
        self.assertEqual(sorted(set(nested) - set(case.fields)), ['max', 'min'])
        self.assertEqual(self.build(case, {**case.common, case.alias: dict(nested)}).hex(), octets.hex())

    def test_a_data_model_given_under_the_alias_is_spread_unchecked(self) -> None:
        """A nested data model, as a rebuild from the parsed item gives, is spread as before."""
        case = next(case for case in _cases() if case.label == 'hip-parameter/ROUTE_DST')
        octets = self.build(case, {**case.common, case.alias: case.fields})
        family = self.generator.FAMILY_MAP[case.family]
        flags = getattr(_model_items.item(family, self.codes[case.family, case.name], octets), case.alias)
        self.assertEqual(self.build(case, {**case.common, case.alias: flags}).hex(), octets.hex())


class HelperTests(unittest.TestCase):
    """The helpers resolving a nested data model, on what no shipped model gives them."""

    def test_a_nested_model_is_read_off_the_class_annotating_it(self) -> None:
        from pcapkit.corekit.infoclass import Info
        from pcapkit.protocols.internet.hip.data import Flags
        from pcapkit.protocols.protocol import _nested_models

        class Base(Info):
            """A model annotating ``flags`` as HIP's data module names it."""

            __module__ = Flags.__module__
            flags: 'Flags | int'

        class Child(Base):
            """A model annotating no ``flags`` of its own."""

            count: 'int'

        self.assertEqual(_nested_models(Child, 'flags'), [Flags])
        self.assertEqual(_nested_models(Child, 'count'), [])
        self.assertEqual(_nested_models(Child, 'other'), [])

    def test_an_annotation_that_is_no_string_is_taken_as_it_is(self) -> None:
        from pcapkit.corekit.infoclass import Info
        from pcapkit.protocols.internet.hip.data import Flags
        from pcapkit.protocols.protocol import _nested_models

        namespace = {'Info': Info, 'Flags': Flags, '__name__': __name__}  # type: dict[str, Any]
        # NOTE: Compiled without this module's postponed annotations, so each is the class itself.
        source = compile('class Model(Info):\n    flags: Flags\n    count: int\n', '<model>', 'exec', dont_inherit=True)
        exec(source, namespace)  # pylint: disable=exec-used
        self.assertEqual(_nested_models(namespace['Model'], 'flags'), [Flags])
        self.assertEqual(_nested_models(namespace['Model'], 'count'), [])

    def test_an_alias_whose_nested_fields_cannot_be_known_is_left_out(self) -> None:
        from unittest import mock

        from pcapkit.protocols import protocol
        from pcapkit.protocols.internet.hip.protocol import HIP

        builder = HIP.__dict__['_make_param_route_dst']
        self.assertIn('flags', protocol._builder_alias_fields(builder, HIP))
        with mock.patch.object(protocol, '_fields_of', return_value=None):
            self.assertEqual(dict(protocol._builder_alias_fields.__wrapped__(builder, HIP)), {})


if __name__ == '__main__':
    unittest.main()
