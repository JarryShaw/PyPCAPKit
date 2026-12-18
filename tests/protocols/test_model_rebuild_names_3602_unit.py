# -*- coding: utf-8 -*-
"""GitHub issue #3602: a rebuild from a parsed item's data model keeps the fields its builder names differently.

A ``_make_*`` builder takes some fields under other names than its data model gives
them, such as TCP Timestamps' ``tsval`` and ``tsecr`` for the model's ``timestamp`` and
``echo``, or the flags a model nests in a ``flags`` mapping, so a rebuild from the
model's fields, or from its ``to_dict()``, dropped them. Each case here builds an item
from values its defaults are not, under the builder's own keywords, and requires:

* a rebuild from the parsed item's data model, and one from its ``to_dict()``, to give
  the octets parsed;
* the values under the data model's names alone to build the same octets;
* the octets to differ from those of the item without them, so a dropped field shows;
* a value given under both names to be refused with
  :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword`, or, where the model's name is
  the exact value of a field it derives another from, to win;
* each of the model's names to reach the builder through
  :func:`~pcapkit.utilities.functools.keyword_aliases`, which records it on the
  builder for a check of the keywords given it.

A case whose builder now takes the model's shape of a value under its own name has no
second name to give. Every octet string is built here.

"""
from __future__ import annotations

import unittest
import warnings
from typing import TYPE_CHECKING, NamedTuple

from tests.protocols import _model_items

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): hand-picked parse -> rebuild round trips.
__tier__ = 'ALL'


class Case(NamedTuple):
    """One item, and the fields of it that its builder and its data model name differently."""

    #: Generator family label, e.g. ``'tcp-option'``.
    family: 'str'
    #: Generator case name of the item's code, e.g. ``'Timestamps'``.
    name: 'str'
    #: Keywords the builder and the data model name alike.
    common: 'dict[str, Any]'
    #: The fields under the builder's keywords.
    keyword: 'dict[str, Any]'
    #: The same values under the data model's names.
    model: 'dict[str, Any]'
    #: Keywords whose model's name, given as well, wins rather than clashes: the
    #: builder's keyword is a value the data model derives from the field.
    overrides: 'tuple[str, ...]' = ()
    #: Whether :attr:`model` is the model's shape of a value the builder now takes
    #: under its own name as well, rather than a second name for it.
    shape: 'bool' = False

    @property
    def label(self) -> 'str':
        """``family/name``."""
        return f'{self.family}/{self.name}'


def _cases() -> 'list[Case]':
    from pcapkit.const.hip.ecdsa_curve import ECDSACurve
    from pcapkit.corekit.multidict import OrderedMultiDict
    from pcapkit.corekit.ntp_timestamp import NTPTimestamp

    ipv6 = []  # type: list[Case]
    for family in ('hopopt-option', 'ipv6-opts-option'):
        ipv6 += [
            Case(family, 'Home_Address', {}, {'addr': '2001:db8::1'}, {'address': '2001:db8::1'}),
            Case(family, 'Line_Identification_Option', {}, {'id': b'line-2'}, {'line_id': b'line-2'}),
            Case(family, 'Router_Alert', {}, {'alert': 2}, {'value': 2}),
            Case(family, 'MPL_Option', {'seq': 3}, {'max': True, 'drop': True},
                 {'flags': {'max': True, 'drop': True}}),
            Case(family, 'RPL_Option_0x63', {'id': 4, 'rank': 5}, {'down': True, 'fwd_err': True},
                 {'flags': {'down': True, 'fwd_err': True}}),
            Case(family, 'IP_DFF', {'seq': 6}, {'dup': True, 'ret': True}, {'flags': {'dup': True, 'ret': True}}),
            Case(family, 'SMF_DPD', {'hav': b'\x01\x02\x03'}, {'mode': 1}, {'dpd_type': 1}),
            Case(family, 'CALIPSO', {'domain': 7}, {'bitmap': bytes(range(1, 9))}, {'cmpt_bitmap': bytes(range(1, 9))}),
        ]
    return [
        Case('tcp-option', 'CC', {}, {'count': 0x01020304}, {'cc': 0x01020304}),
        Case('tcp-option', 'CC_NEW', {}, {'count': 5}, {'cc': 5}),
        Case('tcp-option', 'CC_ECHO', {}, {'count': 6}, {'cc': 6}),
        Case('tcp-option', 'TCP_Alternate_Checksum_Request', {}, {'algorithm': 1}, {'chksum': 1}),
        Case('tcp-option', 'Quick_Start_Response', {}, {'rate': 80, 'diff': 3}, {'req_rate': 80, 'ttl_diff': 3}),
        Case('tcp-option', 'Timestamps', {}, {'tsval': 0x01020304, 'tsecr': 0x05060708},
             {'timestamp': 0x01020304, 'echo': 0x05060708}),
        Case('tcp-option', 'SACK', {}, {'sack': [(1, 2), (3, 4)]},
             {'sack': [{'left': 1, 'right': 2}, {'left': 3, 'right': 4}]}, shape=True),
        Case('tcp-mptcp', 'MP_CAPABLE', {'skey': 0x0102030405060708}, {'flag_req': True, 'flag_hsa': True},
             {'flags': {'req': True, 'hsa': True}}),
        Case('tcp-mptcp', 'MP_FASTCLOSE', {}, {'key': 0x0102030405060708}, {'rkey': 0x0102030405060708}),
        Case('ipv4-option', 'RR', {'route': ['192.0.2.1']}, {'counts': 3}, {'length': 15}),
        Case('ipv4-option', 'LSR', {'route': ['192.0.2.1']}, {'counts': 3}, {'length': 15}),
        Case('ipv4-option', 'SSR', {'route': ['192.0.2.1']}, {'counts': 3}, {'length': 15}),
        Case('ipv4-option', 'TR', {'id': 7}, {'out': 2, 'ret': 3, 'origin': '192.0.2.7'},
             {'outbound': 2, 'return': 3, 'originator': '192.0.2.7'}),
        Case('ipv4-option', 'SEC', {}, {'authorities': [1, 3]}, {'flags': [1, 3]}),
        Case('ipv4-option', 'TS', {'timestamp': [1, 2]}, {'counts': 3}, {'length': 16}),
        Case('ipv4-option', 'TS', {'timestamp': OrderedMultiDict([('192.0.2.1', 5), ('192.0.2.1', 6)])},
             {'counts': 3}, {'length': 28}),
        *ipv6,
        Case('hopopt-option', 'Jumbo_Payload', {}, {'len': 70000}, {'jumbo_len': 70000}),
        Case('ipv6-opts-option', 'Jumbo_Payload', {}, {'len': 70000}, {'jumbo_len': 70000}),
        Case('hip-parameter', 'SEQ', {}, {'update_id': 7}, {'id': 7}),
        Case('hip-parameter', 'ROUTE_DST', {}, {'symmetric': True, 'must_follow': True},
             {'flags': {'symmetric': True, 'must_follow': True}}),
        Case('hip-parameter', 'ROUTE_VIA', {}, {'symmetric': True, 'flags_reserved': 5},
             {'flags': {'symmetric': True, 'reserved': 5}}),
        Case('hip-parameter', 'REG_INFO', {}, {'reg_info': [1, 2], 'min_lifetime_exponent': 3,
                                                 'max_lifetime_exponent': 9},
             {'reg_type': [1, 2], 'lifetime': {'min_exponent': 3, 'max_exponent': 9}}),
        Case('hip-parameter', 'DIFFIE_HELLMAN', {'pub_val': 0x0102}, {'group': 3}, {'group_id': 3}),
        Case('hip-parameter', 'HOST_ID', {'hi': b'\x01\x02\x03\x04'}, {'hi_algorithm': 0xFFFE},
             {'algorithm': 0xFFFE}),
        Case('hip-parameter', 'HOST_ID', {}, {'hi_curve': ECDSACurve.NIST_P_384, 'hi_pub_key': bytes(range(97))},
             {'hi': {'curve': ECDSACurve.NIST_P_384, 'pubkey': bytes(range(97))}}, shape=True),
        Case('mh-option', 'Mobility_Header_Link_Layer_Address_option', {}, {'address': b'\x00\x11\x22\x33\x44\x55'},
             {'lla': b'\x00\x11\x22\x33\x44\x55'}),
        Case('mh-option', 'Timestamp_Option', {}, {'seconds': 0x01020304, 'fraction': 5},
             {'pmip_timestamp': {'seconds': 0x01020304, 'fraction': 5}}),
        Case('mh-option', 'MESG_ID_OPTION_TYPE', {}, {'timestamp': NTPTimestamp(seconds=0x01020304, fraction=5)},
             {'ntp_timestamp': {'seconds': 0x01020304, 'fraction': 5}}, overrides=('timestamp',)),
        Case('pcapng-option', 'if_tzone_10', {}, {'tzone': 3600}, {'timezone': 3600}),
        Case('pcapng-option', 'if_filter_11', {'expression': b'udp'}, {'filter': 1}, {'code': 1}),
        Case('pcapng-option', 'isb_starttime_2', {}, {'timestamp': 1_700_000_000}, {'timestamp_epoch': 1_700_000_000},
             overrides=('timestamp',)),
        Case('pcapng-option', 'isb_endtime_3', {}, {'timestamp': 1_700_000_000}, {'timestamp_epoch': 1_700_000_000},
             overrides=('timestamp',)),
        Case('pcapng-record', 'nrb_record_ipv4', {'ip': '10.0.0.1'}, {'names': ['a.example', 'b.example']},
             {'records': ['a.example', 'b.example']}),
        Case('pcapng-record', 'nrb_record_ipv6', {'ip': '2001:db8::1'}, {'names': ['a.example', 'b.example']},
             {'records': ['a.example', 'b.example']}),
        Case('sctp-chunk', 'Payload_Data', {'data': b'\x01\x02\x03', 'tsn': 1},
             {'I': True, 'U': True, 'B': False}, {'flags': {'I': True, 'U': True, 'B': False}}),
        Case('sctp-chunk', 'Payload_Data_supporting_Interleaving', {'data': b'\x01\x02\x03', 'tsn': 1, 'mid': 2},
             {'I': True, 'E': False}, {'flags': {'I': True, 'E': False}}),
        Case('sctp-chunk', 'Abort', {}, {'T': True}, {'flags': {'T': True}}),
        Case('sctp-chunk', 'Shutdown_Complete', {}, {'T': True}, {'flags': {'T': True}}),
    ]


class ModelRebuildNamesTests(unittest.TestCase):
    """A rebuild from a parsed item's data model keeps the fields its builder names differently (#3602)."""

    generator = None  # type: Any
    codes = {}  # type: dict[tuple[str, str], Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.generator = _model_items.generator()
        cls.codes = {(case.family, case.name): case.code for case in cls.generator.cases()}

    def build(self, case: 'Case', **fields: 'Any') -> 'bytes':
        """The octets of ``case``'s item, built from ``fields``."""
        family = self.generator.FAMILY_MAP[case.family]
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            return bytes(family.build(self.codes[case.family, case.name], fields))

    def test_cases_name_real_codes(self) -> None:
        """Every case names a code the generator builds."""
        for case in _cases():
            with self.subTest(case.label):
                self.assertIn((case.family, case.name), self.codes)

    def test_a_rebuild_from_the_model_or_its_dict_gives_the_octets_parsed(self) -> None:
        """A rebuild from the parsed item's data model, or from its ``to_dict()``, gives the octets parsed."""
        for case in _cases():
            with self.subTest(case.label):
                octets = self.build(case, **case.common, **case.keyword)
                family = self.generator.FAMILY_MAP[case.family]
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    from_model, from_dict = _model_items.rebuilds(family, self.codes[case.family, case.name], octets)
                self.assertEqual(from_model.hex(), octets.hex(), 'from the data model')
                self.assertEqual(from_dict.hex(), octets.hex(), 'from to_dict()')

    def test_the_model_names_build_the_same_octets(self) -> None:
        """The values under the data model's names alone build what the builder's keywords do."""
        for case in _cases():
            with self.subTest(case.label):
                self.assertEqual(self.build(case, **case.common, **case.model).hex(),
                                 self.build(case, **case.common, **case.keyword).hex())

    def test_each_case_changes_the_octets(self) -> None:
        """Each case's values are not its defaults, so a rebuild dropping them would show."""
        from pcapkit.utilities.exceptions import ProtocolError, UnexpectedKeyword

        for case in _cases():
            with self.subTest(case.label):
                try:
                    default = self.build(case, **case.common)
                except ProtocolError:
                    # NOTE: The defaults build no item at all, as a route option's
                    # slot count fills more than the header has room for.
                    continue
                except UnexpectedKeyword as error:
                    # NOTE: The defaults pick a layout lacking a common field, as an SMF DPD option's I-DPD
                    # lacks ``hav`` (#3883), so a rebuild dropping the keyword is refused instead.
                    self.assertTrue(any(repr(key) in str(error) for key in case.common), error)
                    continue
                self.assertNotEqual(default.hex(), self.build(case, **case.common, **case.keyword).hex())

    def test_a_value_under_both_names_is_refused(self) -> None:
        """A value given under the builder's keyword and the model's name is refused, as given twice."""
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        for case in _cases():
            if case.shape or case.overrides:
                continue
            with self.subTest(case.label):
                with self.assertRaisesRegex(UnexpectedKeyword, 'two names of one argument'):
                    self.build(case, **case.common, **case.keyword, **case.model)

    def test_the_exact_value_wins_over_the_one_derived_from_it(self) -> None:
        """Where the builder's keyword is a value the model derives, the model's exact field wins."""
        overriding = [case for case in _cases() if case.overrides]
        self.assertTrue(overriding)
        for case in overriding:
            with self.subTest(case.label):
                default = self.build(case, **case.common)
                derived = {key: value for key, value in self.build_keywords(case, default).items()}
                self.assertEqual(self.build(case, **case.common, **derived, **case.model).hex(),
                                 self.build(case, **case.common, **case.model).hex())

    def test_the_model_names_are_aliases_the_builder_records(self) -> None:
        """Each of the model's names reaches the builder as an alias, which the builder records."""
        import sys
        from unittest import mock

        from pcapkit.utilities import functools as aliases

        real = aliases._move  # pylint: disable=protected-access
        for case in _cases():
            if case.shape:
                continue
            with self.subTest(case.label):
                moved = []  # type: list[tuple[Any, str]]

                def spy(func: 'Any', kwargs: 'Any', alias: 'str', *args: 'Any') -> 'None':
                    moved.append((func, alias))
                    real(func, kwargs, alias, *args)

                with mock.patch.object(aliases, '_move', spy):
                    self.build(case, **case.common, **case.model)
                self.assertEqual({alias.partition('.')[0] for _, alias in moved}, set(case.model))
                for func, alias in moved:
                    owner = getattr(sys.modules[func.__module__], func.__qualname__.partition('.')[0])
                    self.assertIn(alias.partition('.')[0], getattr(owner, func.__name__).__keyword_aliases__)

    def build_keywords(self, case: 'Case', octets: 'bytes') -> 'dict[str, Any]':
        """The fields ``case.overrides`` names, as the data model of the item in ``octets`` holds them."""
        family = self.generator.FAMILY_MAP[case.family]
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            model = _model_items.item(family, self.codes[case.family, case.name], octets)
        return {key: model[key] for key in case.overrides}


if __name__ == '__main__':
    unittest.main()
