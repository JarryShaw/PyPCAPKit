# -*- coding: utf-8 -*-
"""A mapping or plain ``Info`` item, or a data model short of a field, builds as the list form does (#4074).

A builder handed a parsed container's item whole read its fields by attribute, so a
:obj:`dict` item, or a plain :class:`~pcapkit.corekit.infoclass.Info` or data model
lacking a field, escaped :exc:`AttributeError`, where the same fields given as a
``(code, mapping)`` pair build, a missing one at its keyword's default. Each case
gives the item both ways and requires the same outcome: the issue's TCP Window Scale
option, and the length-named fields the thread names, which ``make`` cannot compute;
an HTTP/2 frame whose ``flags`` holds only ``__value__``, or a padded one lacking
``pad_len``, which takes its padding's length; and the fields of a layer
rebuilt with :meth:`~pcapkit.protocols.protocol.Protocol.from_data`, which take the
default of ``make``'s keyword of their name.

This module is unit tier: it constructs its own octets and reads no capture.

"""
from __future__ import annotations

import importlib.util
import inspect
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import (ISOLATED_PREFIXES, load_source, purge_modules, restore_modules,
                            snapshot_modules, time_limit)
from tests._tiers import ROOT

if TYPE_CHECKING:
    from typing import Any, Callable

#: Test tier (#1958): a few cases per family, no sweep.
__tier__ = 'LATEST'

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)

#: Whole seconds one case may take, as in the round-trip suites.
CASE_TIMEOUT = 30

#: By family: the case, and the field its parsed item is given without, as the thread names them.
SHORT = (
    ('icmpv6-nd-option', 'Prefix_Information', 'prefix_length'),
    ('mh-option', 'Home_Network_Prefix_Option', 'prefix_length'),
    ('mh-option', 'Mobile_Network_Prefix_Option', 'prefix_length'),
    ('mh-option', 'IPv4_Home_Address_Request', 'prefix_length'),
    ('pcapng-option', 'if_fcslen_13', 'fcs_length'),
    ('tls-extension', 'max_fragment_length', 'max_fragment_length'),
)


def _outcome(build: 'Callable[[], Any]') -> 'tuple[str, Any]':
    """What a build gave: ``('built', octets)``, or ``('raised', exception type name)``."""
    try:
        return 'built', bytes(build())
    except Exception as exc:  # pylint: disable=broad-except
        return 'raised', type(exc).__name__


def _find(value: 'Any', code: 'Any', path: 'tuple[Any, ...]' = ()) -> 'Any':
    """The path to the item of ``code`` in the innermost parsed collection holding one, or :obj:`None`."""
    from pcapkit.corekit.infoclass import Info
    from pcapkit.corekit.multidict import OrderedMultiDict

    if isinstance(value, OrderedMultiDict):
        entries = list(value.items(multi=True))  # type: list[tuple[Any, Any]]
    elif isinstance(value, Info):
        entries = list(value.items())
    elif isinstance(value, (list, tuple)):
        entries = list(enumerate(value))
    else:
        return None
    for index, (_, inner) in enumerate(entries):
        found = _find(inner, code, (*path, index))
        if found is not None:
            return found
    if isinstance(value, OrderedMultiDict):
        return next(((*path, index) for index, (key, _) in enumerate(entries) if key == code), None)
    return None


def _at(value: 'Any', path: 'tuple[Any, ...]') -> 'Any':
    """What ``path``, as :func:`_find` gives it, leads to in ``value``."""
    from pcapkit.corekit.infoclass import Info
    from pcapkit.corekit.multidict import OrderedMultiDict

    for index in path:
        if isinstance(value, OrderedMultiDict):
            value = list(value.items(multi=True))[index][1]
        elif isinstance(value, Info):
            value = list(value.items())[index][1]
        else:
            value = value[index]
    return value


def _replace(value: 'Any', path: 'tuple[Any, ...]', item: 'Any') -> 'Any':
    """``value`` with ``item`` in place of what ``path`` leads to, each data model along it remade."""
    from pcapkit.corekit.multidict import OrderedMultiDict

    if not path:
        return item
    head, *rest = path
    if isinstance(value, OrderedMultiDict):
        return OrderedMultiDict([(key, _replace(inner, tuple(rest), item) if index == head else inner)
                                 for index, (key, inner) in enumerate(value.items(multi=True))])
    if isinstance(value, (list, tuple)):
        return type(value)(_replace(inner, tuple(rest), item) if index == head else inner
                           for index, inner in enumerate(value))
    # NOTE: A PCAP-NG block holds its packet as no field its constructor takes.
    taken = inspect.signature(type(value)).parameters
    return type(value)(**{name: _replace(inner, tuple(rest), item) if index == head else inner
                          for index, (name, inner) in enumerate(value.items()) if name in taken})


def _without(info: 'Any', field: 'str') -> 'Any':
    """``info`` of its own class, without ``field``."""
    return type(info).from_dict({key: value for key, value in info.items() if key != field})


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class ItemFieldDefaultsTests(unittest.TestCase):
    """Each item form builds as the list form builds the same fields, a missing one at its default."""

    #: The generator module, loaded after the purge in :meth:`setUpClass`.
    options = None  # type: Any

    @classmethod
    def setUpClass(cls) -> None:
        # NOTE: Restored after the class, so under plain unittest a later module imports the classes it bound.
        cls.addClassCleanup(restore_modules, snapshot_modules(ISOLATED_PREFIXES), ISOLATED_PREFIXES)
        purge_modules(['pcapkit'])
        cls.options = load_source(ROOT / 'examples' / 'generators' / 'options.py', 'pcapkit_samples_options',
                                  register=True)

    def test_issue_reproduction(self) -> None:
        """The issue's TCP rows: a parsed container builds each item as its list does."""
        from pcapkit.const.tcp.option import Option
        from pcapkit.corekit.infoclass import Info
        from pcapkit.corekit.multidict import OrderedMultiDict
        from pcapkit.protocols.transport.tcp import TCP

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            parsed = TCP(TCP.from_fields(options=[(Option.No_Operation, {}),
                                                  (Option.Window_Scale, {'shift': 7})]).data).info.options
            nop, ws = parsed[Option.No_Operation], parsed[Option.Window_Scale]
            for form, value, octets in (('plain Info, no shift', Info(**dict(nop)), '03030000'),
                                        ('dict, own fields', dict(ws), '03030700'),
                                        ('plain Info, own fields', Info(**dict(ws)), '03030700'),
                                        ('model, no shift', _without(ws, 'shift'), '03030000'),
                                        ('dict, empty', {}, '03030000')):
                with self.subTest(form=form):
                    for options in ([(Option.Window_Scale, value)],
                                    OrderedMultiDict([(Option.Window_Scale, value)])):
                        self.assertEqual(bytes(TCP.from_fields(options=options).data)[20:].hex(), octets)

    def test_length_named_fields(self) -> None:
        """An item short of a length ``make`` cannot compute builds, or is refused, as its fields as a pair."""
        for label, name, field in SHORT:
            with self.subTest(family=label, case=name), time_limit(CASE_TIMEOUT), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                family = self.options.FAMILY_MAP[label]
                case = {case.name: case for case in self.options.cases((family,))}[name]
                code = case.code[-1] if isinstance(case.code, tuple) else case.code
                octets = bytes(family.build(case.code, case.kwargs))
                collection = family.extract(family.parse(octets))
                path = _find(collection, code)
                if path is None:  # a TLS extension, whose builder is handed its ``data``
                    path = (0, list(collection[0]).index('data'))
                item = _at(collection, path)
                self.assertIn(field, item)
                self.assertEqual(_outcome(lambda: family.rebuild(collection)), ('built', octets))

                short = _without(item, field)
                listed = _outcome(lambda: family.build(case.code, dict(short)))
                self.assertNotEqual(listed[1], 'AttributeError')
                for value in (short, dict(short)):
                    self.assertEqual(_outcome(lambda: family.rebuild(_replace(collection, path, value))), listed)

    def test_ack_vector_run_length(self) -> None:
        """A DCCP Ack Vector run short of its Run Length takes 0."""
        from pcapkit.const.dccp.option import Option
        from pcapkit.corekit.multidict import OrderedMultiDict
        from pcapkit.protocols.transport.dccp import DCCP

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            built = DCCP.from_fields(options=[(Option.Ack_Vector_Nonce_0, {'vector': [(0, 3), (1, 0)]})])
            parsed = DCCP(built.data).info.options
            vector = parsed[Option.Ack_Vector_Nonce_0]
            runs = (_without(vector.vector[0], 'run_length'), vector.vector[1])
            edited = OrderedMultiDict([(Option.Ack_Vector_Nonce_0, type(vector).from_dict({**vector, 'vector': runs}))])
            expected = DCCP.from_fields(options=[(Option.Ack_Vector_Nonce_0, {'vector': [(0, 0), (1, 0)]})])
            self.assertEqual(bytes(DCCP.from_fields(options=edited).data), bytes(expected.data))

    def test_httpv2_flags_value_only(self) -> None:
        """An HTTP/2 frame whose ``flags`` holds only ``__value__`` builds its flags from that value."""
        from pcapkit.protocols.application.httpv2 import HTTPv2

        family = self.options.FAMILY_MAP['httpv2-frame']
        cases = {case.name: case for case in self.options.cases((family,))}
        for name in ('DATA', 'HEADERS', 'SETTINGS', 'PING'):
            with self.subTest(frame=name), time_limit(CASE_TIMEOUT), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                case = cases[name]
                octets = bytes(family.build(case.code, case.kwargs))
                data = family.parse(octets).info.to_dict()
                given = {**data, 'flags': {'__value__': data['flags']['__value__']}}
                self.assertEqual(bytes(HTTPv2.from_data(given).data), octets)

    def test_httpv2_pad_len_from_padding(self) -> None:
        """A padded HTTP/2 frame short of ``pad_len``, as a mapping, family base or own model, takes its padding's."""
        from pcapkit.protocols.application.httpv2 import HTTPv2

        family = self.options.FAMILY_MAP['httpv2-frame']
        cases = {case.name: case for case in self.options.cases((family,))}
        for name, field, expected in (('DATA', 'data', '0000050008000000010261620000'),
                                      ('HEADERS', 'fragment', '0000050108000000010261620000'),
                                      ('PUSH_PROMISE', 'fragment', '000009050800000001020000000261620000')):
            with warnings.catch_warnings():
                warnings.simplefilter('ignore')
                octets = bytes(family.build(cases[name].code, {'padded': True, 'pad_len': 2, field: b'ab',
                                                                'padding': bytes(2)}))
                info = family.parse(octets).info
            self.assertEqual(octets.hex(), expected)
            short = {key: value for key, value in info.to_dict().items() if key != 'pad_len'}
            for given in (short, HTTPv2.__data__.from_dict(short), _without(info, 'pad_len')):
                with self.subTest(frame=name, given=type(given).__name__), time_limit(CASE_TIMEOUT), \
                        warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    self.assertEqual(bytes(HTTPv2.from_data(given).data).hex(), expected)

    def test_layer_fields(self) -> None:
        """A layer's data model short of a field ``make`` cannot compute takes ``make``'s default for it."""
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.application.httpv2 import HTTPv2
        from pcapkit.protocols.internet.ipv6_ext import IPv6_Ext
        from pcapkit.protocols.misc.pcapng import PCAPNG

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            with self.subTest(layer='IPv6_Ext', field='len'):
                parsed = IPv6_Ext(bytes(IPv6_Ext.from_fields(next=TransType.TCP, len=1, data=bytes(14),
                                                             version=6).data)).info.to_dict()
                expected = IPv6_Ext.from_fields(next=TransType.TCP, len=0, data=bytes(14), version=6)
                given = {key: value for key, value in parsed.items() if key != 'len'}
                self.assertEqual(bytes(IPv6_Ext.from_data(given).data), bytes(expected.data))

            family = self.options.FAMILY_MAP['httpv2-frame']
            case = {case.name: case for case in self.options.cases((family,))}['DATA']
            octets = bytes(family.build(case.code, case.kwargs))
            with self.subTest(layer='HTTPv2', field='pad_len'):
                info = family.parse(octets).info
                self.assertEqual(bytes(HTTPv2.from_data(_without(info, 'pad_len')).data), octets)

            family = self.options.FAMILY_MAP['pcapng-block']
            case = {case.name: case for case in self.options.cases((family,))}['Interface_Description_Block']
            with self.subTest(layer='PCAPNG', field='snaplen'):
                layer = family.parse(bytes(family.build(case.code, {**case.kwargs, 'snaplen': 0})))
                rebuilt = PCAPNG.from_data(_without(layer.info, 'snaplen'), num=1, sct=1, ctx=layer._ctx)
                self.assertEqual(rebuilt.info.snaplen, 0)
                self.assertEqual(bytes(rebuilt.data), bytes(layer.data))


if __name__ == '__main__':
    unittest.main()
