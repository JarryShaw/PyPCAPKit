# -*- coding: utf-8 -*-
"""GitHub issue #3867: the registrars writing more than one registry restore what they wrote when a later write raises.

#3851 had ``register_protocol_code``, ``register_linktype`` and ``register_apptype`` put back
what they wrote when a later write raises (#3826, #3854). The other registrars writing
more than one registry kept their first write: a ``__proto__`` map before the class's
name, a parser map before its schema's, and ``Extractor.__output__`` before
``TraceFlow.__output__``. Each now leaves every registry as it was, a
:exc:`~pcapkit.utilities.warnings.RegistryWarning` raised as an error included, and the
error propagates.

* :class:`MapAndNameTests` -- each wrapper naming the class once its map is written, the
  name displacing a built-in.
* :class:`ParserAndSchemaTests` -- each wrapper taking a ``schema``, its schema's write
  raising, and IPv4's schema map displacing a schema at an option its parser map lacks.
* :class:`DumperTests` -- ``register_dumper`` with the flow tracer's write displacing a
  dumper, at a format the extractor lacks or holds.
* :class:`AdapterTests` -- an engine inheriting PCAP's adapter maps, the adapter
  displacing one.

"""
from __future__ import annotations

import functools
import importlib
import importlib.util
import inspect
import pkgutil
import re
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

if TYPE_CHECKING:
    from typing import Any, Callable, Iterator

#: Test tier (#1958): pure-Python registry bookkeeping, the same on every interpreter.
__tier__ = 'LATEST'

HAS_RUNTIME = all(importlib.util.find_spec(name) is not None
                  for name in ('tbtrim', 'aenum', 'chardet', 'dictdumper'))

#: A wrapper's tag: one or more map paths on the comment line above its ``def``.
TAG = re.compile(r'^# NOTE: (?P<paths>\S.*)\ndef (?P<name>register_\w+)\(', re.MULTILINE)

#: A format no dumper map ships with.
FORMAT = 'restore-3867'


class Interrupt(Exception):
    """What a patched schema ``register`` raises."""


def tables() -> 'dict[Any, dict]':
    """Every map a call here can write: each dunder map in the namespace of a loaded protocol,
    schema or engine class, PCAP-NG's option namespaces, both dumper maps and the lease tables."""
    from pcapkit.foundation.engines.engine import EngineBase
    from pcapkit.foundation.extraction import Extractor
    from pcapkit.foundation.registry.protocols import protocol as reg_protocol
    from pcapkit.foundation.traceflow import TraceFlow
    from pcapkit.protocols.misc.pcapng.schema import Option
    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema

    found = {'Extractor.__output__': Extractor.__output__, 'TraceFlow.__output__': TraceFlow.__output__,
             'name leases': reg_protocol._NAME_LEASES,  # pylint: disable=protected-access
             'code leases': reg_protocol._CODE_LEASES}  # pylint: disable=protected-access
    found.update({('Option.registry', ns): table for ns, table in Option.registry.items()})
    seen = set()  # type: set[type]
    pending = [ProtocolBase, Schema, EngineBase]  # type: list[type]
    while pending:
        klass = pending.pop()
        if klass in seen:
            continue
        seen.add(klass)
        pending.extend(klass.__subclasses__())
        for name, value in vars(klass).items():
            if (name.startswith('__') and name.endswith('__') and name != '__annotations__'
                    and isinstance(value, dict)):
                found[klass, name] = value
    return found


def snapshot() -> 'dict[Any, dict]':
    """Each map's entries, and each lease's ``displaced`` and ``codes``."""
    found = {key: {item: list(value) if isinstance(value, list) else value for item, value in table.items()}
             for key, table in tables().items()}
    leases = {lease for stack in found['name leases'].values() for lease in stack}
    leases.update(found['code leases'].values())
    found['leases'] = {lease: (lease.displaced, frozenset(lease.codes)) for lease in leases}
    return found


def restore(before: 'dict[Any, dict]') -> 'None':
    for key, table in tables().items():
        if key in before:
            table.clear()
            table.update({item: list(value) if isinstance(value, list) else value
                          for item, value in before[key].items()})
    for lease, (displaced, codes) in before['leases'].items():
        lease.displaced, lease.codes = displaced, set(codes)


def changes(before: 'dict[Any, dict]', after: 'dict[Any, dict]') -> 'dict[Any, list[str]]':
    """The keys of each map whose entry differs between two snapshots, and each map only one has."""
    found = {}
    for key in before.keys() | after.keys():
        if key not in before or key not in after:
            found[key] = ['the map itself']
            continue
        one, two = before[key], after[key]
        changed = sorted(repr(item) for item in one.keys() | two.keys()
                         if item not in one or item not in two or one[item] != two[item])
        if changed:
            found[key] = changed
    return found


def custom(name: 'str') -> 'Any':
    """A ``Link`` subclass named ``name``, left abstract so that defining it names it nowhere."""
    from pcapkit.protocols.link.link import Link

    return type(name, (Link,), {'__module__': __name__})


def quietly(call: 'Callable[..., object]', *args: 'Any', **kwargs: 'Any') -> 'None':
    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        call(*args, **kwargs)


def wrappers() -> 'Iterator[tuple[str, Callable[..., None], str]]':
    """Each tagged wrapper in :mod:`pcapkit.foundation.registry.protocols`, with its tag's first path."""
    from pcapkit.foundation.registry import protocols

    for info in pkgutil.iter_modules(protocols.__path__, f'{protocols.__name__}.'):
        module = importlib.import_module(info.name)
        for match in TAG.finditer(inspect.getsource(module)):
            yield match['name'], getattr(module, match['name']), match['paths'].split(', ')[0]


def free_code(owner: 'type') -> 'Any':
    """A key ``owner``'s map lacks, as its wrapper takes it: an enum member, or a bare
    :class:`int` its field holds."""
    table, pairing = vars(owner)['__proto__'], vars(owner).get('__proto_key__')
    if pairing is not None and not pairing[1]:
        return next(member for member in pairing[0] if member not in table)
    bits = vars(owner)['__proto_bits__']
    return max(code for code in range(1 << min(bits, 16)) if code not in table)


class RestoreTestCase(unittest.TestCase):
    """Puts every map back as it was after each test."""

    def setUp(self) -> 'None':
        self.addCleanup(restore, snapshot())

    def assert_restored(self, error: 'type[BaseException]', call: 'Callable[[], object]',
                        action: 'str' = 'error') -> 'BaseException':
        """``call`` raises ``error`` under ``simplefilter(action)``, and every map and lease is as it was."""
        before = snapshot()
        # NOTE: restored at once, so a write one case leaks cannot reach the next.
        try:
            with warnings.catch_warnings():
                warnings.simplefilter(action)
                with self.assertRaises(error) as raised:
                    call()
            self.assertEqual(changes(before, snapshot()), {})
        finally:
            restore(before)
        return raised.exception


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class MapAndNameTests(RestoreTestCase):

    def test_a_name_displacing_a_built_in(self) -> 'None':
        """The map is written at a key it lacked before the name, which the built-in ``UDP`` holds, warns."""
        from pcapkit.utilities.warnings import RegistryWarning

        cases = [(name, func, path) for name, func, path in wrappers()
                 if '_register_name(' in inspect.getsource(func)]
        self.assertTrue(cases)
        for name, func, path in cases:
            module, klass, _ = path.rsplit('.', 2)
            code = free_code(getattr(importlib.import_module(module), klass))
            with self.subTest(name, code=code):
                raised = self.assert_restored(RegistryWarning, functools.partial(func, code, custom('UDP')))
                self.assertTrue(str(raised).startswith('protocol UDP already registered'), raised)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class ParserAndSchemaTests(RestoreTestCase):

    def test_the_schema_write_raising(self) -> 'None':
        """Under ``'ignore'``, so the parser map is written even at a code it holds."""
        from pcapkit.foundation.registry import protocols

        meth = (lambda *args, **kwargs: None, lambda *args, **kwargs: None)
        cases = []
        for info in pkgutil.iter_modules(protocols.__path__, f'{protocols.__name__}.'):
            module = importlib.import_module(info.name)
            for name in module.__all__:
                parameters = inspect.signature(getattr(module, name)).parameters
                if 'schema' in parameters:
                    kind = re.match(r'\w+', parameters['code'].annotation)[0]
                    base = re.search(r'Type\[(\w+)\]', parameters['schema'].annotation)[1]
                    cases.append((name, getattr(module, name), vars(module)[kind], vars(module)[base]))
        self.assertTrue(cases)
        for name, func, kind, base in cases:
            code = next(iter(kind))
            with self.subTest(name, code=code), mock.patch.object(base, 'register', side_effect=Interrupt):
                self.assert_restored(Interrupt, functools.partial(func, code, meth, schema=base), 'ignore')

    def test_a_schema_displacing_another(self) -> 'None':
        """The issue's reproduction: IPv4's schema map holds a schema at an option its parser map lacks."""
        from pcapkit.const.ipv4.option_number import OptionNumber
        from pcapkit.foundation.registry import register_ipv4_option
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.internet.ipv4.schema import Option
        from pcapkit.utilities.warnings import RegistryWarning

        code = next(code for code in map(OptionNumber, range(256)) if code not in IPv4.__option__)
        held, taken = (type(name, (Option,), {'__module__': __name__}) for name in ('Held', 'Taken'))
        quietly(Option.register, code, held)
        raised = self.assert_restored(RegistryWarning,
                                      functools.partial(register_ipv4_option, code, 'rtralt', schema=taken))
        self.assertIn(f'overwriting {held!r} with {taken!r}', str(raised))


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class DumperTests(RestoreTestCase):
    """The flow tracer holds another dumper at the format, so its write warns."""

    def test_a_format_the_extractor_lacks(self) -> 'None':
        """The issue's reproduction."""
        from dictdumper import JSON, PLIST

        from pcapkit.foundation.registry import register_dumper, register_traceflow_dumper
        from pcapkit.utilities.warnings import RegistryWarning

        quietly(register_traceflow_dumper, FORMAT, JSON, ext='.a')
        raised = self.assert_restored(RegistryWarning, functools.partial(register_dumper, FORMAT, PLIST, ext='.b'))
        self.assertIn(f'dumper {FORMAT} already registered', str(raised))

    def test_a_format_the_extractor_holds(self) -> 'None':
        """The extractor holds the same dumper under another extension, which it gets back."""
        from dictdumper import JSON, PLIST

        from pcapkit.foundation.registry import (register_dumper, register_extractor_dumper,
                                                 register_traceflow_dumper)
        from pcapkit.utilities.warnings import RegistryWarning

        quietly(register_extractor_dumper, FORMAT, PLIST, ext='.x')
        quietly(register_traceflow_dumper, FORMAT, JSON, ext='.a')
        self.assert_restored(RegistryWarning, functools.partial(register_dumper, FORMAT, PLIST, ext='.b'))


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class AdapterTests(RestoreTestCase):

    def test_an_inherited_map(self) -> 'None':
        """The engine is left reading PCAP's map, with no copy of its own."""
        from pcapkit.foundation.engines.pcap import PCAP
        from pcapkit.foundation.registry import (register_engine_reassembly,
                                                 register_engine_traceflow)
        from pcapkit.utilities.warnings import RegistryWarning

        for table, register in (('__reassembly__', register_engine_reassembly),
                                ('__traceflow__', register_engine_traceflow)):
            engine, protocol = type('Engine', (PCAP,), {'__module__': __name__}), next(iter(vars(PCAP)[table]))
            with self.subTest(table, protocol=protocol):
                raised = self.assert_restored(RegistryWarning,
                                              functools.partial(register, engine, protocol, lambda frame: None))
                self.assertIn(f'adapter {protocol} already registered', str(raised))
                self.assertIs(getattr(engine, table), vars(PCAP)[table])


if __name__ == '__main__':
    unittest.main()
