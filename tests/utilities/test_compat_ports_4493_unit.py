# -*- coding: utf-8 -*-
"""GitHub issue #4493: :mod:`pcapkit.utilities.compat` ports 3.11's enumerations and helpers to 3.10.

``StrEnum``, ``IntEnum``, ``IntFlag``, ``localcontext`` and ``add_note`` are the
standard-library objects from 3.11, and below it ports, aenum's for ``IntFlag``. Each
case runs twice: on the running interpreter's ``compat``, and on its 3.10 branch,
loaded under a faked :data:`sys.version_info`, so a 3.11+ leg checks that the ports
behave as the standard-library objects do. The sweep checks that no :mod:`pcapkit`
module reaches past ``compat`` for them.

"""
from __future__ import annotations

import ast
import collections
import decimal
import enum
import pathlib
import sys
import unittest
from unittest import mock

from tests._support import load_module

#: Test tier (#1958): a ``sys.version_info`` gate picks each name, so every leg runs it.
__tier__ = 'ALL'

ROOT = pathlib.Path(__file__).resolve().parents[2]

#: A 3.10 interpreter's :data:`sys.version_info`, under which ``compat`` takes its ports.
PY310 = (3, 10, 0, 'final', 0)


class Lookup:
    """A plain method mix-in ahead of the enumeration base, as :class:`~pcapkit.corekit.enum.EnumLookup` is."""

    @classmethod
    def names(cls) -> 'list[str]':
        return [member.name for member in cls]


class _PortCases:
    """The cases both the running interpreter's names and the 3.10 ports pass."""

    compat: 'object'

    def load(self) -> 'object':
        return load_module('pcapkit.utilities.compat', 'pcapkit/utilities/compat.py')

    def setUp(self) -> None:
        self.compat = self.load()

    # StrEnum

    def test_str_enum_member_is_its_value(self) -> None:
        class Kind(Lookup, self.compat.StrEnum):
            AUTO = enum.auto()
            GIVEN = 'given'

        self.assertEqual([member.value for member in Kind], ['auto', 'given'])
        self.assertEqual(Kind.names(), ['AUTO', 'GIVEN'])
        for text in (str(Kind.GIVEN), format(Kind.GIVEN), f'{Kind.GIVEN}', '%s' % Kind.GIVEN):
            self.assertEqual(text, 'given')
        self.assertEqual(format(Kind.GIVEN, '>7'), '  given')
        self.assertEqual(repr(Kind.AUTO), "<Kind.AUTO: 'auto'>")
        self.assertIsInstance(Kind.GIVEN, str)
        self.assertEqual(Kind.GIVEN, 'given')
        self.assertEqual(hash(Kind.GIVEN), hash('given'))
        self.assertIs(Kind('given'), Kind.GIVEN)
        self.assertEqual(Kind.GIVEN.upper(), 'GIVEN')

    def test_str_enum_decodes_bytes_and_refuses_other_values(self) -> None:
        class Decoded(self.compat.StrEnum):
            TEXT = (b'text', 'ascii')
            STRICT = (b'strict', 'ascii', 'strict')

        self.assertEqual([member.value for member in Decoded], ['text', 'strict'])
        for value in (1, ('a', 1), ('a', 'b', 1), ('a', 'b', 'c', 'd')):
            with self.subTest(value=value), self.assertRaises(TypeError):
                self._define_str_enum(value)

    def _define_str_enum(self, value: 'object') -> None:
        class Bad(self.compat.StrEnum):
            A = value

    # IntEnum

    def test_int_enum_str_and_format_give_the_value(self) -> None:
        class Status(Lookup, self.compat.IntEnum):
            VALID = 0
            INVALID = enum.auto()

        self.assertEqual(Status.names(), ['VALID', 'INVALID'])
        for text in (str(Status.INVALID), format(Status.INVALID), f'{Status.INVALID}', '%s' % Status.INVALID,
                     '%d' % Status.INVALID):
            self.assertEqual(text, '1')
        self.assertEqual(format(Status.INVALID, '04x'), '0001')
        self.assertEqual(repr(Status.INVALID), '<Status.INVALID: 1>')
        self.assertEqual(Status.INVALID + 1, 2)
        self.assertIs(Status(1), Status.INVALID)
        self.assertIsInstance(Status.INVALID, enum.IntEnum)

    # IntFlag

    def test_int_flag_names_a_composite_as_3_11_does(self) -> None:
        class Base(Lookup, self.compat.IntFlag):
            """Memberless, as HTTP/2's ``FrameType.Flags`` is."""

        class Bits(Base):
            A = 1
            B = 2
            C = 4

        both = Bits.A | Bits.C
        self.assertEqual(Bits.names(), ['A', 'B', 'C'])
        self.assertEqual(both.name, 'A|C')
        self.assertEqual(repr(both), '<Bits.A|C: 5>')
        self.assertEqual(int(both), 5)
        self.assertIs(Bits(5), both)

    # localcontext

    def test_localcontext_sets_each_keyword_on_a_copy(self) -> None:
        outer = decimal.getcontext()
        before = (outer.prec, outer.rounding, outer.Emin, outer.Emax, outer.capitals, outer.clamp)
        with self.compat.localcontext(prec=64, rounding=decimal.ROUND_DOWN, Emin=-10, Emax=10,
                                      capitals=0, clamp=1) as local:
            self.assertIs(decimal.getcontext(), local)
            self.assertIsNot(local, outer)
            self.assertEqual((local.prec, local.rounding, local.Emin, local.Emax, local.capitals, local.clamp),
                             (64, decimal.ROUND_DOWN, -10, 10, 0, 1))
            self.assertEqual(str(decimal.Decimal(1) / 3), '0.' + '3' * 64)
        self.assertIs(decimal.getcontext(), outer)
        self.assertEqual((outer.prec, outer.rounding, outer.Emin, outer.Emax, outer.capitals, outer.clamp), before)

    def test_localcontext_keeps_what_it_is_not_given(self) -> None:
        base = decimal.Context(prec=5, rounding=decimal.ROUND_UP, traps=[decimal.Inexact], flags=[decimal.Rounded])
        with self.compat.localcontext(base, Emax=99) as local:
            self.assertEqual((local.prec, local.rounding, local.Emax), (5, decimal.ROUND_UP, 99))
            self.assertEqual([signal for signal, value in local.traps.items() if value], [decimal.Inexact])
            self.assertEqual([signal for signal, value in local.flags.items() if value], [decimal.Rounded])
            local.prec = 9
        self.assertEqual(base.prec, 5)

    def test_localcontext_takes_signals_as_a_whole_dict(self) -> None:
        """The C and the pure-Python ``decimal`` both take one; only the C one also takes a list."""
        signals = list(decimal.getcontext().traps)
        traps = {signal: signal is decimal.DivisionByZero for signal in signals}
        flags = {signal: signal is decimal.Inexact for signal in signals}
        with self.compat.localcontext(traps=traps, flags=flags) as local:
            self.assertEqual([signal for signal, value in local.traps.items() if value], [decimal.DivisionByZero])
            self.assertEqual([signal for signal, value in local.flags.items() if value], [decimal.Inexact])
        with self.assertRaises(KeyError):
            self.compat.localcontext(traps={decimal.Inexact: True})

    def test_localcontext_copies_the_context_at_the_call(self) -> None:
        """3.11's copies it at the call, where 1.12's 3.10 wrapper copied it on entering the block."""
        with decimal.localcontext() as outer:
            outer.prec = 11
            manager = self.compat.localcontext()
            outer.prec = 13
            with manager as local:
                self.assertEqual(local.prec, 11)

    def test_localcontext_refuses_at_the_call(self) -> None:
        outer = decimal.getcontext()
        for kwargs, error in (({'prec': 0}, ValueError), ({'prec': 'x'}, TypeError),
                              ({'rounding': 'nope'}, TypeError), ({'precision': 64}, TypeError)):
            with self.subTest(kwargs=kwargs), self.assertRaises(error):
                self.compat.localcontext(**kwargs)
        self.assertIs(decimal.getcontext(), outer)

    # add_note

    def test_add_note_appends_to_notes(self) -> None:
        exc = ValueError('boom')
        self.assertIsNone(self.compat.add_note(exc, 'first'))
        self.compat.add_note(exc, 'second')
        self.assertEqual(exc.__notes__, ['first', 'second'])

    def test_add_note_refuses_a_non_str_note_or_notes(self) -> None:
        exc = ValueError('boom')
        with self.assertRaises(TypeError):
            self.compat.add_note(exc, 1)
        self.assertFalse(hasattr(exc, '__notes__'))
        exc.__notes__ = ('kept',)
        with self.assertRaises(TypeError):
            self.compat.add_note(exc, 'lost')
        self.assertEqual(exc.__notes__, ('kept',))


class RunningInterpreterTests(_PortCases, unittest.TestCase):
    """What the running interpreter's ``compat`` gives."""

    @unittest.skipIf(sys.version_info < (3, 11), 'below 3.11 compat holds the ports, as PortTests checks')
    def test_the_standard_library_objects_from_3_11(self) -> None:
        for name, stdlib in (('StrEnum', enum.StrEnum), ('IntEnum', enum.IntEnum), ('IntFlag', enum.IntFlag),
                             ('localcontext', decimal.localcontext), ('add_note', BaseException.add_note)):
            with self.subTest(name=name):
                self.assertIs(getattr(self.compat, name), stdlib)


class PortTests(_PortCases, unittest.TestCase):
    """The 3.10 ports, loaded under a faked :data:`sys.version_info`."""

    def load(self) -> 'object':
        with mock.patch.object(sys, 'version_info', PY310):
            return super().load()

    def test_are_the_ports(self) -> None:
        self.assertEqual(self.compat.StrEnum.__module__, 'pcapkit.utilities.compat')
        self.assertTrue(issubclass(self.compat.IntEnum, enum.IntEnum))
        self.assertIsNot(self.compat.IntEnum, enum.IntEnum)
        for name in ('IntFlag', 'localcontext', 'add_note'):
            with self.subTest(name=name):
                self.assertEqual(getattr(self.compat, name).__module__, 'pcapkit.utilities.compat')

    def test_int_flag_port_is_aenums_with_its_differences(self) -> None:
        """Each way its docstring says it differs from 3.11's, in the order it lists them."""
        self.assertEqual(self.compat.IntFlag.__mro__[1].__module__.split('.')[0], 'aenum')

        class C(self.compat.IntFlag):
            END_STREAM = 0x1
            END_HEADERS = 0x4
            PADDED = 0x8
            PRIORITY = 0x20

        class Other(self.compat.IntFlag):
            X = 1
            Y = 2

        class E(self.compat.IntFlag):
            """Memberless."""

        class Multi(self.compat.IntFlag):
            A = 1
            AC = 5

        # Before anything builds C(2), which ``2 in value`` below does.
        self.assertIs(Other.Y in C, False)
        value = C.END_STREAM | C.PADDED
        self.assertEqual(int(~C.END_STREAM), 44)
        self.assertEqual(int(C(-1)), 45)
        self.assertEqual(int(C(-64)), 0)
        self.assertEqual((int(C(-65)), int(~C(0x40))), (63, 63))
        # C(-128) is 128 and C(-131) 125, not from 0 to 63, so ``~`` of them is 3.11's.
        self.assertEqual((int(~C(-128)), int(~C(-131))), (127, 2))
        self.assertIs(C(0) in value, False)
        self.assertIs(1 in value, True)
        self.assertIs(2 in value, False)
        self.assertIs(Other.X in value, True)
        for item in (value, C(0), C(2), C(0x40), Other.X, Other.Y, 1):
            with self.subTest(item=item):
                self.assertIs(item in C, True)
        for item in ('x', 'END_STREAM', 1.5, b'x', None, object(), [1]):
            with self.subTest(item=item):
                self.assertIs(item in C, False)
        self.assertIs(C['END_STREAM|PADDED'], value)
        self.assertIs(C['PADDED|END_STREAM'], value)
        for key in (1, None):
            with self.subTest(key=key), self.assertRaises(TypeError):
                C[key]  # pylint: disable=pointless-statement
        with self.assertRaises(KeyError):
            C[('END_STREAM',)]  # pylint: disable=pointless-statement
        self.assertEqual(repr(E(0)), '<E: 0>')
        self.assertIsInstance(E(-1), E)
        with self.assertRaises(ValueError):
            E('x')
        with self.assertRaises(TypeError):
            class Auto(self.compat.IntFlag):  # pylint: disable=unused-variable
                A = enum.auto()

        # NOTE: imported here, after compat's PyPy fix (#1958), without which a PyPy 3.10 cannot import it.
        import aenum  # pylint: disable=import-outside-toplevel

        class AenumAuto(self.compat.IntFlag):
            A = aenum.auto()
            B = aenum.auto()

        self.assertEqual([int(member) for member in AenumAuto], [1, 2])
        self.assertEqual((Multi(7).name, repr(Multi(7))), ('A|6', '<Multi.A|6: 7>'))
        self.assertEqual(list(Multi.AC), [Multi.A])
        self.assertEqual(list(Multi(4)), [])
        self.assertFalse(issubclass(C, enum.IntFlag))
        self.assertTrue(issubclass(C, enum.Flag))
        self.assertTrue(issubclass(C, int))
        self.assertEqual(repr(C), "<aenum 'C'>")
        self.assertIs(type(C.__members__), collections.OrderedDict)

    def test_int_enum_port_carries_3_11s_str(self) -> None:
        """On 3.11+ ``enum.IntEnum`` already has it, so only the port's own class shows it does too."""
        self.assertIs(vars(self.compat.IntEnum)['__str__'], int.__repr__)

    def test_int_enum_port_sets_3_11s_str_and_format_in_its_source(self) -> None:
        """3.11+'s ``EnumType`` sets the port's ``__format__`` itself, so only the 3.10 branch's source shows it."""
        source = (ROOT / 'pcapkit' / 'utilities' / 'compat.py').read_text(encoding='utf-8')
        bodies = [node.body for gate in ast.parse(source).body
                  if isinstance(gate, ast.If)
                  and ast.get_source_segment(source, gate.test) == 'sys.version_info < (3, 11)'
                  for node in gate.body if isinstance(node, ast.ClassDef) and node.name == 'IntEnum']
        self.assertEqual(len(bodies), 1)
        assigned = {target.id: ast.get_source_segment(source, stmt.value) for stmt in bodies[0]
                    if isinstance(stmt, ast.Assign) for target in stmt.targets if isinstance(target, ast.Name)}
        self.assertEqual(assigned, {'__str__': 'int.__repr__', '__format__': 'int.__format__'})

    def test_localcontext_port_refuses_none_and_a_signal_list(self) -> None:
        """As the pure-Python ``decimal`` does, where the C one keeps ``ctx``'s value and takes the list."""
        for kwargs in ({'prec': None}, {'traps': []}, {'flags': [decimal.Inexact]}):
            with self.subTest(kwargs=kwargs), self.assertRaises(TypeError):
                self.compat.localcontext(**kwargs)

    def test_refusals_word_3_11s(self) -> None:
        """3.14 rewords ``add_note``'s refusal; the port keeps 3.11's, as ``StrEnum``'s are."""
        with self.assertRaisesRegex(TypeError, r"^note must be a str, not 'int'$"):
            self.compat.add_note(ValueError(), 1)
        exc = ValueError()
        exc.__notes__ = ()
        with self.assertRaisesRegex(TypeError, r'^Cannot add note: __notes__ is not a list$'):
            self.compat.add_note(exc, 'note')
        with self.assertRaisesRegex(TypeError, r'^1 is not a string$'):
            self._define_str_enum(1)
        with self.assertRaisesRegex(TypeError, r"^'precision' is an invalid keyword argument for this function$"):
            self.compat.localcontext(precision=64)


#: The standard-library names a :mod:`pcapkit` module takes from ``compat`` instead.
PORTED = {'enum': frozenset({'StrEnum', 'IntEnum', 'IntFlag'}), 'decimal': frozenset({'localcontext'})}


def _runtime_nodes(tree: 'ast.Module') -> 'list[ast.AST]':
    """Every node outside an ``if TYPE_CHECKING:`` body."""
    found: 'list[ast.AST]' = []
    stack: 'list[ast.AST]' = [tree]
    while stack:
        node = stack.pop()
        found.append(node)
        for child in ast.iter_child_nodes(node):
            if isinstance(node, ast.If) and child in node.body and isinstance(node.test, ast.Name) \
                    and node.test.id == 'TYPE_CHECKING':
                continue
            stack.append(child)
    return found


class NoBypassTests(unittest.TestCase):
    """GitHub issue #4493: :mod:`pcapkit` takes the ported names from ``compat``."""

    def test_no_module_reaches_past_compat(self) -> None:
        found = []
        for path in sorted((ROOT / 'pcapkit').rglob('*.py')):
            rel = path.relative_to(ROOT).as_posix()
            text = path.read_text(encoding='utf-8')
            if rel == 'pcapkit/utilities/compat.py' or not any(
                    word in text for word in ('StrEnum', 'IntEnum', 'IntFlag', 'localcontext', 'add_note')):
                continue
            tree = ast.parse(text, rel)
            modules = {alias.asname or alias.name: alias.name for node in ast.walk(tree)
                       if isinstance(node, ast.Import) for alias in node.names if alias.name in PORTED}
            for node in _runtime_nodes(tree):
                if isinstance(node, ast.ImportFrom) and node.module in PORTED:
                    found.extend((rel, node.lineno, alias.name) for alias in node.names
                                 if alias.name in PORTED[node.module])
                elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) \
                        and node.value.id in modules and node.attr in PORTED[modules[node.value.id]]:
                    found.append((rel, node.lineno, node.attr))
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                        and node.func.attr == 'add_note':
                    found.append((rel, node.lineno, 'add_note'))
        self.assertEqual(found, [])


if __name__ == '__main__':
    unittest.main()
