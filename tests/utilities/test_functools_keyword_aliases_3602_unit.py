# -*- coding: utf-8 -*-
"""#3602: :func:`pcapkit.utilities.functools.keyword_aliases` takes a keyword under another name too.

An alias's value reaches the keyword it stands for, converted where the alias says so,
and a mapping under a nested alias is spread over the keywords its keys stand for. A
keyword given under two of its names is refused as given twice, unless the alias is one
that overrides it. The decorated function keeps its name and signature, and records its
aliases for a check of the keywords given it.

"""

import inspect
import unittest
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): pure-Python control flow, the same on every interpreter.
__tier__ = 'LATEST'


def target(code: 'int', model: 'Any' = None, /, *, count: 'int' = 0, flag_x: 'bool' = False,
           flag_y: 'bool' = False, **kwargs: 'Any') -> 'dict[str, Any]':
    """Return what it was called with."""
    return {'code': code, 'model': model, 'count': count, 'flag_x': flag_x, 'flag_y': flag_y, **kwargs}


class KeywordAliasesTests(unittest.TestCase):
    """What a function :func:`~pcapkit.utilities.functools.keyword_aliases` decorates is called with."""

    def setUp(self) -> None:
        from pcapkit.utilities.functools import keyword_aliases

        self.keyword_aliases = keyword_aliases

    def test_an_alias_reaches_its_keyword(self) -> None:
        func = self.keyword_aliases({'cc': 'count'})(target)
        self.assertEqual(func(1, cc=5)['count'], 5)
        self.assertNotIn('cc', func(1, cc=5))

    def test_the_keyword_itself_still_works(self) -> None:
        func = self.keyword_aliases({'cc': 'count'})(target)
        self.assertEqual(func(1, count=6)['count'], 6)
        self.assertEqual(func(1)['count'], 0)

    def test_positional_arguments_pass_through(self) -> None:
        func = self.keyword_aliases({'cc': 'count'})(target)
        called = func(1, 'model', cc=2, type=3)
        self.assertEqual((called['code'], called['model'], called['type']), (1, 'model', 3))

    def test_a_converter_converts_the_value(self) -> None:
        func = self.keyword_aliases({'length': ('count', lambda length: (length - 3) // 4)})(target)
        self.assertEqual(func(1, length=15)['count'], 3)

    def test_a_nested_alias_spreads_a_mapping(self) -> None:
        func = self.keyword_aliases({'flags': {'x': 'flag_x', 'y': 'flag_y'}})(target)
        called = func(1, flags={'x': True, 'y': True, 'reserved': 4})
        self.assertEqual((called['flag_x'], called['flag_y']), (True, True))
        self.assertNotIn('flags', called)
        self.assertNotIn('reserved', called)

    def test_a_nested_alias_passes_any_other_value_on(self) -> None:
        func = self.keyword_aliases({'flags': {'x': 'flag_x'}})(target)
        self.assertEqual(func(1, flags=3)['flags'], 3)

    def test_both_names_are_refused(self) -> None:
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        func = self.keyword_aliases({'cc': 'count'})(target)
        with self.assertRaisesRegex(UnexpectedKeyword, r"target\(\) got both 'count' and 'cc'"):
            func(1, cc=5, count=6)
        self.assertTrue(issubclass(UnexpectedKeyword, TypeError))

    def test_both_names_of_a_nested_key_are_refused(self) -> None:
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        func = self.keyword_aliases({'flags': {'x': 'flag_x'}})(target)
        with self.assertRaisesRegex(UnexpectedKeyword, r"got both 'flag_x' and 'flags\.x'"):
            func(1, flags={'x': True}, flag_x=False)

    def test_an_alias_overrides_a_keyword_it_names(self) -> None:
        func = self.keyword_aliases({'cc': 'count'}, overrides=('cc',))(target)
        self.assertEqual(func(1, cc=5, count=6)['count'], 5)

    def test_only_an_overriding_alias_overrides(self) -> None:
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        func = self.keyword_aliases({'cc': 'count', 'raw': 'count'}, overrides=('raw',))(target)
        self.assertEqual(func(1, cc=5, raw=6)['count'], 6)
        with self.assertRaisesRegex(UnexpectedKeyword, "got both 'count' and 'cc'"):
            func(1, cc=5, count=6)

    def test_the_function_keeps_its_name_and_signature(self) -> None:
        func = self.keyword_aliases({'cc': 'count'})(target)
        self.assertEqual(func.__name__, 'target')
        self.assertIs(inspect.unwrap(func), target)
        self.assertEqual(inspect.signature(func), inspect.signature(target))

    def test_the_function_records_its_aliases(self) -> None:
        func = self.keyword_aliases({'cc': 'count', 'flags': {'x': 'flag_x'}})(target)
        self.assertEqual(dict(func.__keyword_aliases__), {'cc': 'count', 'flags': {'x': 'flag_x'}})
        with self.assertRaises(TypeError):
            func.__keyword_aliases__['cc'] = 'flag_y'
        self.assertFalse(hasattr(target, '__keyword_aliases__'))

    def test_a_wrapping_function_records_the_aliases_it_wraps(self) -> None:
        func = self.keyword_aliases({'cc': 'count'})(self.keyword_aliases({'x': 'flag_x'})(target))
        self.assertEqual(dict(func.__keyword_aliases__), {'x': 'flag_x', 'cc': 'count'})
        called = func(1, cc=5, x=True)
        self.assertEqual((called['count'], called['flag_x']), (5, True))


if __name__ == '__main__':
    unittest.main()
