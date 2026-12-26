# -*- coding: utf-8 -*-
"""How ``Info.from_dict`` reads each spelling of a nested ``Info`` annotation (GitHub issue #4269).

#4269 ruled that new annotations spell an optional value ``X | None`` and a generic
with the built-in, ``list[X]``, inside #642's idiom: an annotation is a string, and
a name only an annotation uses is imported under ``if TYPE_CHECKING:``. The two
spellings read the same to a type checker, but not to the one reader that resolves
annotations at run time. :func:`~pcapkit.corekit.infoclass._nested_types` resolves
each with :func:`typing.get_type_hints` in the declaring module's namespace, where
a ``TYPE_CHECKING``-only name is absent, so today:

* ``'Optional[Leaf]'`` cannot be resolved, so the key is skipped and the mapping
  ``to_dict`` wrote for it comes back as an ``OrderedMultiInfo``;
* ``'Leaf | None'`` resolves, so the mapping is rebuilt into ``Leaf``;
* ``'list[Leaf]'`` resolves and ``'List[Leaf]'`` does not, but neither names an
  ``Info`` class, so both keys keep the list they are given, items untouched.

``Optional`` imported at run time resolves like ``'Leaf | None'``, which shows it
is the idiom rather than the spelling that turns the rebuild off.

#4271 rewrites the package's existing annotations to the ruled spelling and must
keep these green. Rewriting ``'Optional[X]'`` to ``'X | None'`` on an ``Info``
field turns that field's rebuild on, so each such field is a behaviour change to
check rather than a mechanical edit. A change to the reader that turns one of
these red changes ``from_dict`` for every class still written the other way.

Each class is declared inside its test, in a module made for it, so it binds the
live :mod:`pcapkit` import rather than one an earlier module has purged.

"""
import sys
import types
import unittest
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): resolves annotations with ``typing.get_type_hints`` and reads
#: the union it returns, whose type differs between interpreter versions.
__tier__ = 'ALL'

#: The declaring module's source, in #642's idiom.
SOURCE = '''\
from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import Info, info_final

if TYPE_CHECKING:
    from typing import List, Optional


@info_final
class Leaf(Info):
    x: 'int'


@info_final
class Holder(Info):
    opt: 'Optional[Leaf]'
    pipe: 'Leaf | None'
    blist: 'list[Leaf]'
    tlist: 'List[Leaf]'
'''

#: The same field with ``Optional`` imported at run time.
RUNTIME_SOURCE = '''\
from typing import Optional

from pcapkit.corekit.infoclass import Info, info_final


@info_final
class Leaf(Info):
    x: 'int'


@info_final
class Holder(Info):
    opt: 'Optional[Leaf]'
'''


class SpellingTests(unittest.TestCase):
    """#4269: what the nested-type reader makes of each spelling today."""

    def declare(self, source: 'str') -> 'Any':
        """Run ``source`` as a module of its own, registered for the test's length.

        :func:`typing.get_type_hints` reads the declaring module through
        :data:`sys.modules`, so the module must be there while the test resolves.

        """
        name = '%s._declared_%s' % (__name__, self._testMethodName)
        module = types.ModuleType(name)
        sys.modules[name] = module
        self.addCleanup(sys.modules.pop, name, None)
        exec(compile(source, name, 'exec'), module.__dict__)  # nosec: B102  # pylint: disable=exec-used
        return module

    def test_optional_is_not_rebuilt(self) -> 'None':
        from pcapkit.corekit.infoclass import OrderedMultiInfo, _nested_types

        module = self.declare(SOURCE)
        self.assertNotIn('opt', _nested_types(module.Holder))
        info = module.Holder(opt=module.Leaf(x=1), pipe=None, blist=[], tlist=[])
        rebuilt = module.Holder.from_dict(info.to_dict())
        self.assertNotIsInstance(rebuilt.opt, module.Leaf)
        self.assertIsInstance(rebuilt.opt, OrderedMultiInfo)
        self.assertEqual(rebuilt.opt['x'], 1)

    def test_pipe_none_is_rebuilt(self) -> 'None':
        from pcapkit.corekit.infoclass import _nested_types

        module = self.declare(SOURCE)
        self.assertIs(_nested_types(module.Holder).get('pipe'), module.Leaf)
        info = module.Holder(opt=None, pipe=module.Leaf(x=2), blist=[], tlist=[])
        rebuilt = module.Holder.from_dict(info.to_dict())
        self.assertIsInstance(rebuilt.pipe, module.Leaf)
        self.assertEqual(rebuilt.pipe.x, 2)

    def test_builtin_list_keeps_its_items(self) -> 'None':
        from pcapkit.corekit.infoclass import _nested_types

        module = self.declare(SOURCE)
        self.assertNotIn('blist', _nested_types(module.Holder))
        rebuilt = module.Holder.from_dict({'opt': None, 'pipe': None,
                                           'blist': [{'x': 3}], 'tlist': []})
        self.assertEqual(rebuilt.blist, [{'x': 3}])
        self.assertIs(type(rebuilt.blist[0]), dict)

    def test_typing_list_keeps_its_items(self) -> 'None':
        from pcapkit.corekit.infoclass import _nested_types

        module = self.declare(SOURCE)
        self.assertNotIn('tlist', _nested_types(module.Holder))
        rebuilt = module.Holder.from_dict({'opt': None, 'pipe': None,
                                           'tlist': [{'x': 4}], 'blist': []})
        self.assertEqual(rebuilt.tlist, [{'x': 4}])
        self.assertIs(type(rebuilt.tlist[0]), dict)

    def test_runtime_optional_is_rebuilt(self) -> 'None':
        from pcapkit.corekit.infoclass import _nested_types

        module = self.declare(RUNTIME_SOURCE)
        self.assertIs(_nested_types(module.Holder).get('opt'), module.Leaf)
        rebuilt = module.Holder.from_dict(module.Holder(opt=module.Leaf(x=5)).to_dict())
        self.assertIsInstance(rebuilt.opt, module.Leaf)
        self.assertEqual(rebuilt.opt.x, 5)


if __name__ == '__main__':
    unittest.main()
