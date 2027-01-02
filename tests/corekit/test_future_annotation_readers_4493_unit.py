# -*- coding: utf-8 -*-
"""The run-time readers of annotations, under ``from __future__ import annotations`` (GitHub issue #4493).

With the future import (:pep:`563`) an annotation is its source text on every
interpreter, where without it 3.11 evaluates it at definition and 3.14 on first
read (:pep:`649`). The readers resolve that text in the declaring module's
namespace, where a name imported only under ``if TYPE_CHECKING:`` is absent:

* :func:`~pcapkit.corekit.infoclass._nested_types`, behind
  :meth:`Info.from_dict <pcapkit.corekit.infoclass.Info.from_dict>`;
* :func:`~pcapkit.protocols.protocol._nested_models`, :func:`~pcapkit.protocols.protocol._runtime_fields`
  and :func:`~pcapkit.protocols.protocol._builder_models`, behind the rebuild
  checks of :meth:`Protocol.from_data <pcapkit.protocols.protocol.Protocol.from_data>`.

"""
import inspect
import sys
import types
import unittest
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): what an annotation is at run time differs between
#: interpreter versions without the future import.
__tier__ = 'ALL'

#: A declaring module with the future import: ``Optional`` is imported only for
#: the type checkers, so evaluating ``opt``'s annotation at definition would raise.
SOURCE = '''\
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import Info, info_final

if TYPE_CHECKING:
    from typing import Optional


@info_final
class Leaf(Info):
    x: int


@info_final
class Holder(Info):
    pipe: Leaf | None
    opt: Optional[Leaf]
'''


class InfoReaderTests(unittest.TestCase):
    """:meth:`Info.from_dict` resolves a deferred annotation in its module."""

    def declare(self) -> 'Any':
        name = '%s._declared_%s' % (__name__, self._testMethodName)
        module = types.ModuleType(name)
        sys.modules[name] = module
        self.addCleanup(sys.modules.pop, name, None)
        exec(compile(SOURCE, name, 'exec', dont_inherit=True), module.__dict__)  # nosec: B102  # pylint: disable=exec-used
        return module

    def test_annotations_are_strings(self) -> 'None':
        module = self.declare()
        self.assertEqual(inspect.get_annotations(module.Holder), {'pipe': 'Leaf | None', 'opt': 'Optional[Leaf]'})

    def test_a_resolvable_annotation_is_rebuilt(self) -> 'None':
        from pcapkit.corekit.infoclass import _nested_types

        module = self.declare()
        self.assertIs(_nested_types(module.Holder).get('pipe'), module.Leaf)
        rebuilt = module.Holder.from_dict({'pipe': {'x': 2}, 'opt': None})
        self.assertIsInstance(rebuilt.pipe, module.Leaf)
        self.assertEqual(rebuilt.pipe.x, 2)

    def test_a_type_checking_name_is_skipped_not_raised(self) -> 'None':
        from pcapkit.corekit.infoclass import _nested_types

        module = self.declare()
        self.assertNotIn('opt', _nested_types(module.Holder))
        rebuilt = module.Holder.from_dict({'pipe': None, 'opt': {'x': 1}})
        self.assertNotIsInstance(rebuilt.opt, module.Leaf)
        self.assertEqual(rebuilt.opt, {'x': 1})


class PackageAnnotationTests(unittest.TestCase):
    """Annotations in :mod:`pcapkit` read as strings, and its readers resolve them."""

    def test_unquoted_annotations_are_strings(self) -> 'None':
        from pcapkit.corekit.module import ModuleDescriptor
        from pcapkit.corekit.version import VersionInfo
        from pcapkit.protocols.internet.ipv6.schema import IPv6

        self.assertEqual(inspect.get_annotations(VersionInfo), {'major': 'int', 'minor': 'int'})
        self.assertEqual(inspect.get_annotations(ModuleDescriptor)['module'], 'str')
        self.assertEqual(inspect.get_annotations(IPv6)['length'], 'int')

    def test_nested_models_resolves_a_string(self) -> 'None':
        from pcapkit.protocols.internet.ipv4.data import IPv4, ToSField
        from pcapkit.protocols.protocol import _nested_models

        self.assertIsInstance(inspect.get_annotations(IPv4)['tos'], str)
        self.assertEqual(_nested_models(IPv4, 'tos'), [ToSField])

    def test_nested_info_types_resolves_a_string(self) -> 'None':
        from pcapkit.corekit.infoclass import _nested_info_types
        from pcapkit.protocols.internet.ipv4.data import IPv4, ToSField

        self.assertIs(_nested_info_types(IPv4).get('tos'), ToSField)

    def test_runtime_fields_are_strings(self) -> 'None':
        from pcapkit.protocols.internet.ipv4.data import IPv4
        from pcapkit.protocols.protocol import _runtime_fields

        fields = _runtime_fields(IPv4)
        self.assertEqual(fields['tos'], 'ToSField')
        self.assertTrue(all(isinstance(hint, str) for hint in fields.values()), fields)

    def test_builder_models_reads_the_parameter_text(self) -> 'None':
        from pcapkit.protocols.internet.ipv4.data import IPv4 as Data_IPv4
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.protocol import _builder_models

        param = list(inspect.signature(IPv4._make_data).parameters.values())[0]
        self.assertEqual(param.annotation, 'Data_IPv4')
        self.assertEqual(_builder_models(IPv4._make_data, IPv4), [Data_IPv4])


if __name__ == '__main__':
    unittest.main()
