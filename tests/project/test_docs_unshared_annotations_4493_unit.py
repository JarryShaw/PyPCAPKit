# -*- coding: utf-8 -*-
"""Pins ``unshare_annotations`` in :file:`docs/source/conf.py` (#4493).

Under ``from __future__ import annotations`` a metaclass that annotates binds a
plain ``__annotations__`` dict, which shadows the :class:`type` descriptor, so a
class of it annotating nothing reads its base's dict off the attribute. Autodoc
reads the attribute, and documented ``MPTCP.subtype`` under ``MPTCPJoin`` as well.
The build gives such a class an empty dict of its own as it starts.

The premise runs everywhere; the hook needs Sphinx and the pinned
``sphinx-autodoc-typehints``, and skips without them, but runs no build.

"""

from __future__ import annotations

import types
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests.project import test_docs_ambiguous_xrefs_1775_unit as xrefs

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): drives a hook of docs/source/conf.py, which the docs build runs
#: on one interpreter.
__tier__ = 'LATEST'

#: A module whose metaclass annotates, with a class annotating nothing under it.
SOURCE = '''\
from __future__ import annotations


class Meta(type):
    tag: str


class Base(metaclass=Meta):
    field: int


class Empty(Base):
    """Annotates nothing."""


class Own(Base):
    extra: str
'''


def planted() -> 'types.ModuleType':
    """A fresh module built from :data:`SOURCE`, so no test mutates a pcapkit class."""
    module = types.ModuleType('pcapkit_test_unshare_4493')
    exec(compile(SOURCE, '<unshare-4493>', 'exec'), module.__dict__)  # nosec: B102  # pylint: disable=exec-used
    return module


class SharedAnnotationsTests(unittest.TestCase):
    """The attribute a class annotating nothing answers is its base's dict."""

    def test_the_planted_class_reads_its_base_dict(self) -> 'None':
        module = planted()
        self.assertIs(module.Empty.__annotations__, module.Base.__annotations__)

    def test_mptcp_join_reads_the_mptcp_dict(self) -> 'None':
        # pylint: disable=import-outside-toplevel
        from pcapkit.protocols.transport.tcp.schema import MPTCP, MPTCPJoin

        self.assertNotIn('__annotations__', vars(MPTCPJoin))
        self.assertIs(MPTCPJoin.__annotations__, MPTCP.__annotations__)


@unittest.skipUnless(xrefs.HAS_SPHINX, xrefs.SPHINX_SKIP_REASON)
class UnshareAnnotationsTests(unittest.TestCase):
    """``unshare_annotations`` gives only a class annotating nothing an empty dict."""

    conf = None  # type: Any

    @classmethod
    def setUpClass(cls) -> 'None':
        cls.conf = xrefs.load_conf()

    def test_a_class_annotating_nothing_gets_its_own_empty_dict(self) -> 'None':
        module = planted()
        self.conf.unshare_annotations(module)
        self.assertEqual(vars(module.Empty).get('__annotations__'), {})
        self.assertEqual(module.Base.__annotations__, {'field': 'int'})

    def test_a_class_that_annotates_keeps_its_dict(self) -> 'None':
        module = planted()
        own, base, meta = module.Own.__annotations__, module.Base.__annotations__, module.Meta.__annotations__
        self.conf.unshare_annotations(module)
        self.assertIs(module.Own.__annotations__, own)
        self.assertIs(module.Base.__annotations__, base)
        self.assertIs(module.Meta.__annotations__, meta)

    def test_the_walk_runs_it(self) -> 'None':
        """``bind_type_checking_names`` unshares each module it walks, here the planted one."""
        module = planted()
        app = types.SimpleNamespace(config=types.SimpleNamespace(autodoc_mock_imports=[]))
        with mock.patch.object(self.conf.pkgutil, 'walk_packages',
                               return_value=[types.SimpleNamespace(name=module.__name__)]), \
                mock.patch.object(self.conf.importlib, 'import_module', return_value=module), \
                mock.patch.object(self.conf, 'bind_guarded_names'), \
                mock.patch.object(self.conf, 'record_class_names'):
            self.conf.bind_type_checking_names(app, None, [])
        self.assertEqual(vars(module.Empty).get('__annotations__'), {})


if __name__ == '__main__':
    unittest.main()
