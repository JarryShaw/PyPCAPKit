# -*- coding: utf-8 -*-
"""Pins the speed-ups of the docs build (#3727).

The hooks :file:`docs/source/conf.py` adds leave every page byte-identical, and fall
back to the stock path where their assumptions fail:

* :class:`ConnectionTests` -- ``setup`` connects each hook where it has to run.
* :class:`TypeIndexPinTests` -- the docs build pins a sphinx-autodoc-typehints
  whose Python domain indexes its ``type`` entries by scope, so
  ``type_alias_namespace`` reads them without walking every object documented.
* :class:`ModuleNavigationTests` -- ``share_module_navigation`` builds the
  navigation tree once per directory of viewcode's pages and build, and leaves
  any other page its own.
* :class:`FreezeHeapTests` -- ``freeze_heap`` collects, then freezes.

The pin test is textual and runs everywhere. The others load :file:`conf.py`, so
they need Sphinx and the pinned sphinx-autodoc-typehints, and skip without them;
the furo test needs furo too.

"""

from __future__ import annotations

import gc
import importlib.util
import types
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from packaging.version import Version

from tests.project.test_docs_ambiguous_xrefs_1775_unit import (HAS_SPHINX, SPHINX_SKIP_REASON, TYPEHINTS,
                                                               connections, load_conf, pinned_release)

if TYPE_CHECKING:
    from typing import Any, Dict, List

#: Test tier (#1958): loads docs/source/conf.py, which the docs build runs on one
#: interpreter.
__tier__ = 'LATEST'

#: The theme whose ``html-page-context`` handler reads the navigation tree.
HAS_FURO = importlib.util.find_spec('furo') is not None

#: The first sphinx-autodoc-typehints release whose ``IndexedPythonDomain`` indexes
#: the ``type`` entries by scope (tox-dev/sphinx-autodoc-typehints#1171). Below it,
#: ``type_alias_namespace`` walks every object the Python domain holds for each
#: object documented, so reading takes time quadratic in the objects documented.
INDEXED_RELEASE = Version('3.17.13')

#: What furo passes the page's ``toctree``.
FURO_ARGUMENTS = {'collapse': False, 'titles_only': True, 'maxdepth': -1, 'includehidden': True}


@unittest.skipUnless(HAS_SPHINX, SPHINX_SKIP_REASON)
class ConnectionTests(unittest.TestCase):
    """``setup`` connects each hook where it has to run."""

    conf = None  # type: Any

    @classmethod
    def setUpClass(cls) -> 'None':
        cls.conf = load_conf()

    def test_each_hook_is_connected(self) -> 'None':
        found = connections(self.conf)
        for event, handler, priority in (('html-page-context', self.conf.share_module_navigation, 400),
                                         ('env-updated', self.conf.forget_module_navigation, 500),
                                         ('source-read', self.conf.freeze_heap, 500),
                                         ('env-updated', self.conf.freeze_heap, 500)):
            with self.subTest(event=event):
                self.assertEqual([connected for name, callback, connected in found
                                  if name == event and callback is handler], [priority])

    @unittest.skipUnless(HAS_FURO, 'furo is not installed')
    def test_the_navigation_is_shared_before_furo_builds_it(self) -> 'None':
        import furo  # pylint: disable=import-outside-toplevel

        theirs = [priority for event, _, priority in connections(furo) if event == 'html-page-context']
        ours = [priority for _, callback, priority in connections(self.conf)
                if callback is self.conf.share_module_navigation]
        self.assertEqual(len(theirs), 1, 'furo builds the tree in one html-page-context handler')
        self.assertLess(ours[0], theirs[0], 'furo builds the tree before the toctree is wrapped')


class TypeIndexPinTests(unittest.TestCase):
    """The docs build pins a sphinx-autodoc-typehints that indexes the ``type`` entries itself."""

    def test_the_pin_indexes_the_type_entries(self) -> 'None':
        """docs/requirements.txt, and so the ``docs`` extra, pins at least :data:`INDEXED_RELEASE`."""
        self.assertGreaterEqual(Version(pinned_release()), INDEXED_RELEASE,
                                f'{TYPEHINTS} below {INDEXED_RELEASE} walks every documented object '
                                'for each one it reads type aliases for (#3727)')


@unittest.skipUnless(HAS_SPHINX, SPHINX_SKIP_REASON)
class ModuleNavigationTests(unittest.TestCase):
    """``share_module_navigation`` shares a tree among viewcode's pages alone."""

    conf = None  # type: Any

    @classmethod
    def setUpClass(cls) -> 'None':
        cls.conf = load_conf()

    def setUp(self) -> 'None':
        patcher = mock.patch.dict(self.conf.MODULE_NAVIGATION, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.calls = []  # type: List[str]
        self.app = types.SimpleNamespace(
            env=types.SimpleNamespace(all_docs={'index': 0, 'pcapkit/index': 0},
                                      toctree_includes={'index': ['pcapkit/index']}),
            builder=types.SimpleNamespace(get_target_uri=lambda name: f'{name}.html'),
        )

    def page(self, pagename: 'str', **context: 'Any') -> 'Dict[str, Any]':
        """The context of *pagename* once the hook ran, its ``toctree`` naming the page."""
        def toctree(**kwargs: 'Any') -> 'str':  # pylint: disable=unused-argument
            self.calls.append(pagename)
            return f'tree of {pagename}'

        context.setdefault('toctree', toctree)
        self.conf.share_module_navigation(self.app, pagename, 'page.html', context, None)
        return context

    def test_a_directory_shares_one_tree(self) -> 'None':
        first = self.page('_modules/pcapkit/a')['toctree'](**FURO_ARGUMENTS)
        second = self.page('_modules/pcapkit/b')['toctree'](**FURO_ARGUMENTS)
        self.assertEqual((first, second), ('tree of _modules/pcapkit/a',) * 2)
        self.assertEqual(self.calls, ['_modules/pcapkit/a'])

    def test_another_directory_or_call_builds_its_own(self) -> 'None':
        self.page('_modules/pcapkit/a')['toctree'](**FURO_ARGUMENTS)
        self.assertEqual(self.page('_modules/pcapkit/sub/c')['toctree'](**FURO_ARGUMENTS),
                         'tree of _modules/pcapkit/sub/c')
        self.assertEqual(self.page('_modules/pcapkit/b')['toctree'](collapse=True), 'tree of _modules/pcapkit/b')
        self.assertEqual(self.calls, ['_modules/pcapkit/a', '_modules/pcapkit/sub/c', '_modules/pcapkit/b'])

    def test_the_directory_is_that_of_the_uri(self) -> 'None':
        # NB: as dirhtml writes it, each page has a directory of its own.
        self.app.builder.get_target_uri = lambda name: f'{name}/'
        self.page('_modules/pcapkit/a')['toctree'](**FURO_ARGUMENTS)
        self.assertEqual(self.page('_modules/pcapkit/b')['toctree'](**FURO_ARGUMENTS), 'tree of _modules/pcapkit/b')

    def test_relative_uris_depend_on_the_directory_alone(self) -> 'None':
        from sphinx.util.osutil import relative_uri  # pylint: disable=import-outside-toplevel

        targets = ('index.html', 'pcapkit/index.html', 'pcapkit/protocols/link/ethernet.html',
                   '_modules/index.html', '_modules/pcapkit/sub/c.html')
        for target in targets:
            with self.subTest(target=target):
                self.assertEqual(relative_uri('_modules/pcapkit/a.html', target),
                                 relative_uri('_modules/pcapkit/b.html', target))

    def test_any_other_page_keeps_its_own(self) -> 'None':
        self.app.env.all_docs['_modules/pcapkit/doc'] = 0
        self.app.env.toctree_includes['index'].append('_modules/pcapkit/listed')
        for pagename in ('pcapkit/index', 'genindex', '_modules/pcapkit/doc', '_modules/pcapkit/listed'):
            with self.subTest(pagename=pagename):
                toctree = mock.Mock(return_value='')
                self.assertIs(self.page(pagename, toctree=toctree)['toctree'], toctree)

    def test_missing_records_keep_its_own(self) -> 'None':
        for record in ('all_docs', 'toctree_includes'):
            with self.subTest(record=record), mock.patch.object(self.app, 'env', types.SimpleNamespace(
                    **{name: value for name, value in vars(self.app.env).items() if name != record})):
                toctree = mock.Mock(return_value='')
                self.assertIs(self.page('_modules/pcapkit/a', toctree=toctree)['toctree'], toctree)

    def test_a_page_with_no_toctree_is_left_alone(self) -> 'None':
        context = {'title': 'a'}
        self.conf.share_module_navigation(self.app, '_modules/pcapkit/a', 'page.html', context, None)
        self.assertEqual(context, {'title': 'a'})

    def test_each_build_builds_its_own(self) -> 'None':
        self.page('_modules/pcapkit/a')['toctree'](**FURO_ARGUMENTS)
        self.conf.forget_module_navigation(self.app, self.app.env)
        self.assertEqual(self.page('_modules/pcapkit/b')['toctree'](**FURO_ARGUMENTS), 'tree of _modules/pcapkit/b')

    def test_an_unhashable_argument_is_not_cached(self) -> 'None':
        for pagename in ('_modules/pcapkit/a', '_modules/pcapkit/b'):
            self.assertEqual(self.page(pagename)['toctree'](classes=['x']), f'tree of {pagename}')
        self.assertEqual(self.conf.MODULE_NAVIGATION, {})


@unittest.skipUnless(HAS_SPHINX, SPHINX_SKIP_REASON)
class FreezeHeapTests(unittest.TestCase):
    """``freeze_heap`` collects the garbage before it freezes what survives."""

    def test_it_collects_then_freezes(self) -> 'None':
        conf = load_conf()
        calls = mock.Mock()
        with mock.patch.object(gc, 'collect', calls.collect), mock.patch.object(gc, 'freeze', calls.freeze):
            # NB: ``env-updated`` reads a handler's return value as documents to write.
            self.assertIsNone(conf.freeze_heap(mock.Mock(), mock.Mock()))
            conf.freeze_heap(mock.Mock(), 'index', ['source'])
        self.assertEqual(calls.mock_calls, [mock.call.collect(), mock.call.freeze()] * 2)


if __name__ == '__main__':
    unittest.main()
