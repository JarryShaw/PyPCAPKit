# -*- coding: utf-8 -*-
"""Pins the speed-ups :file:`docs/source/conf.py` makes to the docs build (#3727).

Each leaves every page byte-identical, and falls back to the stock path where its
assumptions fail:

* :class:`ConnectionTests` -- ``setup`` connects each hook where it has to run.
* :class:`TypeIndexTests` -- ``index_type_entries`` indexes the ``type`` entries
  that sphinx-autodoc-typehints' ``type_alias_namespace`` reads, on the pinned
  release, gives the stock answer as the Python domain changes, and leaves every
  function stock once a name or a signature it relies on moves.
* :class:`ModuleNavigationTests` -- ``share_module_navigation`` builds the
  navigation tree once per directory of viewcode's pages and build, and leaves
  any other page its own.
* :class:`FreezeHeapTests` -- ``freeze_heap`` collects, then freezes.

They load :file:`conf.py`, so they need Sphinx and the pinned
sphinx-autodoc-typehints, and skip without them; the furo test needs furo too.
Every function the type index wraps is restored after each test.

"""

from __future__ import annotations

import contextlib
import gc
import importlib
import importlib.util
import sys
import types
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests.project.test_docs_ambiguous_xrefs_1775_unit import HAS_SPHINX, SPHINX_SKIP_REASON, connections, load_conf

if TYPE_CHECKING:
    from typing import Any, Dict, List, Tuple

#: Test tier (#1958): loads docs/source/conf.py, which the docs build runs on one
#: interpreter.
__tier__ = 'LATEST'

#: The theme whose ``html-page-context`` handler reads the navigation tree.
HAS_FURO = importlib.util.find_spec('furo') is not None

#: The methods of ``PythonDomain`` the type index wraps.
DOMAIN_METHODS = ('note_object', 'clear_doc', 'merge_domaindata')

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
        for event, handler, priority in (('builder-inited', self.conf.index_type_entries, 500),
                                         ('html-page-context', self.conf.share_module_navigation, 400),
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


@unittest.skipUnless(HAS_SPHINX, SPHINX_SKIP_REASON)
class TypeIndexTests(unittest.TestCase):
    """``index_type_entries`` on the pinned release, and its fallbacks."""

    conf = None  # type: Any

    @classmethod
    def setUpClass(cls) -> 'None':
        cls.conf = load_conf()

    def setUp(self) -> 'None':
        # pylint: disable=import-outside-toplevel
        from sphinx.domains.python import ObjectEntry, PythonDomain

        self.entry = ObjectEntry
        self.domain_class = PythonDomain
        self.aliases = importlib.import_module(self.conf.TYPE_ALIAS_MODULE)
        self.callers = [importlib.import_module(name) for name in self.conf.TYPE_ALIAS_CALLERS]
        self.stock = self.aliases.type_alias_namespace
        self.methods = {name: vars(PythonDomain)[name] for name in DOMAIN_METHODS}
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        for module in (self.aliases, *self.callers):
            stack.enter_context(mock.patch.object(module, 'type_alias_namespace', module.type_alias_namespace))
        for method in DOMAIN_METHODS:
            stack.enter_context(mock.patch.object(PythonDomain, method, self.methods[method]))
        stack.enter_context(mock.patch.dict(self.conf.TYPE_ENTRIES, clear=True))

    def index(self) -> 'List[str]':
        """Run the hook, and return what it logged."""
        with self.assertLogs('sphinx', 'INFO') as logs:
            self.conf.index_type_entries(mock.Mock())
            # NB: so the block logs at least once, as assertLogs requires.
            self.conf.sphinx_logging.getLogger('test').info('done')
        return [record.getMessage() for record in logs.records[:-1]]

    def bound(self) -> 'List[Any]':
        """What each caller binds ``type_alias_namespace`` to, then each wrapped method of ``PythonDomain``."""
        return [*(getattr(module, 'type_alias_namespace', None) for module in self.callers),
                *(getattr(self.domain_class, name, None) for name in DOMAIN_METHODS)]

    def assert_stock(self) -> 'None':
        """The hook rebinds nothing, and says why."""
        before = self.bound()
        logged = self.index()
        self.assertEqual(self.bound(), before)
        self.assertEqual(len(logged), 1, logged)
        self.assertIn('type_alias_namespace left unindexed', logged[0])

    def python_domain(self) -> 'Tuple[Any, Any]':
        """An environment holding a fresh Python domain, and that domain."""
        env = types.SimpleNamespace(domaindata={}, current_document=types.SimpleNamespace(docname='one'),
                                    config=types.SimpleNamespace(autodoc_mock_imports=[]))
        domain = self.domain_class(env)
        env.domains = types.SimpleNamespace(python_domain=domain)
        return env, domain

    @staticmethod
    def answer(function: 'Any', obj: 'Any', env: 'Any') -> 'Any':
        """What *function* answers for *obj* in module ``mod``, its references compared by type and state."""
        localns, written = function({'Configured': 'mod.Configured'}, obj, 'mod', env)
        return [(name, type(ref).__name__, dict(vars(ref))) for name, ref in localns.items()], written

    def test_it_applies_on_the_pinned_release(self) -> 'None':
        self.assertEqual(self.index(), [])
        for module in self.callers:
            self.assertIs(module.type_alias_namespace.__wrapped__, self.stock, module.__name__)
        for name, method in self.methods.items():
            self.assertIs(getattr(self.domain_class, name).__wrapped__, method, name)

    def test_it_applies_once(self) -> 'None':
        self.index()
        wrapped = [module.type_alias_namespace for module in self.callers]
        noted = self.domain_class.note_object
        self.assertEqual(self.index(), [])
        self.assertEqual([module.type_alias_namespace for module in self.callers], wrapped)
        self.assertIs(self.domain_class.note_object, noted)

    def test_it_hands_on_the_type_entries_alone(self) -> 'None':
        seen = []  # type: List[Dict[str, Any]]

        def spy(type_aliases: 'Any', obj: 'Any', module_prefix: 'str', env: 'Any') -> 'Any':
            seen.append(dict(env.domains.python_domain.objects))
            return self.stock(type_aliases, obj, module_prefix, env)

        for module in (self.aliases, *self.callers):
            module.type_alias_namespace = spy
        self.index()
        env, domain = self.python_domain()
        domain.note_object('mod.Alias', 'type', 'id')
        domain.note_object('mod.Klass', 'class', 'id')
        self.callers[0].type_alias_namespace({}, types.SimpleNamespace(), 'mod', env)
        self.assertEqual(list(seen[-1]), ['mod.Alias'])
        self.assertEqual(env.domains.python_domain.objects.keys(), {'mod.Alias', 'mod.Klass'})

    def test_it_gives_the_stock_answer_as_the_domain_changes(self) -> 'None':
        self.index()
        indexed = self.callers[0].type_alias_namespace
        env, domain = self.python_domain()
        # Read by short name in the module's scope, and by an annotation's dotted name.
        obj = types.SimpleNamespace(__annotations__={'a': 'pkg.Deep', 'b': 'pkg.Klass', 'c': 'Late'})

        def answer(function: 'Any') -> 'Any':
            return self.answer(function, obj, env)

        def check(step: 'str', *present: 'str') -> 'None':
            with self.subTest(step=step):
                self.assertEqual(answer(indexed), answer(self.stock))
                self.assertLessEqual(set(present), {name for name, _, _ in answer(indexed)[0]})

        for name, objtype in (('mod.Alias', 'type'), ('mod.Klass', 'class'), ('other.Elsewhere', 'type'),
                              ('mod.pkg.Deep', 'type'), ('mod.pkg.Klass', 'class')):
            domain.note_object(name, objtype, 'id')
        domain.note_object('mod.Renoted', 'class', 'id', aliased=True)
        check('noted', 'Alias', 'pkg.Deep')
        self.assertNotIn('pkg.Klass', [name for name, _, _ in answer(indexed)[0]])
        domain.note_object('mod.Added', 'type', 'id')
        check('appended', 'Added')
        # NB: the original of an aliased object overrides it in its place.
        domain.note_object('mod.Renoted', 'type', 'id')
        check('noted again', 'Renoted')
        env.current_document.docname = 'two'
        domain.note_object('mod.Second', 'type', 'id')
        domain.note_object('mod.Other', 'class', 'id')
        domain.clear_doc('one')
        check('cleared', 'Second')
        domain.merge_domaindata({'three'}, {'objects': {'mod.Merged': self.entry('three', 'id', 'type', False)},
                                            'modules': {}})
        check('merged', 'Merged')
        # NB: in place, so no size check can tell.
        domain.merge_domaindata({'three'}, {'objects': {'mod.Other': self.entry('three', 'id', 'type', False)},
                                            'modules': {}})
        check('merged in place', 'Other')
        domain.objects['mod.Late'] = self.entry('two', 'id', 'type', False)
        check('written elsewhere', 'Late')

    def test_a_write_bypassing_note_object_is_seen_by_it(self) -> 'None':
        self.index()
        indexed = self.callers[0].type_alias_namespace
        env, domain = self.python_domain()
        obj = types.SimpleNamespace(__annotations__={})
        domain.note_object('mod.Alias', 'type', 'id')
        # NB: so the index has taken the entries before the write.
        self.answer(indexed, obj, env)
        domain.objects['mod.Late'] = self.entry('one', 'id', 'type', False)
        domain.note_object('mod.After', 'class', 'id')
        self.assertEqual(self.answer(indexed, obj, env), self.answer(self.stock, obj, env))
        self.assertIn('Late', [name for name, _, _ in self.answer(indexed, obj, env)[0]])

    def test_no_environment_gives_the_stock_answer(self) -> 'None':
        self.index()
        obj = types.SimpleNamespace(__annotations__={'a': 'Configured'})
        self.assertEqual(self.answer(self.callers[0].type_alias_namespace, obj, None),
                         self.answer(self.stock, obj, None))

    def test_an_unimportable_module_leaves_it_stock(self) -> 'None':
        with mock.patch.dict(sys.modules, {self.conf.TYPE_ALIAS_CALLERS[1]: None}):
            self.assert_stock()

    def test_a_missing_function_leaves_it_stock(self) -> 'None':
        with mock.patch.dict(vars(self.aliases)):
            del vars(self.aliases)['type_alias_namespace']
            self.assert_stock()

    def test_a_caller_no_longer_importing_it_leaves_it_stock(self) -> 'None':
        for value in (None, lambda type_aliases, obj, module_prefix, env: ({}, {})):
            with self.subTest(value=value):
                with mock.patch.object(self.callers[2], 'type_alias_namespace', value):
                    self.assert_stock()

    def test_a_changed_signature_leaves_it_stock(self) -> 'None':
        def changed(type_aliases: 'Any', obj: 'Any', module_prefix: 'str', env: 'Any',
                    extra: 'Any' = None) -> 'Any':  # pylint: disable=unused-argument
            return self.stock(type_aliases, obj, module_prefix, env)

        for module in (self.aliases, *self.callers):
            module.type_alias_namespace = changed
        self.assert_stock()

    def test_a_changed_domain_method_leaves_it_stock(self) -> 'None':
        def changed(self: 'Any', docname: 'str', extra: 'Any' = None) -> 'None':  # pylint: disable=unused-argument
            pass

        for name in DOMAIN_METHODS:
            with self.subTest(method=name), mock.patch.object(self.domain_class, name, changed):
                self.assert_stock()

    def test_objects_no_longer_a_property_leaves_it_stock(self) -> 'None':
        with mock.patch.object(self.domain_class, 'objects', {}):
            self.assert_stock()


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
