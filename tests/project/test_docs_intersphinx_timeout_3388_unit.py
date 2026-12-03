# -*- coding: utf-8 -*-
"""Pins the bound on every intersphinx inventory fetch in :file:`docs/source/conf.py` (#3388).

Sphinx's ``intersphinx_timeout`` defaults to none, so an inventory host that
accepts a connection and never answers stalls the docs build until the platform
kills it. With a bound, the fetch times out, Sphinx warns that the inventory is
unreachable, and the build goes on without it.

* :class:`BoundTests` -- :file:`conf.py` sets the bound, read by AST.
* :class:`TimedOutInventoryTests` -- a build with :file:`conf.py`'s mapping and
  bound, every host unresponsive: each inventory is fetched with the bound, and
  times out into a warning the build finishes through. These need Sphinx, and
  skip without it.

"""

from __future__ import annotations

import ast
import io
import math
import pathlib
import posixpath
import re
import tempfile
import threading
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests.project.test_docs_ambiguous_xrefs_1775_unit import CONF, HAS_SPHINX, SPHINX_SKIP_REASON

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): reads docs/source/conf.py, and builds with its intersphinx
#: settings under Sphinx where it is installed.
__tier__ = 'LATEST'

#: What Sphinx logs for an inventory none of whose locations could be fetched.
UNREACHABLE = 'failed to reach any of the inventories'


class NeverAnswers(Exception):
    """Raised by the stub in place of a fetch with no timeout, which would never return."""


def assigned(name: 'str') -> 'Any':
    """The literal :file:`conf.py` assigns to *name* at module level, or :data:`None` if it assigns none."""
    found = [node.value for node in ast.parse(CONF.read_text(encoding='utf-8')).body
             if isinstance(node, ast.Assign)
             and any(isinstance(target, ast.Name) and target.id == name for target in node.targets)]
    if len(found) > 1:
        raise AssertionError(f'conf.py assigns {name} more than once')
    return ast.literal_eval(found[0]) if found else None


class BoundTests(unittest.TestCase):

    def test_every_inventory_fetch_is_bounded(self) -> None:
        bound = assigned('intersphinx_timeout')
        self.assertIsNotNone(bound, f'conf.py sets no intersphinx_timeout, so an unresponsive host stalls '
                                    f'the fetch of {sorted(assigned("intersphinx_mapping"))} with no limit')
        # NB: ``bool`` is an ``int``, which Sphinx's type check would pass.
        self.assertIn(type(bound), (int, float), 'Sphinx takes the bound in seconds, as an int or a float')
        self.assertTrue(math.isfinite(bound) and bound > 0, f'intersphinx_timeout = {bound!r} bounds nothing')


@unittest.skipUnless(HAS_SPHINX, SPHINX_SKIP_REASON)
class TimedOutInventoryTests(unittest.TestCase):
    """``requests`` is stubbed as every host unresponsive, so nothing is fetched.

    Given a timeout, the stub raises the :exc:`~requests.exceptions.ReadTimeout`
    ``requests`` raises once a silent host outlasts it. Given none, the real fetch
    would never return, so the stub raises :exc:`NeverAnswers` rather than hang.

    """

    mapping = {}  # type: dict[str, Any]
    fetches = {}  # type: dict[str, Any]
    statuscode = None  # type: Any
    warnings = ''

    @classmethod
    def setUpClass(cls) -> None:
        # pylint: disable=import-outside-toplevel
        from requests.exceptions import ReadTimeout
        from sphinx.application import Sphinx
        from sphinx.util.docutils import docutils_namespace

        cls.mapping = assigned('intersphinx_mapping')
        cls.fetches = {}
        bound = assigned('intersphinx_timeout')
        lock = threading.Lock()

        # NB: intersphinx fetches each inventory on a thread of its own.
        def unresponsive(url: 'str', **kwargs: 'Any') -> 'Any':
            timeout = kwargs.get('timeout')
            with lock:
                cls.fetches[url] = timeout
            if timeout is None:
                raise NeverAnswers(url)
            raise ReadTimeout(f'{url}: read timed out ({timeout})')

        tmp = tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
        cls.addClassCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name)
        src = root / 'src'
        src.mkdir()
        (src / 'index.rst').write_text('Index\n=====\n', encoding='utf-8')
        conf = ["extensions = ['sphinx.ext.intersphinx']", f'intersphinx_mapping = {cls.mapping!r}']
        if bound is not None:
            conf.append(f'intersphinx_timeout = {bound!r}')
        (src / 'conf.py').write_text('\n'.join(conf) + '\n', encoding='utf-8')
        warnings = io.StringIO()
        # NB: as sphinx-build does, so a second application in this process does
        # not warn that the first registered its nodes already.
        with docutils_namespace(), mock.patch('sphinx.util.requests.get', unresponsive):
            app = Sphinx(str(src), str(src), str(root / 'out'), str(root / 'doctrees'), 'html',
                         confoverrides={'project': 'x', 'html_theme': 'basic'},
                         status=None, warning=warnings, freshenv=True)
            app.build()
        cls.statuscode = app.statuscode
        cls.warnings = warnings.getvalue()

    def inventories(self) -> 'dict[str, str]':
        """Each inventory's URL, by its name in the mapping, as intersphinx derives it."""
        return {name: posixpath.join(target, 'objects.inv') for name, (target, _) in self.mapping.items()}

    def test_every_inventory_is_fetched_with_the_bound(self) -> None:
        self.assertEqual(sorted(self.fetches), sorted(self.inventories().values()))
        unbounded = sorted(name for name, url in self.inventories().items() if self.fetches[url] is None)
        self.assertEqual(unbounded, [], 'fetched with no timeout, so an unresponsive host stalls the build')
        self.assertEqual(set(self.fetches.values()), {assigned('intersphinx_timeout')})

    def test_a_timed_out_inventory_is_a_warning(self) -> None:
        self.assertEqual(self.statuscode, 0, self.warnings)
        self.assertEqual(self.warnings.count(UNREACHABLE), len(self.mapping), self.warnings)
        for name, url in self.inventories().items():
            with self.subTest(inventory=name):
                self.assertRegex(self.warnings, rf'{re.escape(repr(url))} not fetchable due to .*\bReadTimeout\b')


if __name__ == '__main__':
    unittest.main()
