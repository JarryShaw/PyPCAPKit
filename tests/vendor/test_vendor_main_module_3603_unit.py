# -*- coding: utf-8 -*-
"""A crawler run as a script writes what :program:`pcapkit-vendor` writes (#3603).

Run as ``python -m pcapkit.vendor.<pkg>.<name>`` or as
``python pcapkit/vendor/<pkg>/<name>.py``, a crawler class is defined in
``__main__``, and every template renders ``self.__module__``, so the module it wrote
named ``__main__`` in its ``.. module::`` line and its class reference. The crawlers
here run as ``__main__`` with :func:`runpy.run_module`, as ``python -m`` runs them,
or with :func:`runpy.run_path`, as a path run does, and by name through
:func:`pcapkit.vendor.__main__.main`, each writing to a temporary file. Nothing is
fetched: a crawler reads its ``DATA`` literal, or rows recorded from IANA's CSV
export. A ``__main__`` that is no crawler module under :mod:`pcapkit.vendor` keeps
its name.

"""
from __future__ import annotations

import contextlib
import importlib
import os
import pathlib
import runpy
import sys
import tempfile
import types
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests.vendor._crawler import ROOT, import_from_checkout

if TYPE_CHECKING:
    from typing import Iterator

#: Test tier (#1958): the vendor extra is installed on latest alone, as for the
#: other crawler tests.
__tier__ = 'LATEST'

#: Crawlers reading a ``DATA`` literal, so their runs reproduce the committed module:
#: :mod:`pcapkit.vendor.linux.arphrd` renders the base template, with a
#: ``__proto_dest__``, and the command crawlers templates of their own.
DATA_CRAWLERS = ('linux.arphrd', 'pop3.command', 'smtp.command')

#: Crawlers of IANA's CSV exports, and rows recorded from each: the base of the TLS
#: crawlers and one of its subclasses. A registry refresh changes the committed
#: module, so their runs are compared with each other rather than with it.
CSV_CRAWLERS = {
    'tls.ec_point_format': (
        'Value,Description,DTLS-OK,Reference,Comment',
        '0,uncompressed,Y,[RFC8422],',
        '1,ansiX962_compressed_prime,Y,[RFC8422],',
        '2,ansiX962_compressed_char2,Y,[RFC8422],',
        '3-247,Unassigned,,,',
        '248-255,Reserved for Private Use,Y,[RFC8422],',
    ),
    'tls.psk_key_exchange_mode': (
        'Value,Description,DTLS-OK,Reference,Comment',
        '0,psk_ke,Y,[RFC9846],',
        '1,psk_dhe_ke,Y,[RFC9846],',
        '2-253,Unassigned,,,',
        '254-255,Reserved for Private Use,Y,[RFC9846],',
    ),
}

#: Every crawler above.
CRAWLERS = (*DATA_CRAWLERS, *CSV_CRAWLERS)

#: Crawlers also run by path: one with a template of its own, and the TLS subclass.
PATH_CRAWLERS = ('pop3.command', 'tls.psk_key_exchange_mode')

#: A crawler that fetches and renders nothing, and writes its ``__module__``.
DOUBLE = '''\
from pcapkit.vendor.default import Vendor


class Double(Vendor):
    """Double Crawler"""

    def _request(self):
        return []

    def count(self, data):
        return {}

    def context(self, data):
        return self.__module__


crawler = Double()
'''


class MainModuleTests(unittest.TestCase):
    """A crawler run as ``__main__`` writes the module it writes run by name."""

    def setUp(self) -> None:
        import_from_checkout(self, 'pcapkit.vendor.default')

    @contextlib.contextmanager
    def _patched(self, target: 'str') -> 'Iterator[pathlib.Path]':
        """Point the write at a temporary file, and feed ``target`` its rows, if any.

        Yields:
            The file the crawler writes.

        """
        from pcapkit.vendor.default import Vendor

        with tempfile.TemporaryDirectory(prefix='pcapkit-vendor-3603-') as tmp, contextlib.ExitStack() as stack:
            dest = pathlib.Path(tmp, 'const.py')
            stack.enter_context(mock.patch.object(Vendor, '_dest_path', return_value=str(dest)))
            if target in CSV_CRAWLERS:
                stack.enter_context(mock.patch.object(Vendor, '_request', return_value=list(CSV_CRAWLERS[target])))
            yield dest

    def _write(self, target: 'str', *, run: 'str') -> 'str':
        """The module ``target`` writes, run as ``__main__`` or by name.

        ``run`` is ``'module'``, ``'path'`` or ``'name'``. :func:`runpy.run_module`
        with ``alter_sys``, and :func:`runpy.run_path`, put the module they run at
        ``sys.modules['__main__']``, the first with its ``__spec__`` as ``python -m``
        does and the second with none, as a path run has. A crawler instantiates
        itself when run as a script, and a :exc:`SystemExit` ending the run is
        ignored. :func:`runpy.run_module` warns that the module's package already
        imported it, which ``python -m`` does too.

        """
        from pcapkit.vendor.__main__ import main

        with self._patched(target) as dest:
            if run == 'name':
                with mock.patch.object(sys, 'argv', ['pcapkit-vendor', target]):
                    self.assertEqual(main(), 0)
            else:
                with warnings.catch_warnings(), contextlib.suppress(SystemExit):
                    warnings.simplefilter('ignore', RuntimeWarning)
                    if run == 'module':
                        runpy.run_module(f'pcapkit.vendor.{target}', run_name='__main__', alter_sys=True)
                    else:
                        path = importlib.import_module(f'pcapkit.vendor.{target}').__file__
                        runpy.run_path(path, run_name='__main__')  # type: ignore[arg-type]
            return dest.read_text(encoding='utf-8')

    def test_a_script_run_names_the_crawler_module(self) -> None:
        for target in CRAWLERS:
            for run in ('module', 'path') if target in PATH_CRAWLERS else ('module',):
                with self.subTest(target=target, run=run):
                    written = self._write(target, run=run)
                    self.assertIn(f'\n.. module:: pcapkit.const.{target}\n', written)
                    self.assertIn(f':class:`pcapkit.vendor.{target}.', written)
                    self.assertNotIn('__main__', written)

    def test_a_script_run_writes_what_a_run_by_name_writes(self) -> None:
        for target in CRAWLERS:
            by_name = self._write(target, run='name')
            for run in ('module', 'path') if target in PATH_CRAWLERS else ('module',):
                with self.subTest(target=target, run=run):
                    self.assertEqual(self._write(target, run=run), by_name)

    def test_a_script_run_writes_the_committed_module(self) -> None:
        for target in DATA_CRAWLERS:
            committed = ROOT.joinpath('pcapkit', 'const', *target.split('.')).with_suffix('.py')
            with self.subTest(target=target):
                self.assertEqual(self._write(target, run='module'), committed.read_text(encoding='utf-8'))

    def test_a_path_run_resolves_a_symbolic_link(self) -> None:
        target = PATH_CRAWLERS[-1]
        path = importlib.import_module(f'pcapkit.vendor.{target}').__file__
        with tempfile.TemporaryDirectory(prefix='pcapkit-vendor-3603-') as tmp:
            link = os.path.join(tmp, 'crawler.py')
            try:
                os.symlink(path, link)  # type: ignore[arg-type]
            except (OSError, NotImplementedError) as error:
                self.skipTest(f'cannot create a symbolic link here: {error!r}')
            with self._patched(target) as dest:
                with contextlib.suppress(SystemExit):
                    runpy.run_path(link, run_name='__main__')
                written = dest.read_text(encoding='utf-8')
        self.assertEqual(written, self._write(target, run='name'))


class OtherMainTests(unittest.TestCase):
    """A ``__main__`` that is no crawler module under :mod:`pcapkit.vendor` keeps its name."""

    def setUp(self) -> None:
        import_from_checkout(self, 'pcapkit.vendor.default')

    def test_a_file_outside_the_vendor_package_keeps_main(self) -> None:
        from pcapkit.vendor.default import Vendor

        with tempfile.TemporaryDirectory(prefix='pcapkit-vendor-3603-') as tmp:
            script = pathlib.Path(tmp, 'double.py')
            script.write_text(DOUBLE, encoding='utf-8')
            dest = pathlib.Path(tmp, 'const.py')
            with mock.patch.object(Vendor, '_dest_path', return_value=str(dest)):
                crawler = runpy.run_path(str(script), run_name='__main__')['crawler']
            self.assertEqual(crawler.__module__, '__main__')
            self.assertEqual(dest.read_text(encoding='utf-8'), '__main__\n')

    def test_a_main_with_no_file_keeps_main(self) -> None:
        from pcapkit.vendor.default import Vendor

        module = types.ModuleType('__main__')
        saved = sys.modules['__main__']
        with tempfile.TemporaryDirectory(prefix='pcapkit-vendor-3603-') as tmp:
            dest = pathlib.Path(tmp, 'const.py')
            sys.modules['__main__'] = module
            try:
                with mock.patch.object(Vendor, '_dest_path', return_value=str(dest)):
                    exec(compile(DOUBLE, '<stdin>', 'exec'), vars(module))  # nosec: B102
            finally:
                sys.modules['__main__'] = saved
            self.assertEqual(module.crawler.__module__, '__main__')
            self.assertEqual(dest.read_text(encoding='utf-8'), '__main__\n')


if __name__ == '__main__':
    unittest.main()
