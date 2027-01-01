# -*- coding: utf-8 -*-
""":mod:`pcapkit.__main__`, against stand-ins for everything it imports.

The command line tool is tested without the library behind it: :mod:`pcapkit`,
:mod:`pcapkit.foundation.extraction`, :mod:`pcapkit.interface`, the
:mod:`pcapkit.utilities` modules it imports and :mod:`emoji` are all replaced with
stand-ins, so what is under test is the argument wiring and nothing else. The
real thing runs in :mod:`tests.integration.test_cli_subprocess`.

:data:`sys.modules` is process-global, so binding a stand-in over a real module
name is a write that outlives the test unless something undoes it -- and these
stand-ins are *emptier* than what they replace, which is the quiet kind. Issue
#688 is this file binding module names there -- the stand-ins above, the bare
``pcapkit.foundation`` parent they hang from, and ``pcapkit.__main__`` itself
-- and putting none of them back. Paired with :mod:`tests.project.test_public_api`,
that gave a run of ``ImportError: cannot import name 'show_flag_values' from
'pcapkit.utilities.compat'`` errors and one for ``SeekError``, because the real
library's next import found the ``pcapkit.utilities.compat`` stand-in this file then
bound, carrying exactly one name. :mod:`pcapkit.__main__` no longer imports compat
(#4254), so that stand-in is gone; the others remain.

That is the same defect as issues #660 and #674, and it is fixed the same way:
:func:`tests._support.isolate_modules` in ``setUp``, which purges the region on
the way in and restores it exactly on the way out. A purge loop of this file's
own would not do: it protects this file from whatever ran before it and promises
nothing to whatever runs after -- see
:func:`tests._support.purge_modules` for why restoration is owed by the code that
binds.

:func:`tests.conftest.restore_module_table` masks the symptom under
:program:`pytest`: it surfaces only under ``--noconftest``, under the stdlib
:mod:`unittest` runner, or on any route that does not load that conftest.
:meth:`CLIMainTests.assert_module_table_restored` is checked in a cleanup
registered *before* the isolation, so it runs after the restore and is not
masked by that fixture -- a regression here fails under a plain
:program:`pytest` run rather than waiting for someone to try another runner.

"""
from __future__ import annotations

import ast
import importlib.util
import io
import pathlib
import re
import sys
import types
import unittest
from unittest import mock

from tests._support import ISOLATED_PREFIXES, isolate_modules, snapshot_modules

#: Test tier (#1958): the representative smoke slice for its package's main parse and
#: build paths.
__tier__ = 'ALL'

ROOT = pathlib.Path(__file__).resolve().parents[2]

#: The :data:`sys.modules` region this file stands things in for, and therefore
#: the region it has to put back.
#:
#: Wider than :data:`tests._support.ISOLATED_PREFIXES` by ``'emoji'``, which is
#: the one stand-in here that is not part of :mod:`pcapkit`.
#: :func:`tests.conftest.restore_module_table` covers only the default prefixes,
#: so a faked ``emoji`` left unrestored is *unmasked* as well: it survives even
#: a normal :program:`pytest` run, leaving whatever imports :mod:`emoji` next
#: with a :class:`~types.SimpleNamespace` carrying nothing but ``emojize`` --
#: or, from the last test here, a class whose ``emojize`` raises
#: :exc:`UnicodeEncodeError`.
ISOLATED = ISOLATED_PREFIXES + ('emoji',)

#: How many module names :func:`summarise_names` spells out before it starts
#: counting instead. Bounded because the interesting list is long: on a warm
#: module table the :mod:`pcapkit` region holds every library module already
#: imported, so an unbounded report of what a leak did to it is twelve kilobytes
#: of failure message that nobody reads -- measured, at 12089 characters.
NAMES_IN_FAILURE_MESSAGE = 8


def summarise_names(label: str, names: 'list[str]') -> str:
    """``label``, how many of ``names`` there are, and the first few of them.

    Args:
        label: What went wrong with these names -- ``'added'`` and its siblings.
        names: The names, already sorted.

    Returns:
        A one-line summary, or the empty string when ``names`` is empty, so that
        the caller can drop the directions that are fine.

    """
    if not names:
        return ''
    shown = ', '.join(names[:NAMES_IN_FAILURE_MESSAGE])
    extra = len(names) - NAMES_IN_FAILURE_MESSAGE
    return f'{label} {len(names)} ({shown}{f", +{extra} more" if extra > 0 else ""})'


class CLIMainTests(unittest.TestCase):
    def setUp(self) -> None:
        # Registered *before* ``isolate_modules`` and deliberately so: cleanups
        # run last-in-first-out, so this one runs after the restore that
        # ``isolate_modules`` registers and can check that the restore actually
        # happened. Registered the other way round it would run first, see the
        # stand-ins still bound, and fail every test.
        self.addCleanup(self.assert_module_table_restored, snapshot_modules(ISOLATED))

        # ``isolate_modules`` rather than a purge loop of this file's own: the
        # stand-ins below are bound over real module names, and purging protects
        # only this test while restoring is what the *next* one needs (#688).
        isolate_modules(self, ISOLATED)

    def assert_module_table_restored(self, before: 'dict[str, types.ModuleType]') -> None:
        """The :data:`ISOLATED` region of :data:`sys.modules` is as it was found.

        The regression assertion for issue #688, and exact in every
        direction a restore can be wrong: a name this test added, a name it
        dropped, and a name it rebound to something else. Absence matters as much
        as presence -- ``pcapkit.utilities.exceptions`` did not exist before a test
        here ran on a cold table, so it must not exist after one either, and a
        check written as a :meth:`dict.update` of the snapshot would have missed
        exactly that.

        Args:
            before: The snapshot taken in ``setUp``, before anything was purged
                or bound.

        """
        after = snapshot_modules(ISOLATED)
        problems = [summary for summary in (
            summarise_names('added', sorted(set(after) - set(before))),
            summarise_names('removed', sorted(set(before) - set(after))),
            summarise_names('rebound', sorted(name for name in set(before) & set(after)
                                              if after[name] is not before[name])),
        ) if summary]

        self.assertEqual(
            problems, [],
            f'this test left the {ISOLATED} region of sys.modules different from how it '
            f'found it -- {"; ".join(problems)}. The stand-ins bound here are emptier '
            f'than the modules they replace, so whatever imports the real library next '
            f'gets a package with almost no attributes rather than an error naming this '
            f'file. See issue #688.')

    def _load_cli_module(self, *, emoji_module=Ellipsis):
        # No purge here: ``setUp``'s ``isolate_modules`` has already emptied the
        # region, and it is the half that also puts it back afterwards.
        pcapkit_pkg = types.ModuleType('pcapkit')
        pcapkit_pkg.__version__ = '9.9.9'
        pcapkit_pkg.__path__ = [str(ROOT / 'pcapkit')]
        sys.modules['pcapkit'] = pcapkit_pkg

        foundation_pkg = types.ModuleType('pcapkit.foundation')
        foundation_pkg.__path__ = []
        sys.modules['pcapkit.foundation'] = foundation_pkg

        extraction_module = types.ModuleType('pcapkit.foundation.extraction')

        class Options:
            def __init__(self, **kwargs):
                self.__dict__.update(kwargs)

        class Extractor:
            PCAP_EXT = ['.pcap', '.cap', '.pcapng']
            created = []

            def __init__(self, fin, **kwargs):
                # the ``dump`` and ``stream`` settings are read back by field name
                self.kwargs = dict(kwargs, fin=fin)
                for options in (kwargs.get('dump'), kwargs.get('stream')):
                    if options is not None:
                        self.kwargs.update(vars(options))
                self.input = fin
                self.output = self.kwargs['fout']
                type(self).created.append(self)

            def __iter__(self):
                return iter([1, 2])

        extraction_module.Extractor = Extractor
        extraction_module._layer_names = lambda: ('link', 'internet', 'transport', 'application')
        sys.modules['pcapkit.foundation.extraction'] = extraction_module

        options_module = types.ModuleType('pcapkit.foundation.options')
        options_module.DumpOptions = type('DumpOptions', (Options,), {})
        options_module.StreamOptions = type('StreamOptions', (Options,), {})
        sys.modules['pcapkit.foundation.options'] = options_module

        interface_module = types.ModuleType('pcapkit.interface')
        interface_module.JSON = 'JSON'
        interface_module.PLIST = 'PLIST'
        interface_module.TREE = 'TREE'
        sys.modules['pcapkit.interface'] = interface_module

        exceptions_module = types.ModuleType('pcapkit.utilities.exceptions')
        exceptions_module.stacklevel = lambda: 1
        sys.modules['pcapkit.utilities.exceptions'] = exceptions_module

        warnings_module = types.ModuleType('pcapkit.utilities.warnings')
        warnings_module.EmojiWarning = type('EmojiWarning', (Warning,), {})
        warnings_module.warn = mock.Mock()
        sys.modules['pcapkit.utilities.warnings'] = warnings_module

        if emoji_module is not Ellipsis:
            if emoji_module is None:
                # A no-op since the isolation covers ``'emoji'`` -- the name is
                # already gone. Kept as the explicit spelling of "leave nothing
                # bound", so the caller reads the same either way.
                sys.modules.pop('emoji', None)
            else:
                sys.modules['emoji'] = emoji_module

        spec = importlib.util.spec_from_file_location('pcapkit.__main__', ROOT / 'pcapkit' / '__main__.py')
        module = importlib.util.module_from_spec(spec)
        assert spec is not None and spec.loader is not None
        sys.modules['pcapkit.__main__'] = module
        spec.loader.exec_module(module)
        return module, extraction_module.Extractor, warnings_module.warn

    def test_get_parser_parses_expected_arguments(self) -> None:
        emoji = types.SimpleNamespace(emojize=lambda text: text)
        module, _, _ = self._load_cli_module(emoji_module=emoji)

        parser = module.get_parser()
        args = parser.parse_args(['input.pcap', '-o', 'out.json', '-j', '-F'])

        self.assertEqual(args.fin, 'input.pcap')
        self.assertEqual(args.fout, 'out.json')
        self.assertTrue(args.json)
        self.assertTrue(args.files)

    def test_output_help_describes_the_output_file(self) -> None:
        """``-o``'s help names the output report, not the input capture.

        Issue #1796: the help was copied from the positional ``input-file-name``
        and read "The name of input pcap file", so ``--help`` said ``-o`` named
        the file being *read*. It also said the extension is always appended,
        but :func:`~pcapkit.__main__.main` forwards ``-a``/``--auto-extension``
        as ``DumpOptions(extension=...)``, which is off by default.

        """
        emoji = types.SimpleNamespace(emojize=lambda text: text)
        module, _, _ = self._load_cli_module(emoji_module=emoji)

        parser = module.get_parser()
        action = next(action for action in parser._actions  # pylint: disable=protected-access
                      if action.dest == 'fout')
        self.assertEqual(action.option_strings, ['-o', '--output'])

        text = action.help.lower()
        self.assertIn('output', text)
        self.assertNotIn('input', text)
        # ``main`` substitutes "out" for an omitted ``fout``.
        self.assertIn('"out"', text)
        # The extension depends on ``-a``, and ``-F`` makes ``fout`` a directory.
        self.assertIn('--auto-extension', text)
        self.assertIn('--files', text)

    def test_input_help_ties_the_pcap_extension_to_auto_extension(self) -> None:
        """``input-file-name``'s help appends ``.pcap`` only under ``-a``.

        Issue #1796: the help said ".pcap" is always appended when omitted, but
        :func:`~pcapkit.__main__.main` appends it only under ``-a``, and then
        unless the name already ends in one of ``Extractor.PCAP_EXT``. Without
        ``-a``, ``pcapkit-cli in`` fails with ``FileNotFound`` for ``in``.

        """
        emoji = types.SimpleNamespace(emojize=lambda text: text)
        module, _, _ = self._load_cli_module(emoji_module=emoji)

        parser = module.get_parser()
        action = next(action for action in parser._actions  # pylint: disable=protected-access
                      if action.dest == 'fin')

        text = action.help.lower()
        self.assertIn('--auto-extension', text)
        self.assertNotIn('automatically appended', text)
        # ``Extractor.PCAP_EXT``: a name already ending in one is left alone.
        self.assertIn('".cap"', text)
        self.assertIn('".pcapng"', text)

    def test_auto_extension_help_covers_input_and_output(self) -> None:
        """``-a``'s help names the input extension as well as the output one.

        Issue #1796: the help mentioned only the output file, but ``-a`` names
        the input too, as :func:`~pcapkit.__main__.main` appends ``.pcap`` to it,
        and :meth:`~pcapkit.foundation.extraction.Extractor.make_name` does not
        apply it to ``fout`` under ``-F``, where it is a directory.

        """
        emoji = types.SimpleNamespace(emojize=lambda text: text)
        module, _, _ = self._load_cli_module(emoji_module=emoji)

        parser = module.get_parser()
        action = next(action for action in parser._actions  # pylint: disable=protected-access
                      if action.dest == 'auto_extension')

        text = action.help.lower()
        self.assertIn('input', text)
        self.assertIn('".pcap"', text)
        self.assertIn('--files', text)

    @staticmethod
    def _named_options(pattern: str, text: str) -> 'set[str]':
        """The backquoted options in the clause of ``text`` that ``pattern`` finds.

        Args:
            pattern: A regular expression whose first group is the clause.
            text: A help string.

        Returns:
            The options named in the clause, such as ``'--json'``, or an empty
            set when ``text`` has no such clause.

        """
        match = re.search(pattern, text)
        return set(re.findall(r'`(--[a-z-]+)`', match.group(1))) if match else set()

    def _forwarded_format(self, module, extractor_cls, *argv: str):
        """The ``format=`` that :func:`main` hands ``Extractor`` for ``argv``."""
        with mock.patch.object(sys, 'argv', ['pcapkit-cli', 'capture.pcap', *argv]):
            self.assertEqual(module.main(), 0)
        return extractor_cls.created[-1].kwargs['format']

    def test_format_switch_help_names_what_overrides_it(self) -> None:
        """``-j``, ``-p`` and ``-t`` each name exactly the options that beat them.

        Issue #1796: each of them said "This option overrides all other
        options", which cannot hold for all of them at once, and holds for none:
        :func:`~pcapkit.__main__.main` tests ``--format`` first, then
        ``--json``, then ``--plist``, then ``--tree``. So each help's "Ignored
        if ... is given" clause is checked against what ``main`` forwards when
        the switch is given together with each other format option.

        """
        emoji = types.SimpleNamespace(emojize=lambda text: text)
        module, extractor_cls, _ = self._load_cli_module(emoji_module=emoji)

        parser = module.get_parser()
        helps = {action.dest: action.help for action in parser._actions}  # pylint: disable=protected-access
        # ``pcap`` is no stand-in constant, so a ``--format`` win is visible.
        options = {'--format': ('--format', 'pcap'), '--json': ('--json',),
                   '--plist': ('--plist',), '--tree': ('--tree',)}

        for switch in ('--json', '--plist', '--tree'):
            with self.subTest(switch=switch):
                text = helps[switch[2:]]
                alone = self._forwarded_format(module, extractor_cls, switch)
                winners = {other for other, argv in options.items() if other != switch
                           and self._forwarded_format(module, extractor_cls, switch, *argv) != alone}
                self.assertNotIn('overrides all other options', text)
                self.assertEqual(self._named_options(r'Ignored if (.+?) (?:is|are) given', text),
                                 winners)

    def test_format_help_names_the_switches_it_overrides(self) -> None:
        """``-f``'s help lists the real formats and the switches it beats.

        Issue #1796: it said "Available are all formats supported by
        dictdumper", but the formats are the keys of ``Extractor.__output__``,
        which include ``pcap``, a :mod:`pcapkit.dumpkit` writer, and it said
        nothing of ``-j``/``-p``/``-t``, which :func:`~pcapkit.__main__.main`
        consults only when ``--format`` is not given. With no format option at
        all ``main`` forwards ``tree``.

        """
        emoji = types.SimpleNamespace(emojize=lambda text: text)
        module, extractor_cls, _ = self._load_cli_module(emoji_module=emoji)

        parser = module.get_parser()
        text = next(action.help for action in parser._actions  # pylint: disable=protected-access
                    if action.dest == 'format')
        beaten = {switch for switch in ('--json', '--plist', '--tree')
                  if self._forwarded_format(module, extractor_cls, '--format', 'pcap', switch) == 'pcap'}

        self.assertNotIn('dictdumper', text)
        self.assertIn('"pcap"', text)
        self.assertIn('no format option, "tree" is used', text)
        self.assertEqual(self._named_options(r'precedence over (.+?)\.', text), beaten)

    def test_format_help_names_every_format(self) -> None:
        """``-f``'s help names each ``DumpFormat`` member, the ``jsonl``, ``toml`` and ``yaml`` of #4472 among them.

        The members are read from :file:`pcapkit/dumpkit/common.py`, since the
        stand-ins leave the real :mod:`pcapkit.dumpkit` unimported.

        """
        emoji = types.SimpleNamespace(emojize=lambda text: text)
        module, _, _ = self._load_cli_module(emoji_module=emoji)
        text = next(action.help for action in module.get_parser()._actions  # pylint: disable=protected-access
                    if action.dest == 'format')

        tree = ast.parse((ROOT / 'pcapkit' / 'dumpkit' / 'common.py').read_text(encoding='utf-8'))
        body = next(node.body for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'DumpFormat')
        formats = [node.value.value for node in body
                   if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant)]
        self.assertLessEqual({'jsonl', 'toml', 'yaml'}, set(formats))
        for name in formats:
            with self.subTest(format=name):
                self.assertIn(f'"{name}"', text)

    def test_help_strings_have_no_known_slips(self) -> None:
        """No help string keeps a slip the rendered-docs proofread found.

        Issue #1796, from the #1103 proofread: "a extraction", "if ... omits"
        for "is omitted", "Indicate if store buffer", and the unbalanced
        quotes of ``stdin'``.

        """
        emoji = types.SimpleNamespace(emojize=lambda text: text)
        module, _, _ = self._load_cli_module(emoji_module=emoji)

        parser = module.get_parser()
        slips = ('a extraction', 'omits', 'Indicate if', "`stdin'")
        found = [(action.dest, slip) for action in parser._actions  # pylint: disable=protected-access
                 for slip in slips if slip in (action.help or '')]
        self.assertEqual(found, [])

    def test_layer_and_protocol_reach_the_extractor(self) -> None:
        """``-L``/``-P`` are forwarded under the names ``Extractor`` reads.

        The CLI half of GH-356. The defect there is the core dropping the
        limits, not the forwarding, so this pins the contract the forwarding
        rests on: ``Extractor`` takes ``layer=`` and ``protocol=``, and the CLI
        must not invent its own spelling for either.

        """
        emoji = types.SimpleNamespace(emojize=lambda text: text)
        module, extractor_cls, _ = self._load_cli_module(emoji_module=emoji)

        with mock.patch.object(sys, 'argv', ['pcapkit-cli', 'capture.pcap',
                                            '-L', 'internet', '-P', 'TCP']):
            self.assertEqual(module.main(), 0)

        created = extractor_cls.created[-1]
        self.assertEqual(created.kwargs['layer'], 'internet')
        self.assertEqual(created.kwargs['protocol'], 'TCP')

    def test_layer_defaults_to_none_and_is_case_insensitive(self) -> None:
        """An omitted ``-L``/``-P`` forwards :data:`None`, not a sentinel string.

        ``Extractor.__init__`` substitutes its own ``'none'``/``'null'`` for an
        omitted value, so the CLI has nothing to substitute. Forwarding the
        strings ``'None'`` and ``'null'`` instead works only because
        ``Extractor`` happens to lowercase the former into the sentinel it
        wants.

        """
        emoji = types.SimpleNamespace(emojize=lambda text: text)
        module, _, _ = self._load_cli_module(emoji_module=emoji)

        parser = module.get_parser()

        bare = parser.parse_args(['input.pcap'])
        self.assertIsNone(bare.layer)
        self.assertIsNone(bare.protocol)

        # ``-L Internet`` still works: the value is lowercased before it is
        # matched against the layer names.
        self.assertEqual(parser.parse_args(['input.pcap', '-L', 'Internet']).layer, 'internet')
        self.assertEqual(parser.parse_args(['input.pcap', '--layer', 'LINK']).layer, 'link')

    def test_layer_rejects_a_name_that_is_not_a_layer(self) -> None:
        """A misspelled ``-L`` fails loudly rather than being ignored.

        The layer names are a closed set and nothing downstream validates them:
        an unknown name simply never matches a protocol's ``__layer__``, so the
        parse runs to the top of the stack and the user is given a full report
        they did not ask for -- silently, which is the failure GH-356 was about.

        """
        emoji = types.SimpleNamespace(emojize=lambda text: text)
        module, _, _ = self._load_cli_module(emoji_module=emoji)

        parser = module.get_parser()

        with mock.patch('sys.stderr', io.StringIO()):
            with self.assertRaises(SystemExit):
                parser.parse_args(['input.pcap', '-L', 'nonsense'])

    def test_main_uses_json_format_and_stdin_when_requested(self) -> None:
        emoji = types.SimpleNamespace(emojize=lambda text: text)
        module, extractor_cls, _ = self._load_cli_module(emoji_module=emoji)

        fake_stdin = types.SimpleNamespace(buffer=io.BytesIO(b'data'))
        with mock.patch.object(sys, 'argv', ['pcapkit-cli', '-', '--json', '--buffer-save']), \
             mock.patch.object(sys, 'stdin', fake_stdin):
            result = module.main()

        self.assertEqual(result, 0)
        created = extractor_cls.created[-1]
        self.assertIs(created.kwargs['fin'], fake_stdin.buffer)
        self.assertEqual(created.kwargs['format'], 'JSON')
        self.assertTrue(created.kwargs['no_eof'])
        self.assertTrue(created.kwargs['buffer_save'])

    def test_main_verbose_mode_prints_fallback_when_emojize_fails(self) -> None:
        class BrokenEmoji:
            @staticmethod
            def emojize(text):
                raise UnicodeEncodeError('utf-8', 'x', 0, 1, 'boom')

        module, extractor_cls, _ = self._load_cli_module(emoji_module=BrokenEmoji())

        fake_stdout = io.StringIO()
        with mock.patch.object(sys, 'argv', ['pcapkit-cli', 'capture.pcap', '--tree', '--verbose']), \
             mock.patch('sys.stdout', fake_stdout):
            result = module.main()

        self.assertEqual(result, 0)
        created = extractor_cls.created[-1]
        self.assertEqual(created.kwargs['format'], 'TREE')
        output = fake_stdout.getvalue()
        self.assertIn("[*] Loading file 'capture.pcap'", output)
        self.assertIn("[*] Report file stored in 'out'", output)

    def test_auto_extension_appends_pcap_to_the_input_name(self) -> None:
        """``-a`` names the input as before, since ``Extractor`` opens ``fin`` as named.

        Issue #2836 stopped ``Extractor`` appending ``.pcap`` to ``fin``, so
        :func:`~pcapkit.__main__.main` appends it, under ``-a`` alone and unless
        the name already ends in one of ``Extractor.PCAP_EXT``.

        """
        emoji = types.SimpleNamespace(emojize=lambda text: text)
        module, extractor_cls, _ = self._load_cli_module(emoji_module=emoji)

        for argv, fin in ((['capture', '-a'], 'capture.pcap'), (['capture.cap', '-a'], 'capture.cap'),
                          (['capture.pcapng', '-a'], 'capture.pcapng'), (['capture'], 'capture')):
            with self.subTest(argv=argv), mock.patch.object(sys, 'argv', ['pcapkit-cli', *argv]):
                self.assertEqual(module.main(), 0)
                created = extractor_cls.created[-1]
                self.assertEqual(created.kwargs['fin'], fin)
                self.assertEqual(created.kwargs['extension'], '-a' in argv)
                self.assertEqual((created.kwargs['fout'], created.kwargs['format']), ('out', 'TREE'))


if __name__ == '__main__':
    unittest.main()
