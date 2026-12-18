# -*- coding: utf-8 -*-
"""#3892: every version directive names a final or post release.

A ``versionadded``, ``versionchanged``, ``versionremoved`` or ``deprecated`` directive in a
:mod:`pcapkit` module or on a page under :file:`docs/source/` names a release pip installs
without being asked for a pre-release: a final release or a post-release, never an alpha,
beta, release candidate or development release.

"""

from __future__ import annotations

import pathlib
import re
import tempfile
import unittest

from packaging.version import InvalidVersion, Version

#: Test tier (#1958): reads the repository's text.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]
#: Where the directives are written: the package's modules and the documentation's pages.
SOURCES = ((ROOT / 'pcapkit', '*.py'), (ROOT / 'docs' / 'source', '*.rst'))

#: A version directive, capturing its name and the version it names; reST allows any
#: whitespace after the ``..``, and an empty version is captured to be refused.
DIRECTIVE = re.compile(r'^\s*\.\.\s+(?P<name>version(?:added|changed|removed)|deprecated)::[ \t]*(?P<version>\S*)')


def directives(paths: 'list[pathlib.Path]', root: 'pathlib.Path') -> 'list[tuple[str, str]]':
    """Each version directive in ``paths``, as ``path:line: name`` and the version it names."""
    return [(f'{path.relative_to(root).as_posix()}:{number}: {match["name"]}', match['version'])
            for path in paths
            for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), start=1)
            for match in [DIRECTIVE.match(line)] if match is not None]


def is_final_or_post(version: 'str') -> 'bool':
    """Whether ``version`` is a final or post release under :pep:`440`."""
    try:
        return not Version(version).is_prerelease
    except InvalidVersion:
        return False


class DirectiveTests(unittest.TestCase):
    """Every version directive names a final or post release."""

    def test_every_directive_names_a_final_or_post_release(self) -> 'None':
        paths = sorted(path for directory, pattern in SOURCES for path in directory.rglob(pattern))
        found = directives(paths, ROOT)
        self.assertTrue(found, 'no version directive found, so this guards nothing')
        self.assertEqual([f'{where} {version!r}' for where, version in found if not is_final_or_post(version)], [],
                         'pip skips a pre-release unless asked for one, so a directive names a final or post release')

    def test_each_other_version_is_named(self) -> 'None':
        """A pre-release, a development release, a malformed and an empty version are refused; a final and
        a post release pass, after any whitespace reST allows, and another directive is not read."""
        with tempfile.TemporaryDirectory() as scratch:
            root = pathlib.Path(scratch)
            page = root / 'page.rst'
            page.write_text('\n'.join((
                '.. versionadded:: 1.2.0', '   .. versionchanged:: 1.2.0.post3', '..  deprecated:: 1.3.0',
                '.. versionadded:: 1.2.0b1', '.. versionchanged:: 1.3.0rc1', '.. versionremoved:: 1.3.0.dev2',
                '.. versionadded:: next', '.. deprecated::', '.. note:: 1.0.0b1',
            )), encoding='utf-8')
            found = directives([page], root)
            self.assertEqual(len(found), 8)
            self.assertEqual([(where, version) for where, version in found if not is_final_or_post(version)], [
                ('page.rst:4: versionadded', '1.2.0b1'), ('page.rst:5: versionchanged', '1.3.0rc1'),
                ('page.rst:6: versionremoved', '1.3.0.dev2'), ('page.rst:7: versionadded', 'next'),
                ('page.rst:8: deprecated', ''),
            ])


if __name__ == '__main__':
    unittest.main()
