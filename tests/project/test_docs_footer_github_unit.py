# -*- coding: utf-8 -*-
"""The docs footer links the GitHub repository, with furo's GitHub mark.

:file:`docs/source/conf.py` sets furo's ``footer_icons``, read here from its own
statements for each host's build, and keeps the edit button beside it.
:class:`TestTheRender` builds a scratch furo project with those icons, and skips
without Sphinx and furo.

"""

from __future__ import annotations

import html.parser
import importlib.util
import io
import pathlib
import re
import tempfile
import unittest
from typing import TYPE_CHECKING

from tests.project.test_pages_versions_3077 import HOSTS, conf_settings

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): reads conf.py, and builds a scratch furo project.
__tier__ = 'LATEST'

#: The repository the footer links.
REPOSITORY = 'https://github.com/JarryShaw/PyPCAPKit'
HAS_FURO = all(importlib.util.find_spec(name) is not None for name in ('sphinx', 'furo'))
#: An SVG path's outline.
PATH = re.compile(r'<path\b[^>]*\bd="(?P<d>[^"]+)"')


def icons(release: 'str' = '1.8.1', **environ: 'str') -> 'list[dict[str, Any]]':
    return conf_settings(release, **environ)['html_theme_options']['footer_icons']


def furo_github_mark() -> 'str':
    """The outline of the GitHub mark furo's own footer draws on Read the Docs."""
    import furo  # pylint: disable=import-outside-toplevel
    page = (pathlib.Path(furo.__file__).parent / 'theme' / 'furo' / 'page.html').read_text(encoding='utf-8')
    link = page[page.index('aria-label="On GitHub"'):]
    return PATH.search(link)['d']  # type: ignore[index]


class TestTheConf(unittest.TestCase):

    def test_every_build_links_the_repository(self) -> None:
        for host, environ, release, *_ in HOSTS:
            found = icons(release, **environ)
            with self.subTest(host=host):
                self.assertEqual([{key: value for key, value in icon.items() if key != 'html'} for icon in found],
                                 [{'name': 'GitHub', 'url': REPOSITORY, 'class': ''}])
                self.assertRegex(found[0]['html'], r'(?s)^\s*<svg\b[^>]*\bfill="currentColor".*</svg>\s*$')

    def test_the_edit_button_stays(self) -> None:
        options = conf_settings()['html_theme_options']
        self.assertEqual(options['top_of_page_button'], 'edit')
        self.assertEqual((options['source_repository'], options['source_directory']),
                         (f'{REPOSITORY}/', 'docs/source/'))

    @unittest.skipUnless(HAS_FURO, 'furo is not installed')
    def test_the_mark_is_furos(self) -> None:
        self.assertEqual(PATH.findall(icons()[0]['html']), [furo_github_mark()])


class Footer(html.parser.HTMLParser):
    """Each footer icon's link: its ``aria-label``, URL and the tags inside it."""

    def __init__(self, text: 'str') -> None:
        super().__init__()
        self.links = []  # type: list[tuple[Optional[str], Optional[str], list[str]]]
        self.depth = 0
        self.inside = False
        self.feed(text)
        self.close()

    def handle_starttag(self, tag: 'str', attrs: 'list[tuple[str, Optional[str]]]') -> None:
        found = dict(attrs)
        if tag == 'div' and 'icons' in (found.get('class') or '').split():
            self.inside, self.depth = True, 0
        if not self.inside:
            return
        if tag == 'div':
            self.depth += 1
        elif tag == 'a':
            self.links.append((found.get('aria-label'), found.get('href'), []))
        elif self.links:
            self.links[-1][2].append(tag)

    def handle_endtag(self, tag: 'str') -> None:
        if self.inside and tag == 'div':
            self.depth -= 1
            self.inside = self.depth > 0


@unittest.skipUnless(HAS_FURO, 'furo is not installed')
class TestTheRender(unittest.TestCase):

    def test_the_footer_shows_the_mark_linking_the_repository(self) -> None:
        # pylint: disable=import-outside-toplevel
        from sphinx.application import Sphinx
        from sphinx.util.docutils import docutils_namespace
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / 'src'
            src.mkdir()
            (src / 'conf.py').write_text(f"html_theme = 'furo'\nhtml_theme_options = {{'footer_icons': {icons()!r}}}\n",
                                         encoding='utf-8')
            (src / 'index.rst').write_text('Index\n=====\n\nA page.\n', encoding='utf-8')
            warnings = io.StringIO()
            with docutils_namespace():
                app = Sphinx(str(src), str(src), str(root / 'out'), str(root / 'doctrees'), 'html',
                             confoverrides={'project': 'x'}, status=None, warning=warnings, freshenv=True)
                app.build()
            footer = Footer((root / 'out' / 'index.html').read_text(encoding='utf-8'))
        self.assertEqual(warnings.getvalue(), '')
        self.assertEqual(footer.links, [('GitHub', REPOSITORY, ['svg', 'path'])])


if __name__ == '__main__':
    unittest.main()
