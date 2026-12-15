# -*- coding: utf-8 -*-
"""The sidebar links the GitHub repository, under the version switch.

:file:`docs/source/conf.py` lists :file:`docs/source/_templates/sidebar/repository.html`
after the switch for every host's build and gives it the repository's URL, which the
footer's GitHub mark links too. :class:`TestTheLink` renders the template, where
Jinja2 is installed.

"""

from __future__ import annotations

import html.parser
import unittest
from typing import TYPE_CHECKING

from tests.project.test_pages_versions_3077 import CONF, HOSTS, conf_settings

try:
    import jinja2
except ImportError:  # pragma: no cover - Sphinx's dependency, not the test extra's
    jinja2 = None  # type: ignore[assignment]

if TYPE_CHECKING:
    from typing import Optional

#: Test tier (#1958): reads conf.py and renders a sidebar template.
__tier__ = 'LATEST'

#: The repository the sidebar links.
REPOSITORY = 'https://github.com/JarryShaw/PyPCAPKit'
TEMPLATE = CONF.parent / '_templates' / 'sidebar' / 'repository.html'


class TestTheConf(unittest.TestCase):

    def test_every_build_lists_it_after_the_switch(self) -> None:
        for host, environ, release, *_ in HOSTS:
            sidebar = conf_settings(release, **environ)['html_sidebars']['**']
            with self.subTest(host=host):
                self.assertEqual(sidebar[1:3], ['sidebar/versions.html', 'sidebar/repository.html'])
        self.assertTrue(TEMPLATE.is_file())
        self.assertIn('.sidebar-repository', (CONF.parent / '_static' / 'versions.css').read_text(encoding='utf-8'))

    def test_the_sidebar_and_the_footer_link_one_url(self) -> None:
        for host, environ, release, *_ in HOSTS:
            settings = conf_settings(release, **environ)
            with self.subTest(host=host):
                self.assertEqual(settings['html_context']['docs_repository'], REPOSITORY)
                self.assertEqual([icon['url'] for icon in settings['html_theme_options']['footer_icons']],
                                 [REPOSITORY])


class Links(html.parser.HTMLParser):
    """Each link's URL and text."""

    def __init__(self, text: 'str') -> None:
        super().__init__()
        self.links = []  # type: list[tuple[Optional[str], str]]
        self.href = None  # type: Optional[str]
        self.feed(text)
        self.close()

    def handle_starttag(self, tag: 'str', attrs: 'list[tuple[str, Optional[str]]]') -> None:
        if tag == 'a':
            self.href = dict(attrs).get('href')
            self.links.append((self.href, ''))

    def handle_endtag(self, tag: 'str') -> None:
        if tag == 'a':
            self.href = None

    def handle_data(self, data: 'str') -> None:
        if self.href is not None:
            href, text = self.links[-1]
            self.links[-1] = (href, text + data)


@unittest.skipIf(jinja2 is None, 'Jinja2, which Sphinx installs, is not installed')
class TestTheLink(unittest.TestCase):

    def test_it_opens_the_repository_from_every_page(self) -> None:
        template = jinja2.Environment(autoescape=True).from_string(TEMPLATE.read_text(encoding='utf-8'))
        for host, environ, release, *_ in HOSTS:
            context = conf_settings(release, **environ)['html_context']
            for pagename in ('index', 'pcapkit/foundation/extraction'):
                with self.subTest(host=host, pagename=pagename):
                    self.assertEqual(Links(template.render(pagename=pagename, **context)).links,
                                     [(REPOSITORY, 'GitHub')])


if __name__ == '__main__':
    unittest.main()
