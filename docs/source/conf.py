# Configuration file for the Sphinx documentation builder.
#
# This file only contains a selection of the most common options. For a full
# list see the documentation:
# https://www.sphinx-doc.org/en/master/usage/configuration.html

import builtins
import datetime
import enum
import faulthandler
import functools
import gc
import importlib
import inspect
import logging
import os
import pathlib
import pkgutil
import posixpath
import re
import runpy
import sys
import typing
from typing import TYPE_CHECKING

# Read the Docs saves a command's output only when the command exits, so a build it
# kills at its time limit logs nothing of Sphinx, not even ``Running Sphinx`` (#3388).
# There, a build still running after ``BUILD_WATCHDOG`` seconds prints every thread's
# stack and exits, so its log ends where it stalled; armed ahead of the other imports,
# it covers them too. The bound clears a slow build yet fires before Read the Docs
# stops one at 900 s: measured there, Sphinx started under 90 s into a build, and
# ran 328-694 s in 89 builds and past 720 s in 5 more.
BUILD_WATCHDOG = 780
if os.environ.get('READTHEDOCS'):
    faulthandler.dump_traceback_later(BUILD_WATCHDOG, exit=True)

from docutils import nodes
from docutils.parsers.rst import directives
from docutils.parsers.rst.directives.tables import ListTable
from docutils.statemachine import StringList
from sphinx import addnodes
from sphinx.domains.python import PythonDomain
from sphinx.errors import ConfigError, NoUri, SphinxError
from sphinx.ext.autodoc.preserve_defaults import DefaultValue, update_default_value
from sphinx.ext.napoleon.docstring import GoogleDocstring
from sphinx.locale import _ as translate
from sphinx.transforms.post_transforms import SphinxPostTransform
from sphinx.util import logging as sphinx_logging
from sphinx.util.docutils import ReferenceRole, SphinxDirective
from sphinx.util.inspect import safe_getattr, stringify_signature
from sphinx.util.nodes import nested_parse_with_titles

# NB: private modules of ``sphinx-autodoc-typehints``, used deliberately -- see
# ``bind_type_checking_names``, ``restore_class_signature`` and
# ``read_constructor_types_from_init`` below for what they buy and why
# reimplementing them here would be worse. This file is written against the
# release that ``docs/requirements.txt`` pins, which the ``docs`` extra in
# ``pyproject.toml`` pins too, and
# ``tests/project/test_docs_typehints_pin_1856_unit.py`` keeps the pins equal, so
# there is no other release to branch for. A bump that moves these modules fails
# this import loudly at build time, which is the outcome to want: the alternative
# is a build that silently goes back to emitting unresolvable annotations.
from sphinx_autodoc_typehints._docstring import handler as typehints_docstring_handler
from sphinx_autodoc_typehints._documented import hints as typehints_hints
from sphinx_autodoc_typehints._objects import constructor_name as typehints_constructor_name
from sphinx_autodoc_typehints._resolve import guarded_names, resolve_type_guarded_imports
from sphinx_autodoc_typehints._signature.handler import process_signature as typehints_process_signature

# NB: this must precede ``import pcapkit``. ``pcapkit.utilities.logging`` reads
# ``PCAPKIT_SPHINX`` at *import* time to compute ``SPHINX_TYPE_CHECKING``, and
# importing ``pcapkit`` already pulls in the schema modules -- so setting it any
# later leaves every ``if SPHINX_TYPE_CHECKING:`` TypedDict undefined and autodoc
# cannot document them.
os.environ['PCAPKIT_SPHINX'] = '1'

import pcapkit
from pcapkit.corekit.infoclass import Info
from pcapkit.corekit.sentinels import NO_VALUE
from pcapkit.protocols.schema import Schema

if TYPE_CHECKING:
    from types import FunctionType, ModuleType
    from typing import Any, Callable, Dict, List, Optional, Set, Tuple
    from docutils.nodes import document
    from sphinx.application import Sphinx
    from sphinx.config import Config
    from sphinx.environment import BuildEnvironment

logger = logging.getLogger('pcapkit-sphinx')
logger.setLevel(logging.INFO)

# -- Path setup --------------------------------------------------------------

# If extensions (or modules to document with autodoc) are in another directory,
# add these directories to sys.path here. If the directory is relative to the
# documentation root, use os.path.abspath to make it absolute, like shown here.
#
# import os
# import sys
# sys.path.insert(0, os.path.abspath('.'))


# -- Project information -----------------------------------------------------

project = 'PyPCAPKit'
copyright = f'2017-{datetime.date.today().year}, Jarry Shaw'  # pylint: disable=redefined-builtin
author = 'Jarry Shaw'

# The full version, including alpha/beta/rc tags
release = pcapkit.__version__


# -- General configuration ---------------------------------------------------

# Add any Sphinx extension module names here, as strings. They can be
# extensions coming with Sphinx (named 'sphinx.ext.*') or your custom
# ones.
extensions = [
    'sphinx.ext.viewcode',
    'sphinx.ext.intersphinx',
    # NB: ``sphinx.ext.autodoc.typehints`` is *not* listed here. It is an
    # internal submodule of ``sphinx.ext.autodoc`` rather than an extension in
    # its own right -- it exposes no ``setup()``, so loading it explicitly only
    # earns a warning. The typehint rendering comes from the third-party
    # ``sphinx_autodoc_typehints`` below.
    'sphinx.ext.autodoc',
    'sphinx.ext.extlinks',
    'sphinx.ext.napoleon',
    'sphinx.ext.todo',

    'sphinx_autodoc_typehints',

    "sphinxext.opengraph",

    'sphinx_copybutton',

    'sphinxcontrib.mermaid',
]

# Opt-in roles for the tracker references that the prose cites constantly. A bare
# ``#NNN`` renders as literal text -- nothing in Sphinx resolves it -- so a
# citation written that way in a docstring or an ``.rst`` page is unclickable in
# the built docs.
#
# These are deliberately opt-in per site rather than an automatic ``#NNN`` rule,
# because no digit-keyed pattern can tell a citation from a packet-diagram label:
# ``#\d{3}`` misses every two- and four-digit number, while ``#\d+`` catches the
# one-digit RFC diagram labels in ``pcapkit/protocols/internet/hip/protocol.py``,
# ``pcapkit/protocols/transport/sctp/protocol.py`` and
# ``pcapkit/protocols/internet/hip/schema.py`` -- ``DH GROUP ID #1``,
# ``Gap Ack Block #1`` and the like -- which are not references to anything. A role
# nobody writes cannot corrupt them.
#
# The caption is ``#%s`` for both ``:issue:`` and ``:pr:`` so that converting a bare
# citation or an explicit link changes the markup and not the rendered text. A
# citation written as an inline literal is the one exception: converting it turns
# monospace into a link in body font. The two roles exist separately because the
# issue-versus-pull-request distinction is itself a documented convention (see
# ``contributing/conventions/documentation.rst``), and a single role would flatten it
# in the source even though GitHub redirects between ``/issues/NNN`` and ``/pull/NNN``
# either way.
#
# ``:discussion:`` is needed because some cited numbers are GitHub
# Discussions rather than issues -- the issues API returns 404 for them, so
# ``:issue:`` would link to a page that does not exist.
#
# ``:wikipedia:`` and ``:iana:`` are defined ahead of their first use, deliberately.
# ``extlinks`` does not check the template at setup time, and the ``ExternalLinksChecker``
# post-transform that does read every entry, cited or not, returns early while
# ``extlinks_detect_hardcoded_links`` stays at its default ``False``. So in this
# configuration an uncited role does not change the build; that is not a general law.
# Their argument is a slug or a path rather than a number, hence the ``%s`` caption,
# and the ``:iana:`` argument is the path after ``/assignments/``. Prose should give an
# explicit title, ``:iana:`ARP parameters <arp-parameters/arp-parameters.xhtml>```,
# since the bare caption renders the raw slug or path as the visible text.
extlinks = {
    'issue': ('https://github.com/JarryShaw/PyPCAPKit/issues/%s', '#%s'),
    'pr': ('https://github.com/JarryShaw/PyPCAPKit/pull/%s', '#%s'),
    'discussion': ('https://github.com/JarryShaw/PyPCAPKit/discussions/%s', '#%s'),
    'wikipedia': ('https://en.wikipedia.org/wiki/%s', '%s'),
    'iana': ('https://www.iana.org/assignments/%s', '%s'),
}

#: The IEEE SA page of each standard the ``:ieee:`` role links, keyed by designation:
#: the number, amendment letters included, and the edition's year (:issue:`3168`). A
#: URL carries a product id of its own, so no ``extlinks`` template can build it. Each
#: was opened and found to be that edition's page, since the site serves a page by the
#: id alone, whatever designation the path spells, and a wrong id opens another
#: standard. Unlike an ``extlinks`` template, the table is checked as the build starts,
#: by :func:`check_ieee_standards`, and :class:`IEEEStandard` stops the build on a
#: designation it lacks.
IEEE_STANDARDS = {
    '802.1D-2004': 'https://standards.ieee.org/ieee/802.1D/3387/',
    '802.1Q-2011': 'https://standards.ieee.org/ieee/802.1Q/4410/',
    '802.1Q-2014': 'https://standards.ieee.org/ieee/802.1Q/5801/',
    '802.1Q-2018': 'https://standards.ieee.org/ieee/802.1Q/6844/',
    '802.1Q-2022': 'https://standards.ieee.org/ieee/802.1Q/10323/',
    '802.1X-2020': 'https://standards.ieee.org/ieee/802.1X/7345/',
    '802.3-2022': 'https://standards.ieee.org/ieee/802.3/10422/',
    '802.11-2020': 'https://standards.ieee.org/ieee/802.11/7028/',
    '802.11ax-2021': 'https://standards.ieee.org/ieee/802.11ax/7180/',
    '802.11n-2009': 'https://standards.ieee.org/ieee/802.11n/3952/',
}

#: A designation as :data:`IEEE_STANDARDS` keys one: the number, then the year.
IEEE_DESIGNATION = re.compile(r'(?P<number>\d+(?:\.\d+)*[A-Za-z]*)-(?P<year>\d{4})')

intersphinx_mapping = {
    'python': ('https://docs.python.org/3', None),
    # ``latest`` is DictDumper 1.0, which drops the 0.8 modules ``dictdumper<1`` installs (#3698).
    'dictdumper': ('https://dictdumper.jarryshaw.me/en/v0.8.5/', None),
    'chardet': ('https://chardet.readthedocs.io/en/latest/', None),
    'dpkt': ('https://dpkt.readthedocs.io/en/latest/', None),
    'scapy': ('https://scapy.readthedocs.io/en/latest/', None),
    'cryptography': ('https://cryptography.io/en/latest/', None),
    'requests': ('https://requests.readthedocs.io/en/latest/', None),
    'bs4': ('https://www.crummy.com/software/BeautifulSoup/bs4/doc/', None),
}

# NOTE: Deliberately *not* in the mapping above, having been checked rather than
# assumed. Every entry costs an inventory fetch on each build and warns for the
# whole build when it cannot be resolved, so an entry that resolves nothing is
# worse than no entry at all.
#
#   * ``pypcapfile`` publishes no documentation site -- its ``objects.inv`` 404s.
#   * ``pyshark``, ``pypcap``, ``aenum`` and ``emoji`` do serve a real
#     ``objects.inv``, but each contains only ``std:doc``/``std:label`` entries
#     and *zero* ``py:`` objects (5-8 objects apiece), so no ``:mod:``,
#     ``:class:`` or ``:func:`` cross-reference into them could ever resolve.
#
# Those packages are therefore linked to their project pages instead, through
# :data:`rst_epilog` below (#1936).

# Bounds the connect and each read of every inventory fetch, in seconds (#3388).
# Sphinx's default is no timeout, so a host that accepts and never answers stalls
# the build until the platform kills it. A timed-out inventory is a warning, which
# the builds do not fail on, and the references into it render unlinked. 30 is
# Sphinx's own ``linkcheck_timeout`` default; the inventories answer in well under
# a second.
intersphinx_timeout = 30

#: The label on the note in :file:`docs/source/pcapkit/foundation/engines/3rdparty.rst` that
#: says which distribution installs the ``pcap`` module, which ``|pcap|_`` links
#: to (:issue:`1948`).
PCAP_MODULE_LABEL = 'pcap-module'

#: Every third-party project page the docs link to, defined once for all pages.
#: Sphinx appends this to every source file, and so to every page autodoc
#: assembles from docstrings, so a page or a docstring must not define these
#: names again: a second substitution definition of one name is an error, and a
#: second target of one name warns as soon as the two disagree on the URL.
#:
#: ``|pkg|_`` renders the import name as a literal linked to the project, for a
#: package or module of a package with no ``py:`` objects to cross-reference,
#: and `Name`_ links the project by its own name. Target names are
#: case-insensitive, so `PyShark`_ and ``|pyshark|_`` share one target. A name
#: below a package, such as ``dpkt.dpkt.Packet.data``, stays a plain literal,
#: since it would link to the same project page.
#:
#: ``|pcap|_`` links inside these docs instead. `PyPCAP`_ and `pcap-ct`_ both
#: install that module, so no one project page is the right target for it, and
#: it links to the note labelled :data:`PCAP_MODULE_LABEL`, which says which
#: distribution is which. Its target is that label's anchor, right on the note's
#: own page; :func:`link_pcap_module` points it at the note's page from every
#: other one.
rst_epilog = """
.. |aenum| replace:: ``aenum``
.. _aenum: https://github.com/ethanfurman/aenum
.. |chardet| replace:: ``chardet``
.. _chardet: https://chardet.readthedocs.io
.. |cryptography| replace:: ``cryptography``
.. _cryptography: https://cryptography.io
.. _DictDumper: https://dictdumper.jarryshaw.me
.. |dpkt| replace:: ``dpkt``
.. _DPKT: https://dpkt.readthedocs.io
.. |emoji| replace:: ``emoji``
.. _emoji: https://carpedm20.github.io/emoji/docs/
.. |jspcapy| replace:: ``jspcapy``
.. _jspcapy: https://github.com/JarryShaw/jspcapy
.. |pcap| replace:: ``pcap``
.. _pcap: #pcap-module
.. |pcap-ct| replace:: ``pcap-ct``
.. _pcap-ct: https://pypi.org/project/pcap-ct/
.. |pcapfile| replace:: ``pcapfile``
.. _pcapfile: https://github.com/kisom/pypcapfile
.. |pycrate| replace:: ``pycrate``
.. _pycrate: https://github.com/pycrate-org/pycrate
.. |pypcap| replace:: ``pypcap``
.. _PyPCAP: https://github.com/pynetwork/pypcap
.. |pypcapfile| replace:: ``pypcapfile``
.. _PyPCAPFile: https://github.com/kisom/pypcapfile
.. |pyshark| replace:: ``pyshark``
.. _PyShark: https://kiminewt.github.io/pyshark
.. |requests| replace:: ``requests``
.. _requests: https://requests.readthedocs.io
.. _Scapy: https://scapy.net
.. |tbtrim| replace:: ``tbtrim``
.. _tbtrim: https://github.com/gousaiyang/tbtrim
.. _Werkzeug: https://werkzeug.palletsprojects.com/
"""

autodoc_default_options = {
    # 'members': True,
    'member-order': 'bysource',
    # 'special-members': '__init__',
    # 'undoc-members': True,
    'exclude-members': '__weakref__, _abc_impl, _unbound_fields, _wtforms_meta, _meta, _schema, _missing_',
    'ignore-module-all': True,
    # 'private-members': True,
    'show-inheritance': True,
}
autodoc_typehints = 'signature'
# NB: a default renders as its source text rather than its ``repr()``. By value,
# every ``byteorder=sys.byteorder`` showed the build host's ``'little'``, and the
# ``corekit.fields`` pages showed ``default=<pcapkit.corekit.sentinels.NoValueType
# object>`` and ``callback=<function NumberField.<lambda>>`` (#1859).
autodoc_preserve_defaults = True
#autodoc_member_order = 'bysource'
#autodoc_member_order = 'alphabetic'
autoclass_content = 'class'

# Napoleon settings
napoleon_google_docstring = True
napoleon_numpy_docstring = True
napoleon_include_init_with_doc = True
napoleon_include_private_with_doc = True
napoleon_include_special_with_doc = True
napoleon_use_admonition_for_examples = True
napoleon_use_admonition_for_notes = True
napoleon_use_admonition_for_references = True
napoleon_use_ivar = True
napoleon_use_param = True
napoleon_use_rtype = True
napoleon_use_keyword = True
napoleon_custom_sections = None
napoleon_preprocess_types = True
napoleon_attr_annotations = True

manpages_url = 'https://linux.die.net/man/{section}/{page}'

todo_include_todos = True

set_type_checking_flag = True
# NB: ``typehints_formatter`` is set below, beside ``format_class``.
typehints_fully_qualified = False
always_document_param_types = False
typehints_document_rtype = True

# NB: a ``:rtype: None`` field says nothing the rendered signature has not already
# said, and injecting it is actively harmful in one measured case: for a docstring
# whose field list is followed by a directive,
# ``sphinx_autodoc_typehints`` computes an insertion point *inside* that directive
# and splits it from its content. ``PCAP_CT.run`` was the case -- its trailing
# ``Note:`` lost its body and the build reported ``Content block expected for the
# "note" directive; none found``. Skipping the ``None`` returns removes the noise
# and the corruption together; non-``None`` returns are still documented.
typehints_document_rtype_none = False

# NB: ``False`` stays because ``True`` was measured, not because nobody tried it.
# ``furo`` renders a sticky page-local TOC drawer on every page, and ``True`` adds
# every documented object to it: across full builds either way the drawer on
# ``pcapkit/const/reg.rst`` goes from 5 entries to 12,960, on
# ``pcapkit/protocols/internet/mh.rst`` from 6 to 1,233, and tree-wide from 729 to
# 22,261 -- while 120 of the 188 pages stay under 20 either way, so the entries
# land on precisely the pages already hardest to read. ``True`` also took the build
# from 109s to 1,052s.
#
# Capping the depth does not rescue it. The drawer's depth is a per-document
# ``:tocdepth:`` field rather than a setting of its own -- though ``rst_prolog``
# can default that field tree-wide, so a global cap is available. Either way the
# only depth that keeps ``mh``'s drawer small is 2, and that is *worse* than
# ``False`` rather than equal to it: it still admits the page's own top-level
# class, and it drops two genuine headings (``Type Stubs``, ``Auxiliary
# Functions``) that ``False`` shows.
toc_object_entries = False

# Add any paths that contain templates here, relative to this directory.
templates_path = ['_templates']

# List of patterns, relative to source directory, that match files and
# directories to ignore when looking for source files.
# This pattern also affects html_static_path and html_extra_path.
exclude_patterns = []  # type: list[str]


# -- Options for HTML output -------------------------------------------------

# The theme to use for HTML and HTML Help pages.  See the documentation for
# a list of builtin themes.
#
#html_theme = 'alabaster'
html_theme = 'furo'

# Add any paths that contain custom static files (such as style sheets) here,
# relative to this directory. They are copied after the builtin static files,
# so a file named "default.css" will overwrite the builtin "default.css".
html_static_path = ['_static']

#: Whether Read the Docs is building this, which sets ``READTHEDOCS`` and gives the
#: version's URL in ``READTHEDOCS_CANONICAL_URL`` (#3077).
READTHEDOCS = bool(os.environ.get('READTHEDOCS'))
#: This build's version, by its Read the Docs slug: ``READTHEDOCS_VERSION`` there,
#: and ``stable`` on GitHub Pages, whose build of ``main`` Read the Docs' ``stable``
#: mirrors (#3134).
DOCS_VERSION = os.environ['READTHEDOCS_VERSION'] if READTHEDOCS else 'stable'
#: What Read the Docs builds it from: ``branch``, ``tag``, or ``external`` for a
#: pull request.
DOCS_VERSION_TYPE = os.environ.get('READTHEDOCS_VERSION_TYPE', '') if READTHEDOCS else 'branch'
#: The branch or tag Read the Docs checks out, or a pull request's number.
DOCS_GIT_IDENTIFIER = os.environ.get('READTHEDOCS_GIT_IDENTIFIER', '') if READTHEDOCS else ''
#: The release tags Read the Docs' automation rule builds as they are pushed (#3077).
AUTOMATED_RELEASE = re.compile(r'v\d+\.\d+\.\d+(?:\.post\d+)?')

# The branch the edit button edits, the one the build came from, as DictDumper's does
# (#2950): ``main`` for ``stable``, GitHub Pages and a release tag the automation rule
# builds, all on ``main``; ``develop`` for ``latest``, any other tag and a pull
# request, which merges there; and its own for any other branch, an ``rtd/<tag>`` one
# included.
if DOCS_VERSION == 'stable':
    DOCS_BRANCH = 'main'
elif DOCS_VERSION == 'latest':
    DOCS_BRANCH = 'develop'
elif DOCS_VERSION_TYPE == 'branch':
    DOCS_BRANCH = DOCS_GIT_IDENTIFIER
elif DOCS_VERSION_TYPE == 'tag':
    DOCS_BRANCH = 'main' if AUTOMATED_RELEASE.fullmatch(DOCS_GIT_IDENTIFIER) else 'develop'
elif DOCS_VERSION_TYPE == 'external':
    DOCS_BRANCH = 'develop'
else:
    DOCS_BRANCH = 'main'
#: The GitHub repository, which the footer links and the edit button edits.
REPOSITORY = 'https://github.com/JarryShaw/PyPCAPKit'

# Theme options are theme-specific and customize the look and feel of a theme
# further.  For a list of options available for each theme, see the
# documentation.
html_theme_options = {
    #'show_powered_by': False,
    #'github_user': 'JarryShaw',
    #'github_repo': 'PyPCAPKit',
    #'github_banner': True,
    #'github_type': 'star',
    # 'show_related': False,
    # 'note_bg': '#FFF59C',
    # 'travis_button': True,
    # 'codecov_button': True,

    "sidebar_hide_name": False,
    "navigation_with_keys": True,
    "top_of_page_button": "edit",  # None

    "source_repository": f"{REPOSITORY}/",
    "source_branch": DOCS_BRANCH,
    "source_directory": "docs/source/",

    # The GitHub mark in the footer, as furo's documentation gives it.
    "footer_icons": [
        {
            "name": "GitHub",
            "url": REPOSITORY,
            "html": """
                <svg stroke="currentColor" fill="currentColor" stroke-width="0" viewBox="0 0 16 16">
                    <path fill-rule="evenodd" d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0 0 16 8c0-4.42-3.58-8-8-8z"></path>
                </svg>
            """,
            "class": "",
        },
    ],

    "light_css_variables": {
        "font-stack": "Georgia, serif",
        "font-stack--monospace": "'Consolas', 'Menlo', 'DejaVu Sans Mono', 'Bitstream Vera Sans Mono', monospace",
    },
    "dark_css_variables": {
        "font-stack": "Georgia, serif",
        "font-stack--monospace": "'Consolas', 'Menlo', 'DejaVu Sans Mono', 'Bitstream Vera Sans Mono', monospace",
    },
}
html_title = "PyPCAPKit"
# furo's own sidebar list, from its ``theme.conf``, with the switch between the
# documentation's versions under the brand (#3134). Read the Docs' flyout, which it
# injects only into the pages it serves, is the switch of the builds that predate it.
html_sidebars = {
    '**': [
        'sidebar/brand.html',
        'sidebar/versions.html',
        'sidebar/search.html',
        'sidebar/scroll-start.html',
        'sidebar/navigation.html',
        'sidebar/ethical-ads.html',
        'sidebar/scroll-end.html',
        'sidebar/variant-selector.html',
    ],
}

#: The GitHub Pages site root, which serves ``main``'s build, as
#: ``util/pages_versions.py`` names it too (#3077).
GITHUB_PAGES = 'https://jarryshaw.github.io/PyPCAPKit/'

# Where this build is served, which each page's canonical link and Open Graph URL
# name (#3077): the version's own URL on Read the Docs, and otherwise GitHub Pages.
if READTHEDOCS:
    ogp_site_url = os.environ['READTHEDOCS_CANONICAL_URL']
else:
    ogp_site_url = GITHUB_PAGES
html_baseurl = ogp_site_url

#: Where Read the Docs serves each version, under its slug, as
#: ``util/pages_versions.py`` names it too (#3134).
READ_THE_DOCS = 'https://pypcapkit.jarryshaw.me/en/'

# The release this build documents, by its slug: a tag build's own, and on
# ``stable`` the one ``main`` last released, where Read the Docs builds it.
if DOCS_VERSION_TYPE == 'tag':
    DOCS_RELEASE = DOCS_VERSION  # type: Optional[str]
elif DOCS_VERSION == 'stable' and AUTOMATED_RELEASE.fullmatch(f'v{release}'):
    DOCS_RELEASE = f'v{release}'
else:
    DOCS_RELEASE = None

# What the switch calls this build.
if DOCS_VERSION_TYPE == 'external':
    DOCS_VERSION_LABEL = f'pull request #{DOCS_VERSION}'
elif DOCS_VERSION == 'stable':
    DOCS_VERSION_LABEL = f'{release} (stable)'
elif DOCS_VERSION == 'latest':
    DOCS_VERSION_LABEL = 'latest (develop)'
elif DOCS_VERSION_TYPE == 'tag' and DOCS_VERSION.startswith('v'):
    DOCS_VERSION_LABEL = DOCS_VERSION[1:]
else:
    DOCS_VERSION_LABEL = DOCS_VERSION

#: The switch's versions, as each slug and its label. Each but ``stable`` opens the
#: same page in that version on Read the Docs, bar this build's own.
DOCS_SWITCH = [('stable', 'stable'), ('latest', 'latest (develop)'),
               *([(DOCS_RELEASE, DOCS_RELEASE)] if DOCS_RELEASE else [])]
#: Where the switch's ``stable`` opens the same page: on the other host, as GitHub
#: Pages and Read the Docs' ``stable`` both serve ``main``'s build.
DOCS_STABLE = GITHUB_PAGES if READTHEDOCS else f'{READ_THE_DOCS}stable/'

# What ``_templates/sidebar/versions.html`` reads (#3134). Every key is a
# ``docs_*`` one: a ``READTHEDOCS`` or ``versions`` key would turn on furo's own
# Read the Docs templates, whose context Read the Docs does not supply.
html_context = {
    'docs_read_the_docs': READ_THE_DOCS,
    'docs_version': DOCS_VERSION,
    'docs_version_label': DOCS_VERSION_LABEL,
    'docs_switch': DOCS_SWITCH,
    'docs_stable': DOCS_STABLE,
    'docs_on_read_the_docs': READTHEDOCS,
}

# Mermaid diagrams render at their natural size and shrink only to fit the page
# width. The ``sphinxcontrib-mermaid`` defaults -- ``mermaid_height = '500px'`` with
# the SVG stretched to the full page width -- fit every diagram into the same fixed
# box, so a tall class hierarchy shrank until its text could not be read and its
# edges ran together. ``useMaxWidth`` has to be off as well, or Mermaid writes
# ``width="100%"`` on the SVG in place of its own size and ``fit-content`` has
# nothing to size the box from. Each diagram type reads its own copy, so it is off
# for every type the pages use: left on, the state and sequence diagrams on the
# maintenance page rendered 300px wide, at under a quarter of their natural size.
# ``startOnLoad`` repeats the plugin's default, which this setting replaces
# wholesale. ``_static/mermaid.css`` centres a diagram narrower than the page, as
# the plugin's full-width box does.
mermaid_width = 'fit-content'
mermaid_height = 'auto'
# Pinned so that a plugin upgrade cannot move it (#2950). 12.4.1's defaults -- ELK
# layout, the neo look, 120px wrapping and a 120px minimum node width -- re-lay out
# and squeeze the diagrams, so ``layout``, ``look``, ``wrappingWidth`` and
# ``minNodeWidth`` restore the rendering they were drawn for (#3722). A flowchart
# label is plain text, so it writes ``_`` as it is; a state diagram's is Markdown,
# so it escapes an underscore that opens or closes a name.
mermaid_version = '12.4.1'
mermaid_init_config = {
    'startOnLoad': False,
    'layout': 'dagre',
    'look': 'classic',
    'flowchart': {'useMaxWidth': False, 'wrappingWidth': 200, 'minNodeWidth': 0},
    'state': {'useMaxWidth': False, 'wrappingWidth': 200, 'minNodeWidth': 0},
    'sequence': {'useMaxWidth': False},
}
html_css_files = ['mermaid.css', 'versions.css']


def maybe_skip_member(app: 'Sphinx', what: str, name: str,  # pylint: disable=unused-argument
                      obj: 'Any', skip: bool, options: 'Dict[str, Any]') -> bool:  # pylint: disable=unused-argument
    if name == '_abc_impl':
        return True
    if name == '__init__':
        if '__create_fn__' in obj.__qualname__:
            return True
    return skip


def skip_enum_value_hook(app: 'Sphinx', what: str, name: str,  # pylint: disable=unused-argument
                         obj: 'Any', skip: bool, options: 'Dict[str, Any]') -> 'Optional[bool]':  # pylint: disable=unused-argument
    """Skip the enum machinery's own ``_generate_next_value_`` hook.

    The enum metaclass copies ``_generate_next_value_`` into the namespace of
    every enumeration it creates, so ``:members:`` finds it as the documented
    class's own member. ``exclude-members`` cannot remove it: autodoc applies
    that first and then lets ``autodoc-skip-member`` overrule it, and
    napoleon's handler, with ``napoleon_include_private_with_doc`` on, includes
    a private member that has a docstring and was defined in a class body --
    true of the standard library's hooks and of ``aenum``'s ``StrEnum`` one.
    None of them is part of any pcapkit enumeration's interface.

    Args:
        app: Sphinx application.
        what: Type of the object whose member is being considered.
        name: Name of the member.
        obj: The member itself.
        skip: Whether autodoc would skip it.
        options: Directive options.

    Returns:
        :obj:`True` for a ``_generate_next_value_`` that pcapkit does not
        define itself, and :obj:`None` for anything else, which leaves the
        decision to the other handlers.

    """
    if name == '_generate_next_value_':
        module = getattr(obj, '__module__', None) or ''
        if module.partition('.')[0] != 'pcapkit':
            return True
    return None


def bind_guarded_names(mock_imports: 'List[str]', module: 'ModuleType') -> None:
    """Execute one module's ``if TYPE_CHECKING:`` block and bind its names there.

    :func:`resolve_type_guarded_imports` only records the names (it bound them into
    the module itself before ``sphinx-autodoc-typehints`` 3.14), and the library
    lays them over the module's globals around the annotation reads it patches,
    then takes them away again. Sphinx's own signature introspection is
    not one of those reads. ``Schema.__new__`` takes ``*args: '_VT'`` and returns
    the guarded ``'Self'``, so :func:`typing.get_type_hints` raised
    :exc:`NameError` for it and the schema class signatures fell back to the bare
    ``_VT``. The Python domain then found both
    :data:`pcapkit.corekit.multidict._VT` and
    :data:`pcapkit.protocols.schema._VT` for it, warned, and linked the
    first, which is the wrong one. Binding what the library recorded restores
    what the releases before 3.14 did.

    Only a name the module lacks is bound. A name the module binds at runtime keeps
    that binding, as the library's own overlay leaves it.

    Args:
        mock_imports: The ``autodoc_mock_imports`` setting.
        module: The module whose block is executed.

    """
    resolve_type_guarded_imports(mock_imports, module)
    namespace = vars(module)
    for name, value in guarded_names(module).items():
        namespace.setdefault(name, value)


def bind_type_checking_names(app: 'Sphinx', env: 'BuildEnvironment',  # pylint: disable=unused-argument
                             docnames: 'List[str]') -> None:  # pylint: disable=unused-argument
    """Execute every ``pcapkit`` module's ``if TYPE_CHECKING:`` block.

    Annotations throughout the package are quoted and their types imported only
    under :data:`~typing.TYPE_CHECKING`, which is right at runtime and awkward
    here. Autodoc reads a class attribute's type with
    :func:`typing.get_type_hints`, and a single unresolvable name makes that raise
    :exc:`NameError` for the *whole class*; Sphinx then falls back to the raw
    ``__annotations__`` strings. So, without the binding, ``pre: 'ToSPrecedence'``
    renders as the bare word ``ToSPrecedence``, which the Python domain has to
    resolve by suffix-matching -- and both
    :class:`pcapkit.const.ipv4.tos_pre.ToSPrecedence` and its generator
    :class:`pcapkit.vendor.ipv4.tos_pre.ToSPrecedence` end in it. That is the bulk
    of the ``more than one target found`` warnings, and roughly half of the links
    Sphinx picks then go to the vendor crawler rather than to the enumeration the
    attribute actually holds.

    Binding the guarded names into each module up front lets
    :func:`typing.get_type_hints` succeed, so the annotation is stringified from
    the resolved object and carries its full dotted path. Nothing is suppressed:
    the references are qualified rather than silenced.

    ``sphinx-autodoc-typehints`` already executes the block per module, but lazily,
    only for the objects it happens to process. Walking every module here binds the
    names up front, so :func:`typing.get_type_hints` succeeds for anything autodoc
    renders, whether or not the library reaches it. Its implementation is reused
    rather than rewritten because it executes the block one statement at a time,
    so an unimportable optional dependency (``pcap``, ``pcapfile``) cannot strand
    the names declared after it. :func:`bind_guarded_names` does the binding, per
    module.

    It runs on ``env-before-read-docs`` rather than on ``builder-inited``, after the
    library's own handler for that event. That handler clears what the library
    recorded from the blocks it ran, so the record of a walk done before
    it would be discarded, and the library would run those blocks again as reading
    reached them.

    The walk also records each module's classes for :func:`format_class`, through
    :func:`record_class_names`.

    One consequence is worth knowing before it is met as a mystery: making the
    annotations resolvable also makes a malformed one **fatal**. A quoted
    annotation with stray whitespace inside the quotes -- ``rank: ' int'``, the
    space that belongs after the colon typed one character late -- is meaningless
    to a type checker, and is harmless while the annotation fails earlier with
    :exc:`NameError`, which :func:`sphinx.util.typing.get_type_hints` catches.
    Once it resolves, Python 3.14's :mod:`annotationlib` rejects the leading space
    with a :exc:`SyntaxError` that :func:`~sphinx.util.typing.get_type_hints` does
    *not* catch, so it aborts the whole build. Such annotations existed and are
    fixed at source; another would stop the build rather than be worked around
    here, which is the right way round for a typo.

    Args:
        app: Sphinx application.
        env: Build environment.
        docnames: The documents about to be read.

    """
    for info in pkgutil.walk_packages(pcapkit.__path__, 'pcapkit.',
                                      onerror=lambda name: None):
        try:
            module = importlib.import_module(info.name)
        except Exception as exc:  # pylint: disable=broad-except
            # A module that cannot be imported has no documentable annotations
            # either, so this is not worth failing the build over -- but it is
            # worth saying out loud rather than passing silently.
            logger.info('skipped unimportable module %s: %s', info.name, exc)
            continue
        bind_guarded_names(app.config.autodoc_mock_imports, module)
        record_class_names(module)


#: Every name :mod:`builtins` binds -- ``dict``, ``set``, ``type`` and the rest.
BUILTIN_NAMES = frozenset(dir(builtins))


def resolve_builtins_exactly(app: 'Sphinx', doctree: 'document') -> None:  # pylint: disable=unused-argument
    """Stop a bare builtin name in a type being suffix-matched to a pcapkit member.

    The Python domain resolves a reference carrying a ``refspecific`` attribute
    by *fuzzy* search when no exact match exists: any documented object whose
    name ends in ``.dict`` will do. Every type it builds implicitly carries that
    attribute -- the doc-field types (``:type:``, ``:vartype:``) set it to
    :data:`True`, and an annotation sets it to :data:`False`, which counts all
    the same, because the domain only asks whether the attribute is *present*.
    So ``dict`` in an annotation found the registry members
    :attr:`TCP.dict <pcapkit.const.reg.apptype.tcp.TCP.dict>` and
    ``UDP.dict`` and linked to the first, with a ``more than one target found``
    warning; ``type`` and ``set`` went the same way. A registry growing one
    member named like a builtin would mislink it *silently*.

    Dropping the attribute for a builtin name leaves only the exact lookup, by
    the bare name and within the current module and class. That finds nothing
    for ``dict``, so :mod:`~sphinx.ext.intersphinx` links it to the Python docs.

    An explicit role is left alone: ``:class:`.dict``` asks for the fuzzy
    search by its leading dot, and only a role's node carries ``refwarn``.

    Args:
        app: Sphinx application.
        doctree: The document just read.

    """
    for node in doctree.findall(addnodes.pending_xref):
        attributes = node.attributes
        if (attributes.get('refdomain') == 'py' and 'refspecific' in attributes
                and 'refwarn' not in attributes
                and attributes.get('reftarget') in BUILTIN_NAMES):
            del attributes['refspecific']


def qualify_type_parameters(app: 'Sphinx', doctree: 'document') -> None:  # pylint: disable=unused-argument
    """Point a name in a type parameter's bound or constraints at the class its module binds.

    ``sphinx-autodoc-typehints`` writes a generic class's type parameters after its
    name, and renders a legacy :class:`~typing.TypeVar`'s string bound or
    constraints verbatim, so each name in them is a bare reference the Python
    domain suffix-matches. Only a string can name a ``TYPE_CHECKING`` import
    there: ``_KT`` in :mod:`pcapkit.foundation.reassembly.data` names
    ``TransType`` and ``HandshakeType``, as crawlers under :mod:`pcapkit.vendor`
    are also named, so the build warned ``more than one target found`` for both
    and linked ``HandshakeType`` to the SSLv2 enumeration rather than the TLS one
    the module imports (:issue:`2743`).

    :func:`bind_type_checking_names` has bound each module's guarded names, so the
    module says what each name is. A bare name it binds to a :mod:`pcapkit` class
    is pointed at that class's dotted path, which the exact lookup finds; the text
    is left as written. Any other name is left to the default resolution.

    Args:
        app: Sphinx application.
        doctree: The document just read.

    """
    for parameters in doctree.findall(addnodes.desc_type_parameter_list):
        for node in parameters.findall(addnodes.pending_xref):
            target = node.get('reftarget', '')
            module = sys.modules.get(node.get('py:module') or '')
            if node.get('refdomain') != 'py' or '.' in target or module is None:
                continue
            value = vars(module).get(target)
            if (isinstance(value, type) and isinstance(getattr(value, '__module__', None), str)
                    and value.__module__.partition('.')[0] == 'pcapkit'):
                node['reftarget'] = f'{value.__module__}.{value.__qualname__}'


def warning_reference(name: str) -> str:
    """Write a ``Warns:`` entry's warning class as the link ``Raises:`` would make.

    Napoleon turns a ``Raises:`` entry into a ``:raises:`` field, whose Python
    domain field type links the exception. A ``Warns:`` entry goes into a plain
    field instead, holding the class name in bold and linking nothing
    (:issue:`2094`). The ``exc`` role written here searches the way that field
    type does: a leading dot asks for the search by suffix, from the current
    module and class outwards, so a bare ``RegistryWarning`` finds
    :class:`~pcapkit.utilities.warnings.RegistryWarning` from any module. A
    ``~`` prefix still shortens the title to the last component. A builtin name
    gets no dot, which is what :func:`resolve_builtins_exactly` leaves of the
    field type's search, so ``UserWarning`` is linked to the Python docs.

    Several names separated by commas get a link each. A name holding a
    backtick is markup already, a role or a literal, and is kept as written.

    Args:
        name: The entry's name, as napoleon read it.

    Returns:
        The reStructuredText linking the warning class or classes.

    """
    if '`' in name:
        return name
    references = []
    for part in name.split(','):
        part = part.strip()
        if not part:
            continue
        title = '~' if part.startswith('~') else ''
        target = part.lstrip('~')
        if target not in BUILTIN_NAMES and not target.startswith('.'):
            target = f'.{target}'
        references.append(f':exc:`{title}{target}`')
    return ', '.join(references)


def parse_warns_section(self: 'GoogleDocstring', section: str) -> 'List[str]':  # pylint: disable=unused-argument
    """Napoleon's ``Warns:`` section, with each warning class linked (:issue:`2094`).

    :func:`setup` installs this in place of napoleon's own parser, which reads
    the same fields and formats them the same way but leaves the name in bold.
    It is replaced on ``GoogleDocstring``, which ``NumpyDocstring`` inherits it
    from, so a NumPy ``Warns`` section is linked too. An entry that names a
    type as well, the ``name (type): description`` form, is not a warning
    class on its own and is left as napoleon formats it.

    The two napoleon methods this calls are private, used against the Sphinx
    release ``docs/requirements.txt`` pins, as napoleon's own parser does.

    Args:
        self: The docstring being parsed.
        section: The section's header.

    Returns:
        The section as a ``Warns`` field, napoleon's layout unchanged.

    """
    fields = []
    for name, type_, desc in self._consume_fields():  # pylint: disable=protected-access
        if name and not type_:
            name, type_ = '', warning_reference(name)
        fields.append((name, type_, desc))
    return self._format_fields(translate('Warns'), fields)  # pylint: disable=protected-access


#: Enum member docstrings as autodoc read them, held from
#: :func:`save_enum_member_docstring` until :func:`restore_enum_member_docstring`.
_ENUM_MEMBER_DOCSTRINGS = {}  # type: Dict[str, List[str]]


def is_enum_member(name: str) -> bool:
    """Whether ``name`` is the fully qualified name of an enum member.

    Decided from the name, because autodoc does not hand over the member: for
    ``PayloadProtocolIdentifier.H_323`` Sphinx 9.1 passes the plain ``int`` 13.

    Args:
        name: Fully qualified name of the object being documented.

    Returns:
        :data:`True` if the name before the last dot is an enumeration and the
        last part is one of its members.

    """
    parent_name, _, member = name.rpartition('.')
    try:
        parent = pkgutil.resolve_name(parent_name)
    except (ImportError, AttributeError, ValueError):
        return False
    return isinstance(parent, enum.EnumMeta) and member in parent.__members__


def save_enum_member_docstring(app: 'Sphinx', what: str, name: str,  # pylint: disable=unused-argument
                               obj: 'Any', options: 'Any', lines: 'List[str]') -> None:  # pylint: disable=unused-argument
    """Keep an enum member's docstring before :mod:`~sphinx.ext.napoleon` reads it.

    Napoleon takes the first line of every attribute docstring as Google's
    inline ``type: description`` form and splits it at the first colon. A
    registry member's docstring is the registry's own text, so the colon is
    usually a URL's: left to napoleon, ``H.323 [http://standard.pictel.com/...]``
    renders as *Type:* ``H.323 [http`` above the description
    ``//standard.pictel.com/...``, and every member whose first docstring line
    holds a colon splits the same way. The bogus type is also parsed as a
    cross-reference, which is where the ``http`` and ``Echo`` ``more than one
    target found`` warnings come from.

    Args:
        app: Sphinx application.
        what: Type of the object being documented.
        name: Fully qualified name of the object.
        obj: The object itself.
        options: Directive options.
        lines: The docstring, which is not changed here.

    """
    if what == 'attribute' and is_enum_member(name):
        _ENUM_MEMBER_DOCSTRINGS[name] = list(lines)


def restore_enum_member_docstring(app: 'Sphinx', what: str, name: str,  # pylint: disable=unused-argument
                                  obj: 'Any', options: 'Any', lines: 'List[str]') -> None:  # pylint: disable=unused-argument
    """Undo napoleon's inline type on an enum member, from the saved docstring.

    An enum member's type is its enumeration, which autodoc already shows, so a
    ``:type:`` field napoleon added there is always a misread line. Only that
    case is undone: a docstring napoleon rewrote in any other way keeps the
    rewrite.

    Args:
        app: Sphinx application.
        what: Type of the object being documented.
        name: Fully qualified name of the object.
        obj: The object itself.
        options: Directive options.
        lines: The docstring after napoleon, restored in place.

    """
    original = _ENUM_MEMBER_DOCSTRINGS.pop(name, None)
    if original is None:
        return
    if (any(line.startswith(':type:') for line in lines)
            and not any(line.startswith(':type:') for line in original)):
        lines[:] = original


#: The bare names of the classes the ``pcapkit`` modules bind, each with the
#: qualified names of the classes bound under it; :func:`record_class_names`
#: fills it as the build starts.
CLASS_NAMES = {}  # type: Dict[str, Set[str]]


def record_class_names(module: 'ModuleType') -> None:
    """Note the classes one module binds, at runtime or in its ``if TYPE_CHECKING:`` block.

    :func:`format_class` reads the record to tell which bare names more than one
    class answers to.

    Args:
        module: The module, its guarded names already recorded by
            :func:`resolve_type_guarded_imports`.

    """
    for value in (*vars(module).values(), *guarded_names(module).values()):
        if isinstance(value, type) and isinstance(getattr(value, '__module__', None), str):
            CLASS_NAMES.setdefault(value.__name__, set()).add(f'{value.__module__}.{value.__qualname__}')


def exported_name(cls: type) -> str:
    """The shortest dotted name a class is importable by, from the package down.

    That is ``aenum.IntEnum`` for the class ``aenum._enum`` defines.

    Args:
        cls: The class.

    Returns:
        The qualified name.

    """
    parts = cls.__module__.split('.')
    for end in range(1, len(parts)):
        owner = '.'.join(parts[:end])
        if getattr(sys.modules.get(owner), cls.__qualname__, None) is cls:
            return f'{owner}.{cls.__qualname__}'
    return f'{cls.__module__}.{cls.__qualname__}'


def format_class(annotation: 'Any', config: 'Config') -> 'Optional[str]':  # pylint: disable=unused-argument
    """Name a third-party class by its qualified name when its bare name is ambiguous.

    ``typehints_fully_qualified`` is off, so a class renders by its bare name.
    Two classes of one name therefore read the same: ``IntEnum | IntEnum`` for
    the standard library's and ``aenum``'s (:issue:`1858`), and
    ``Packet | Packet | Packet`` for those of ``scapy``, ``dpkt`` and ``pyshark``
    (:issue:`1918`). A class from another distribution is qualified when
    :data:`CLASS_NAMES` records another class of its name, and an ``aenum``
    class always is, since each shadows a standard library one.
    ``sphinx-autodoc-typehints`` 3.15 renders ``Bases:`` lines too, so
    ``NumberField[IntEnum | IntEnum]`` reads apart there as well.

    A package in :data:`intersphinx_mapping` gets a cross-reference, by the module
    defining the class, as its inventory names it. Any other package has no
    ``py:`` objects to link to (:issue:`934`), so it gets a literal, by the name
    the package exports, ``aenum.IntEnum`` rather than ``aenum._enum.IntEnum``
    (:issue:`1920`).

    Args:
        annotation: The type being rendered, or a part of one.
        config: Sphinx configuration.

    Returns:
        The markup naming such a class, or :data:`None` to leave anything else
        to the default rendering.

    """
    module = getattr(annotation, '__module__', None)
    if not isinstance(annotation, type) or not isinstance(module, str):
        return None
    package = module.partition('.')[0]
    if package == 'pcapkit' or package in sys.stdlib_module_names:
        return None
    if package != 'aenum' and len(CLASS_NAMES.get(annotation.__name__, ())) < 2:
        return None
    if package in intersphinx_mapping:
        return f':py:class:`{module}.{annotation.__qualname__}`'
    return f'``{exported_name(annotation)}``'


# NB: only one formatter can be configured, so any other formatter-based fix has
# to share this one.
typehints_formatter = format_class

#: A name followed by an attribute access or a call, in the source text of a default.
DOTTED_HEAD = re.compile(r'(?<![\w.])([A-Za-z_]\w*)(?=[.(])')


def unalias_defaults(signature: 'inspect.Signature', namespace: 'Dict[str, Any]') -> 'inspect.Signature':
    """Name each class a preserved default reaches through an import alias by its own name.

    ``autodoc_preserve_defaults`` renders a default as its source text, and the
    protocol modules import their registries under private aliases, so a
    ``make()`` signature read ``next=Enum_TransType.UDP`` (:issue:`1859`). The
    alias is the module's own spelling; the class is
    :class:`~pcapkit.const.reg.transtype.TransType`, which the parameter field
    names, so the default reads ``next=TransType.UDP``.

    Only a name the module binds to a class of another name is replaced, and only
    where it heads an attribute access or a call, as in an enumeration member or
    ``Enum_FilterType(0)``. A module, such as ``sys`` in ``sys.byteorder``, is
    left alone.

    Args:
        signature: The signature, its defaults as autodoc preserved them.
        namespace: The globals of the module defining the callable.

    Returns:
        The signature with those defaults renamed.

    """
    def rename(match: 're.Match[str]') -> str:
        value = namespace.get(match.group(1))
        return value.__name__ if isinstance(value, type) and value.__name__ != match.group(1) else match.group(1)

    parameters = []
    for param in signature.parameters.values():
        if isinstance(param.default, DefaultValue):
            text = DOTTED_HEAD.sub(rename, param.default.name)
            # NB: an unchanged parameter is kept as is, since a DefaultValue
            # compares by identity and the caller compares the signatures.
            if text != param.default.name:
                param = param.replace(default=DefaultValue(text))
        parameters.append(param)
    return signature.replace(parameters=parameters)


def name_aliased_defaults(app: 'Sphinx', obj: 'Any', bound_method: bool) -> None:  # pylint: disable=unused-argument
    """Rename the aliased classes in the defaults autodoc just preserved.

    autodoc emits ``autodoc-before-process-signature`` once it has written the
    preserved defaults to the callable's ``__signature__``, and reads the
    signature after it, so :func:`unalias_defaults` is applied there.

    Args:
        app: Sphinx application.
        obj: The function or method whose signature autodoc is about to read.
        bound_method: Whether it is read as a bound method.

    """
    if not app.config.autodoc_preserve_defaults or not (inspect.isfunction(obj) or inspect.ismethod(obj)):
        return
    signature = getattr(obj, '__signature__', None)
    namespace = getattr(inspect.unwrap(getattr(obj, '__func__', obj)), '__globals__', None)
    if not isinstance(signature, inspect.Signature) or namespace is None:
        return
    renamed = unalias_defaults(signature, namespace)
    if renamed == signature:
        return
    # NB: as autodoc stores it, since a bound method takes no attribute of its own.
    try:
        obj.__signature__ = renamed
    except AttributeError:
        obj.__dict__['__signature__'] = renamed


def sign_wrapped_function(app: 'Sphinx', obj: 'Any', bound_method: bool) -> None:  # pylint: disable=unused-argument
    """Move a preserved signature off a ``functools.wraps`` wrapper, onto the function it wraps.

    ``autodoc_preserve_defaults`` stores the signature on the documented object,
    which for a decorated method is the wrapper. ``sphinx-autodoc-typehints``
    stops unwrapping at a stated ``__signature__``, so it evaluated the
    annotations in the decorator's module. The ``@seekset`` overload of
    :meth:`~pcapkit.protocols.protocol.Protocol._read_packet` then rendered
    its return as the bare alias ``Data_Packet``, which only the protocol module
    binds (:issue:`1917`).

    Only a signature listing what the wrapped function takes is moved, so a
    wrapper stating a signature of its own keeps it. Python reads the moved one
    through the wrapper, so autodoc renders the same signature.

    Args:
        app: Sphinx application.
        obj: The function or method whose signature autodoc is about to read.
        bound_method: Whether it is read as a bound method.

    """
    wrapper = getattr(obj, '__func__', obj)
    wrapped = inspect.unwrap(wrapper)
    if wrapped is wrapper or not inspect.isfunction(wrapper) or not inspect.isfunction(wrapped):
        return
    signature = vars(wrapper).get('__signature__')
    if not isinstance(signature, inspect.Signature) or '__signature__' in vars(wrapped):
        return
    # NB: autodoc rewrites the defaults only, so everything else has to match.
    own = inspect.signature(wrapped)
    if (signature.return_annotation != own.return_annotation
            or [(param.name, param.kind, param.annotation) for param in signature.parameters.values()]
            != [(param.name, param.kind, param.annotation) for param in own.parameters.values()]):
        return
    del wrapper.__signature__
    wrapped.__signature__ = signature


def passes_through(new: 'FunctionType') -> bool:
    """Whether a ``__new__`` takes nothing but ``*args`` and ``**kwargs``.

    Such a ``__new__`` leaves the parameters to ``__init__``.
    :class:`~pcapkit.protocols.protocol.ProtocolBase`, :class:`Info`,
    :class:`Schema` and the reassembly and flow-tracing bases each define one.

    Args:
        new: The ``__new__`` function.

    Returns:
        :data:`True` if its parameters after ``cls`` are exactly ``*args`` and
        ``**kwargs``.

    """
    try:
        parameters = list(inspect.signature(new).parameters.values())[1:]
    except (TypeError, ValueError):
        return False
    return [param.kind for param in parameters] == [inspect.Parameter.VAR_POSITIONAL,
                                                    inspect.Parameter.VAR_KEYWORD]


def hands_on(new: 'FunctionType', init: 'Any') -> bool:
    """Whether a ``__new__`` only picks the class, handing its arguments on to ``init``.

    A versioned family's base, such as :class:`~pcapkit.protocols.internet.ip.protocol.IP`,
    defines one: it names the ``file`` and ``length`` it reads to pick the member,
    and takes the rest as ``**kwargs`` for the member's ``__init__`` (:issue:`3081`).

    Args:
        new: The ``__new__`` function.
        init: The ``__init__`` a call runs after it.

    Returns:
        :data:`True` if its parameters after ``cls`` end in ``**kwargs`` and the
        others are each a parameter of ``init``.

    """
    if not inspect.isfunction(init):
        return False
    try:
        parameters = list(inspect.signature(new).parameters.values())[1:]
        names = set(inspect.signature(init).parameters)
    except (TypeError, ValueError):
        return False
    if not parameters or parameters[-1].kind is not inspect.Parameter.VAR_KEYWORD:
        return False
    return all(param.name in names for param in parameters[:-1])


def hidden_init(cls: type) -> 'Optional[FunctionType]':
    """The ``__init__`` a call to ``cls`` runs, where a ``__new__`` hides it from autodoc.

    Sphinx 9.1 takes a class signature from any ``__new__`` the class defines or
    inherits before it looks at ``__init__``. ``sphinx-autodoc-typehints`` 3.15
    takes the ``__new__`` where it and the ``__init__`` sit at the same depth of the MRO, as
    :func:`inspect.signature` does, and otherwise leaves Sphinx's choice alone
    when the ``__init__`` it picks carries no annotations, or names parameters the
    other does not. So a ``__new__`` passing ``*args`` and ``**kwargs`` through
    wins over the ``__init__`` that names the parameters, and ``FTP`` rendered as
    ``FTP(*args, **kwargs)``. A ``__new__`` deeper in the MRO wins over a nearer
    ``__init__`` too, so :class:`~pcapkit.dumpkit.pcap.PCAPIO` rendered the
    ``(fname, **kwargs)`` of :class:`dictdumper.dumper.Dumper` (:issue:`1860`).

    The MRO is walked as :func:`inspect.signature` walks it, but past each
    ``__new__`` that only passes its arguments through, or only picks the class
    and hands them on (see :func:`hands_on`). A ``__new__`` with parameters of
    its own is the constructor, and autodoc reads it already.

    :class:`Info` and :class:`Schema` give each subclass its own ``__init__`` on
    its first construction (see :func:`~pcapkit.corekit.infoclass.info_final`),
    so the ``__init__`` a subclass inherits from them before then is not the one
    a call runs. Such a class keeps the catch-all, which is also what
    :func:`inspect.signature` reports for it.

    Args:
        cls: The class being documented.

    Returns:
        The ``__init__`` function, or :data:`None` where autodoc already reads
        the constructor or where it is not known until the class is first
        constructed.

    """
    if not inspect.isfunction(inspect.unwrap(cls.__new__)):
        return None
    for klass in cls.__mro__:
        namespace = vars(klass)
        new = namespace.get('__new__')
        if isinstance(new, staticmethod):
            new = new.__func__
        if inspect.isfunction(new) and not passes_through(new) \
                and not hands_on(new, getattr(klass, '__init__', None)):
            return None
        if '__init__' in namespace:
            init = namespace['__init__']
            if not inspect.isfunction(init) or (klass in (Info, Schema) and klass is not cls):
                return None
            return init
    return None


def init_signature(app: 'Sphinx', init: 'FunctionType') -> str:
    """Render an ``__init__``'s parameters as a class signature.

    The instance parameter is dropped, as a call to the class does not pass it.
    The types are left out, as ``sphinx-autodoc-typehints`` leaves them out of
    every signature in this build and puts them in the parameter fields. The
    defaults go through ``autodoc_preserve_defaults`` and
    :func:`unalias_defaults` as autodoc's own signatures do. A generated
    ``__init__`` has no source for that to read, so its
    :data:`~pcapkit.corekit.sentinels.NO_VALUE` defaults are written as the
    generator writes them, whatever the sentinel's ``repr()``.

    A class is headed by one signature here, so an overloaded ``__init__`` gives
    its first overload, each ``...`` default the implementation's. A protocol's
    is the parse; the construction is on the ``__init__`` entry (:issue:`3081`).

    Args:
        app: Sphinx application.
        init: The ``__init__`` function.

    Returns:
        The parenthesised parameter list.

    """
    preserve = app.config.autodoc_preserve_defaults
    if preserve:
        update_default_value(init, False)
    signature = inspect.signature(init)
    if preserve:
        signature = unalias_defaults(signature, init.__globals__)
    parameters = list(signature.parameters.values())[1:]
    if preserve:
        parameters = [param.replace(default=DefaultValue('NO_VALUE')) if param.default is NO_VALUE else param
                      for param in parameters]
    overloads = typing.get_overloads(init)
    if overloads:
        defaults = {param.name: param.default for param in parameters}
        parameters = [param.replace(default=defaults.get(param.name, param.default))
                      if param.default is Ellipsis else param
                      for param in list(inspect.signature(overloads[0]).parameters.values())[1:]]
    text = stringify_signature(signature.replace(parameters=parameters),
                               show_annotation=False, show_return_annotation=False)
    return text.replace('\\', '\\\\') if app.config.strip_signature_backslash else text


def restore_class_signature(app: 'Sphinx', what: str, name: str, obj: 'Any',
                            options: 'Dict[str, Any]', signature: 'Optional[str]',
                            return_annotation: 'Optional[str]') -> 'Optional[tuple[str, None]]':
    """Give a class the signature that a call to it takes.

    * A class whose ``__init__`` a ``__new__`` hides (see :func:`hidden_init`)
      gets that ``__init__``'s parameters.
    * An enumeration gets ``(*values)``, the lookup by value. The standard
      library's ``__signature__`` gives a class with no members the
      functional-API form instead, ``(new_class_name, /, names, *, module=None,
      ...)``, which is how :class:`~pcapkit.const.reg.apptype.apptype.AppType`,
      :class:`~pcapkit.const.pcapng.filter_type.FilterType` and
      ``FrameType.Flags`` rendered (:issue:`1862`).

    The handler of ``sphinx-autodoc-typehints`` is still run first, for what it
    records: it notes each object autodoc documents, and only a noted class has
    its type parameters added to its header. Its signature is then replaced.

    Args:
        app: Sphinx application.
        what: Type of the object being documented.
        name: Fully qualified name of the object.
        obj: The object itself.
        options: Directive options.
        signature: Signature autodoc has so far, if any.
        return_annotation: Return annotation autodoc has so far, if any.

    Returns:
        The signature and no return annotation for such a class; :data:`None`
        otherwise, to let the other handlers run.

    """
    if what not in {'class', 'exception'} or not isinstance(obj, type):
        return None
    if isinstance(obj, enum.EnumMeta):
        restored = '(*values)'
    else:
        init = hidden_init(obj)
        if init is None:
            return None
        restored = init_signature(app, init)
    typehints_process_signature(app, what, name, obj, options, signature, return_annotation)
    return restored, None


def constructor_for_types(cls: type) -> str:
    """Which constructor ``sphinx-autodoc-typehints`` reads a class's parameter types from.

    The library reads them from the constructor :func:`inspect.signature` would
    choose, so a pass-through ``__new__`` defined beside the ``__init__`` wins,
    and a class docstring's parameter list loses its types: ``strict``,
    ``store`` and ``timeout`` on the reassembly classes, ``fout`` and the rest on
    the flow-tracing ones, ``dict_`` on :class:`Info` (:issue:`1860`). The
    ``__init__`` that :func:`hidden_init` finds is read instead, as the releases
    before 3.14 read it.

    An overloaded ``__init__`` keeps the library's choice. Reading it would add an
    ``Overloads`` field to the class, which no release showed for these classes.

    Args:
        cls: The class being documented.

    Returns:
        ``'__init__'`` or ``'__new__'``.

    """
    chosen = typehints_constructor_name(cls)
    if chosen == '__new__':
        init = hidden_init(cls)
        if init is not None and not typing.get_overloads(init):
            return '__init__'
    return chosen


def read_constructor_types_from_init(app: 'Sphinx') -> None:  # pylint: disable=unused-argument
    """Have ``sphinx-autodoc-typehints`` choose constructors with :func:`constructor_for_types`.

    The library has no setting for the choice, so the modules of it that read the
    choice for the docstring types are pointed at this one.

    Args:
        app: Sphinx application.

    """
    for module in (typehints_docstring_handler, typehints_hints):
        # NB: read first, so a release that drops the name fails here rather
        # than gaining an attribute nothing reads.
        getattr(module, 'constructor_name')
        module.constructor_name = constructor_for_types


#: The private module of ``sphinx-autodoc-typehints`` defining
#: ``type_alias_namespace``, which the library does not export (see the ``NB`` on
#: its other private imports, at the top of this file).
TYPE_ALIAS_MODULE = 'sphinx_autodoc_typehints._resolve.aliases'
#: Its private modules that call ``type_alias_namespace``, each having imported it
#: by name, so :func:`index_type_entries` rebinds it in each.
TYPE_ALIAS_CALLERS = (
    'sphinx_autodoc_typehints._documented.hints',
    'sphinx_autodoc_typehints._documented.overloads',
    'sphinx_autodoc_typehints._signature.header.data_types',
)
#: The parameters of each function :func:`index_type_entries` wraps, as the pinned
#: releases define them.
TYPE_INDEX_PARAMETERS = {
    'type_alias_namespace': ('type_aliases', 'obj', 'module_prefix', 'env'),
    'note_object': ('self', 'name', 'objtype', 'node_id', 'aliased', 'location'),
    'clear_doc': ('self', 'docname'),
    'merge_domaindata': ('self', 'docnames', 'otherdata'),
}
#: The Python domain's ``type`` entries, as :func:`type_entries` took them: the
#: domain's ``objects``, under ``objects``, its size then, under ``size``, and the
#: entries in its order, under ``entries``. Emptied by any change to ``objects``
#: other than an appended entry.
TYPE_ENTRIES = {}  # type: Dict[str, Any]


class Overlay:
    """An object answering the given attributes itself, and any other from *target*.

    Args:
        target: The object answering every other attribute.
        **attributes: The attributes answered here.

    """

    def __init__(self, target: 'Any', **attributes: 'Any') -> None:
        vars(self).update(attributes, _target=target)

    def __getattr__(self, name: str) -> 'Any':
        return getattr(self._target, name)


def type_entries(objects: 'Dict[str, Any]') -> 'Dict[str, Any]':
    """The entries of the Python domain's *objects* whose ``objtype`` is ``type``, in its order.

    They are kept in :data:`TYPE_ENTRIES`, and taken afresh for other *objects* or
    for a size that :func:`index_note_object` did not record.

    Args:
        objects: The domain's ``objects``.

    Returns:
        The ``type`` entries, by name.

    """
    if TYPE_ENTRIES.get('objects') is not objects or TYPE_ENTRIES['size'] != len(objects):
        TYPE_ENTRIES.update(objects=objects, size=len(objects),
                            entries={name: entry for name, entry in objects.items() if entry.objtype == 'type'})
    return TYPE_ENTRIES['entries']


def index_type_alias_namespace(stock: 'Callable[..., Any]') -> 'Callable[..., Any]':
    """``type_alias_namespace``, handed the Python domain's ``type`` entries alone.

    Args:
        stock: The library's own ``type_alias_namespace``.

    Returns:
        *stock*, called with an environment whose Python domain's ``objects`` holds
        the :func:`type_entries` alone, and whose every other attribute is its own.

    """
    @functools.wraps(stock)
    def type_alias_namespace(type_aliases: 'Any', obj: 'Any', module_prefix: str,
                             env: 'Optional[BuildEnvironment]') -> 'Any':
        if env is None:
            return stock(type_aliases, obj, module_prefix, env)
        domain = env.domains.python_domain
        view = Overlay(env, domains=Overlay(env.domains, python_domain=Overlay(
            domain, objects=type_entries(domain.objects))))
        return stock(type_aliases, obj, module_prefix, view)
    return type_alias_namespace


def index_note_object(stock: 'Callable[..., None]') -> 'Callable[..., None]':
    """The Python domain's ``note_object``, keeping :data:`TYPE_ENTRIES` in step.

    An object new to the domain is appended to the domain's ``objects``, so a
    ``type`` one is appended to the entries too. Noting a known object again keeps
    its place there, and so empties :data:`TYPE_ENTRIES` instead, as does a size
    that a write bypassing this method changed.

    Args:
        stock: The domain's own method.

    Returns:
        *stock*, followed by the update.

    """
    @functools.wraps(stock)
    def note_object(self: 'PythonDomain', name: str, objtype: str, *args: 'Any', **kwargs: 'Any') -> None:
        objects = self.objects
        known, size = name in objects, len(objects)
        stock(self, name, objtype, *args, **kwargs)
        if TYPE_ENTRIES.get('objects') is not objects:
            return
        if known or TYPE_ENTRIES['size'] != size:
            TYPE_ENTRIES.clear()
            return
        TYPE_ENTRIES['size'] = len(objects)
        entry = objects.get(name)
        if entry is not None and entry.objtype == 'type':
            TYPE_ENTRIES['entries'][name] = entry
    return note_object


def clear_type_entries(stock: 'Callable[..., None]') -> 'Callable[..., None]':
    """A method removing or merging the Python domain's objects, emptying :data:`TYPE_ENTRIES` after it.

    Args:
        stock: The domain's own method.

    Returns:
        *stock*, followed by the emptying.

    """
    @functools.wraps(stock)
    def method(self: 'PythonDomain', *args: 'Any', **kwargs: 'Any') -> None:
        try:
            stock(self, *args, **kwargs)
        finally:
            TYPE_ENTRIES.clear()
    return method


def parameter_names(function: 'Any') -> 'Optional[Tuple[str, ...]]':
    """The names of *function*'s parameters, or :data:`None` for no function."""
    try:
        return tuple(inspect.signature(function).parameters)
    except (TypeError, ValueError):
        return None


# NB: needed only until tox-dev/sphinx-autodoc-typehints#1169 is fixed; then this
# and its helpers above come out (#3727).
def index_type_entries(app: 'Sphinx') -> None:  # pylint: disable=unused-argument
    """Hand ``sphinx-autodoc-typehints``' ``type_alias_namespace`` the ``type`` entries alone.

    The library calls it for every object autodoc documents, and it walks every
    object the Python domain holds so far for the few whose ``objtype`` is ``type``,
    so reading takes time quadratic in the objects documented (:issue:`3727`). It
    reads no other entry, so the index gives the stock answer after any change
    made through the domain methods it wraps, though not after a direct write to
    ``objects`` that keeps its size.

    Unlike the imports of the library's private modules above, this fails soft: a
    release that moves one of these names, or changes its parameters from
    :data:`TYPE_INDEX_PARAMETERS`, leaves every function stock, and the build log
    says why.

    Args:
        app: Sphinx application.

    """
    log = sphinx_logging.getLogger(__name__)
    try:
        stock = importlib.import_module(TYPE_ALIAS_MODULE).type_alias_namespace
        callers = [importlib.import_module(name) for name in TYPE_ALIAS_CALLERS]
    except (ImportError, AttributeError) as exc:
        log.info('type_alias_namespace left unindexed: %s', exc)
        return
    bound = [getattr(module, 'type_alias_namespace', None) for module in callers]
    if all(getattr(function, '__wrapped__', None) is stock for function in bound):
        return  # indexed already, by an earlier build in this process
    methods = {name: getattr(PythonDomain, name, None) for name in ('note_object', 'clear_doc', 'merge_domaindata')}
    found = {name: parameter_names(function) for name, function in (('type_alias_namespace', stock), *methods.items())}
    unbound = [name for name, function in zip(TYPE_ALIAS_CALLERS, bound) if function is not stock]
    if unbound:
        reason = f'{", ".join(unbound)} no longer import it'
    elif found != TYPE_INDEX_PARAMETERS:
        reason = f'the parameters are now {found!r}'
    elif not isinstance(inspect.getattr_static(PythonDomain, 'objects', None), property):
        reason = 'PythonDomain.objects is no longer a property'
    else:
        reason = ''
    if reason:
        log.info('type_alias_namespace left unindexed: %s', reason)
        return
    indexed = index_type_alias_namespace(stock)
    for module in callers:
        module.type_alias_namespace = indexed
    PythonDomain.note_object = index_note_object(methods['note_object'])
    PythonDomain.clear_doc = clear_type_entries(methods['clear_doc'])
    PythonDomain.merge_domaindata = clear_type_entries(methods['merge_domaindata'])


class DropTableWrapperIds(SphinxPostTransform):
    """Take a wrapped table's ids off the ``table-wrapper`` container furo adds.

    furo wraps each table in a container so it can scroll, and copies every
    attribute of the table onto it, ``ids`` included. A titled ``list-table``
    carries an id, so the page carried that id on the wrapper as well as on the
    table -- the titled tables on ``const/reg.html`` (:issue:`1861`). The table
    keeps its ids, so a reference to it still lands on it.

    """

    formats = ('html',)
    #: After furo's own wrapper transform, at the default 500.
    default_priority = 510

    def run(self, **kwargs: 'Any') -> None:
        for container in self.document.findall(nodes.container):
            if 'table-wrapper' not in container['classes']:
                continue
            inner = {id_ for child in container.children if isinstance(child, nodes.table)
                     for id_ in child['ids']}
            container['ids'] = [id_ for id_ in container['ids'] if id_ not in inner]


class MergingListTable(ListTable):
    """``list-table``, whose ``:merge-leading:`` flag merges an empty cell into the one above.

    In a body row, the empty cells from the first column up to its first cell with
    content each join the cell above them, which spans one row more (``morerows``),
    and are removed. The header rows, the first body row and a row with no cell of
    content keep every cell. The rows keep the ``list-table`` syntax, so a table
    opts in by the flag alone (:issue:`3321`).

    The flag refuses ``:stub-columns:``, as the HTML writer finds a stub by the
    position of a cell in its row, which a removed cell shifts.

    """

    option_spec = {**ListTable.option_spec, 'merge-leading': directives.flag}

    def run(self) -> 'List[nodes.Node]':
        """Build the table, and merge its cells under ``:merge-leading:``.

        Returns:
            What ``list-table`` returns, the table merged.

        Raises:
            docutils.parsers.rst.DirectiveError: If the flag is given with
                ``:stub-columns:``.

        """
        if 'merge-leading' in self.options and self.options.get('stub-columns'):
            raise self.error(f'"{self.name}" cannot take both :merge-leading: and :stub-columns:')
        result = super().run()
        if 'merge-leading' in self.options:
            for table in result:
                if isinstance(table, nodes.table):
                    self.merge_leading(table)
        return result

    @staticmethod
    def merge_leading(table: 'nodes.table') -> None:
        """Merge each body row's empty leading cells into the cells above them.

        Args:
            table: The table ``list-table`` built.

        """
        # NB: the table's own body alone, not one nested in a cell.
        bodies = [tbody for tgroup in table.children if isinstance(tgroup, nodes.tgroup)
                  for tbody in tgroup.children if isinstance(tbody, nodes.tbody)]
        for tbody in bodies:
            above = []  # type: List[nodes.Element]
            for row in tbody.children:
                entries = list(row.children)
                run = 0
                while run < len(above) and not entries[run].children:
                    run += 1
                if run == len(entries):
                    run = 0
                for entry, anchor in zip(entries[:run], above):
                    anchor['morerows'] = anchor.get('morerows', 0) + 1
                    row.remove(entry)
                above[run:] = entries[run:]


def link_pcap_module(app: 'Sphinx', doctree: 'document', docname: str) -> None:
    """Point each ``|pcap|_`` at the note labelled :data:`PCAP_MODULE_LABEL`.

    The target :data:`rst_epilog` gives ``|pcap|_`` is the label's bare anchor,
    since a hyperlink target can only name a URI or a target on the same page,
    and the note is on one page while the epilog is on all of them. The anchor
    is right on the note's own page; on every other page this prefixes it with
    the URI of the note's page, as the builder spells it from ``docname``
    (:issue:`1948`). A :rst:role:`ref` would resolve across pages without this,
    but renders its text as plain text rather than as the literal the other
    ``|pkg|_`` links are.

    Two kinds of builder are left to themselves. One whose URI for the note's
    page is itself a fragment, as singlehtml's ``#document-<docname>`` is, writes
    every page into one output, where the bare anchor already resolves and a
    second ``#`` would break it. One that raises :exc:`~sphinx.errors.NoUri` has
    no page for the note, as latex has not when its document set leaves the note
    out, so each link is replaced by its literal, as Sphinx replaces a
    cross-reference with no URI.

    Args:
        app: Sphinx application.
        doctree: The resolved doctree of ``docname``.
        docname: The document being written.

    """
    anchor = f'#{PCAP_MODULE_LABEL}'
    refs = [ref for ref in doctree.findall(nodes.reference) if ref.get('refuri') == anchor]
    if not refs:
        return
    target, labelid = app.env.domains.standard_domain.anonlabels.get(PCAP_MODULE_LABEL, ('', ''))
    if not target:
        sphinx_logging.getLogger(__name__).warning(
            'undefined label: %r, which |pcap|_ links to', PCAP_MODULE_LABEL, location=refs[0])
        return
    try:
        page = app.builder.get_relative_uri(docname, target)
    except NoUri:
        for ref in refs:
            ref.replace_self(ref.children)
        return
    if '#' in page:
        return
    for ref in refs:
        ref['refuri'] = f'{page}#{labelid}'
        ref['internal'] = True


#: The script that writes the Pages redirects (#3077).
PAGES_VERSIONS = pathlib.Path(__file__).resolve().parents[2] / 'util' / 'pages_versions.py'
#: The releases Read the Docs holds no build of, so the changelog links none (#3134):
#: the tags ``UNBUILT`` in ``PAGES_VERSIONS`` names, each ``v`` stripped, so the links
#: and the redirects leave out one set (#3144). The script runs by its path, as
#: nothing puts util/ on ``sys.path`` here.
UNBUILT_RELEASES = frozenset(tag[1:] for tag in runpy.run_path(str(PAGES_VERSIONS))['UNBUILT'])
#: A changelog entry's document, named for its release.
CHANGELOG_ENTRY = re.compile(r'changelog/(?P<release>\d+(?:\.\d+)*)')


#: The script that reads the code ledgers' ``WONTFIX`` tables (#3984), run by its
#: path as :data:`PAGES_VERSIONS` is.
WONTFIX_LEDGER = PAGES_VERSIONS.with_name('wontfix_ledger.py')


class WontfixLedger(SphinxDirective):
    """Render the code ledgers' ``WONTFIX`` entries, one table per registry.

    The rows are read from the ledgers as the page builds (:issue:`3984`), so the
    page holds no copy of them to drift from.

    """

    def run(self) -> 'List[nodes.Node]':
        script = runpy.run_path(str(WONTFIX_LEDGER))
        for path in sorted(script['LEDGERS'].glob('test_*_unit.py')):
            self.env.note_dependency(str(path))
        container = nodes.section()
        container.document = self.state.document
        nested_parse_with_titles(self.state, StringList(script['rst'](), str(WONTFIX_LEDGER)), container)
        return container.children


def link_release_docs(app: 'Sphinx', doctree: 'document') -> None:
    """Link each changelog entry to its release's documentation on Read the Docs.

    On the changelog's index, each link to an entry's page is followed by one to
    the release's build at ``/en/vX.Y.Z/``; on an entry's own page, a line under
    the title links it. The links are written as each page is read, so no ``.rst``
    source names a URL and a new entry is linked with no step of its own
    (:issue:`3134`). A release in :data:`UNBUILT_RELEASES` gets none.

    Args:
        app: Sphinx application.
        doctree: The doctree of the document just read.

    """
    docname = app.env.docname
    if docname == 'changelog':
        for xref in list(doctree.findall(addnodes.pending_xref)):
            entry = CHANGELOG_ENTRY.fullmatch(xref.get('reftarget', '').lstrip('/'))
            if xref.get('reftype') != 'doc' or entry is None or entry['release'] in UNBUILT_RELEASES:
                continue
            link = nodes.reference('', 'documentation', refuri=f"{READ_THE_DOCS}v{entry['release']}/")
            xref.parent.insert(xref.parent.index(xref) + 1, [nodes.Text(' · '), link])
        return
    entry = CHANGELOG_ENTRY.fullmatch(docname)
    section = next(doctree.findall(nodes.section), None)
    if entry is None or entry['release'] in UNBUILT_RELEASES or section is None:
        return
    link = nodes.reference('', 'Documentation of this release', refuri=f"{READ_THE_DOCS}v{entry['release']}/")
    section.insert(1, nodes.paragraph('', '', link))


def check_ieee_standards(app: 'Sphinx', config: 'Config') -> None:  # pylint: disable=unused-argument
    """Stop the build on an entry of :data:`IEEE_STANDARDS` of the wrong shape.

    A key is a designation :data:`IEEE_DESIGNATION` matches in full, and its URL is
    ``https://standards.ieee.org/ieee/<number>/<id>/``, the number being the key's.
    No two entries share an id, since an id opens one edition's page. A mistyped id
    of that shape is not caught here, and opens whichever standard holds it
    (:issue:`3168`).

    Args:
        app: Sphinx application.
        config: Sphinx configuration.

    Raises:
        ConfigError: Naming every entry of the wrong shape.

    """
    errors = []  # type: List[str]
    owners = {}  # type: Dict[str, str]
    for designation, url in IEEE_STANDARDS.items():
        match = IEEE_DESIGNATION.fullmatch(designation)
        page = None if match is None else re.fullmatch(
            rf"https://standards\.ieee\.org/ieee/{re.escape(match['number'])}/(?P<id>\d+)/", url)
        if page is None:
            errors.append(f'{designation!r} is no designation, or {url!r} is not its IEEE SA page')
        elif page['id'] in owners:
            errors.append(f'{designation!r} and {owners[page["id"]]!r} share the page {url!r}')
        else:
            owners[page['id']] = designation
    if errors:
        raise ConfigError('IEEE_STANDARDS in docs/source/conf.py: ' + '; '.join(errors))


class IEEEStandard(ReferenceRole):
    """The ``:ieee:`` role, which links an IEEE standard as :rst:role:`rfc` links an RFC.

    ``:ieee:`802.1Q-2022``` renders as **IEEE Std 802.1Q-2022**, linked to the page
    :data:`IEEE_STANDARDS` holds for that designation and indexed under *IEEE Std*,
    as :rst:role:`rfc` renders and indexes an RFC (:issue:`3168`). An explicit title,
    ``:ieee:`Bridges and Bridged Networks <802.1Q-2022>```, replaces the rendered
    text, as it does for :rst:role:`rfc` and the ``extlinks`` roles. There is no
    clause anchor, since the page holds none of the standard's text, so a clause
    follows the role: ``:ieee:`802.1Q-2022` clause 14.4``.

    A designation :data:`IEEE_STANDARDS` lacks raises
    :exc:`~sphinx.errors.SphinxError`, which stops the build. A reported error
    would not, since the builds do not pass ``-W``, and the link would be dead.

    """

    def run(self) -> 'tuple[List[nodes.Node], List[nodes.system_message]]':
        """Render the role.

        Returns:
            The index entry, its target and the link.

        Raises:
            SphinxError: If :data:`IEEE_STANDARDS` has no page for the designation.

        """
        url = IEEE_STANDARDS.get(self.target)
        if url is None:
            raise SphinxError(f'{self.get_location()}: {self.rawtext} names no designation of '
                              'IEEE_STANDARDS in docs/source/conf.py; add its IEEE SA page there')
        target_id = f"index-{self.env.new_serialno('index')}"
        index = addnodes.index(entries=[('single', f'IEEE Std; {self.target}', target_id, '', None)])
        target = nodes.target('', '', ids=[target_id])
        self.inliner.document.note_explicit_target(target)
        title = self.title if self.has_explicit_title else f'IEEE Std {self.target}'
        reference = nodes.reference('', '', internal=False, refuri=url, classes=['ieee'])
        reference += nodes.strong(title, title)
        return [index, target, reference], []


def follow_builtins_alias(app: 'Sphinx', modname: 'Optional[str]',  # pylint: disable=unused-argument
                          attribute: str) -> 'Optional[str]':
    """Keep viewcode on the module that binds a name whose object reports :mod:`builtins`.

    The ``BufferID`` aliases are subscripted ``Tuple``, and ``Tuple`` in
    :mod:`pcapkit.utilities.compat` is the builtin :class:`tuple`, so each alias
    reports ``__module__ == 'builtins'``. viewcode followed that, recorded a
    module with no source, and listed it in its module index, which then linked a
    ``builtins.html`` that is never written (:issue:`1863`).

    Args:
        app: Sphinx application.
        modname: The module the object is documented in.
        attribute: Its name there.

    Returns:
        ``modname`` for such an object, and :data:`None` for anything else, which
        leaves viewcode to follow it as usual.

    """
    if not modname:
        return None
    try:
        value = pkgutil.resolve_name(f'{modname}:{attribute}')
    except (ImportError, AttributeError, ValueError):
        return None
    return modname if getattr(value, '__module__', None) == 'builtins' else None


#: The navigation tree :func:`share_module_navigation` built for each directory of
#: viewcode's pages, by the directory of the page's URI and the arguments of the
#: ``toctree`` call. :func:`forget_module_navigation` empties it for each build.
MODULE_NAVIGATION = {}  # type: Dict[Tuple[str, Tuple[Tuple[str, Any], ...]], str]


def module_page_outside_toctrees(app: 'Sphinx', pagename: str) -> bool:
    """Whether *pagename* is one of viewcode's ``_modules`` pages and in no toctree.

    Args:
        app: Sphinx application.
        pagename: The page being written.

    Returns:
        :data:`False` for any other page, and for an environment without the
        records this reads.

    """
    all_docs = getattr(app.env, 'all_docs', None)
    includes = getattr(app.env, 'toctree_includes', None)
    if not pagename.startswith('_modules/') or all_docs is None or includes is None:
        return False
    return pagename not in all_docs and not any(pagename in children for children in includes.values())


def share_module_navigation(app: 'Sphinx', pagename: str, templatename: str,  # pylint: disable=unused-argument
                            context: 'Dict[str, Any]', doctree: 'Optional[document]') -> None:  # pylint: disable=unused-argument
    """Build the navigation tree once for each directory of viewcode's pages.

    furo renders the whole tree into every page (:issue:`3727`). A page in no
    toctree marks no entry ``current``, so its tree differs from another's only in
    its relative URIs, which depend on the directory of the page's URI alone. So
    the page's ``toctree`` answers each call from :data:`MODULE_NAVIGATION`, by
    directory and arguments, building the tree on the first call there. A page
    :func:`module_page_outside_toctrees` rejects keeps its own ``toctree``, as does
    a call whose arguments cannot key the cache.

    Args:
        app: Sphinx application.
        pagename: The page being written.
        templatename: Its template.
        context: Its template context, whose ``toctree`` is wrapped.
        doctree: Its doctree, which a viewcode page has none of.

    """
    toctree = context.get('toctree')
    if not callable(toctree) or not module_page_outside_toctrees(app, pagename):
        return
    directory = posixpath.dirname(app.builder.get_target_uri(pagename))

    def shared(**kwargs: 'Any') -> str:
        key = (directory, tuple(sorted(kwargs.items())))
        try:
            hash(key)
        except TypeError:  # an unhashable argument
            return toctree(**kwargs)
        if key not in MODULE_NAVIGATION:
            MODULE_NAVIGATION[key] = toctree(**kwargs)
        return MODULE_NAVIGATION[key]
    context['toctree'] = shared


def forget_module_navigation(app: 'Sphinx', env: 'BuildEnvironment') -> None:  # pylint: disable=unused-argument
    """Empty :data:`MODULE_NAVIGATION` once a build has read its documents, which can change the trees.

    Args:
        app: Sphinx application.
        env: Build environment.

    """
    MODULE_NAVIGATION.clear()


def read_own_enum_new(obj: type, name: str, *defargs: 'Any') -> 'Any':
    """Answer ``__new__`` on an enumeration with the one its own body defines.

    Once the members are built, :mod:`enum` and ``aenum`` both put the enum
    machinery's ``__new__`` on the class and keep the class body's own as
    ``_new_member_``. Without this getter, ``:special-members: __new__`` documents
    the machinery's constructor rather than the one a registry row is built with
    (:issue:`1940`).

    Args:
        obj: The enumeration class autodoc reads from.
        name: Attribute name.
        *defargs: Default, as for :func:`getattr`.

    Returns:
        The class body's own ``__new__`` for ``name == '__new__'`` when there is one,
        and otherwise what autodoc's own attribute getter answers.

    """
    if name == '__new__':
        own = vars(obj).get('_new_member_')
        func = getattr(own, '__func__', own)
        if getattr(func, '__qualname__', None) == f'{obj.__qualname__}.__new__':
            return func
    return safe_getattr(obj, name, *defargs)


def freeze_heap(app: 'Sphinx', *args: 'Any') -> None:  # pylint: disable=unused-argument
    """Collect the garbage, then freeze what survives out of the cycle collector's reach.

    Every full collection walks every object the collector tracks, and the build
    keeps the environment and its doctrees alive (:issue:`3727`); a later
    collection walks only what was made since the freeze. The doctree of the
    document read last is garbage by the next ``source-read``, so the collection
    here frees it first. What a freeze keeps and later becomes cyclic garbage is
    never freed.

    Args:
        app: Sphinx application.
        *args: The event's other arguments.

    """
    gc.collect()
    gc.freeze()


# NB: the ``TYPE_CHECKING`` names belong to ``bind_type_checking_names`` above,
# not to a hook that flips :data:`typing.TYPE_CHECKING` and reloads each module:
# the binding does the same per module, without mutating a global mid-build. Nor
# should a ``source-read`` handler print each document: on this project that is
# several thousand pages of build log.


def setup(app: 'Sphinx') -> None:
    # NB: after ``sphinx_autodoc_typehints``, whose ``env-before-read-docs``
    # handlers connect at the default 500; see ``bind_type_checking_names``.
    app.connect('env-before-read-docs', bind_type_checking_names, priority=600)
    app.connect('autodoc-skip-member', maybe_skip_member)
    # NB: before napoleon's ``autodoc-skip-member`` handler, which connects at the
    # default 500 and returns ``False`` for this hook; the first answer that is
    # not ``None`` is the one autodoc uses.
    app.connect('autodoc-skip-member', skip_enum_value_hook, priority=400)
    app.connect('builder-inited', read_constructor_types_from_init)
    # NB: below ``sphinx_autodoc_typehints``, which connects at the default 500 and
    # would otherwise win the tie on registration order -- conf.py's ``setup`` runs
    # after the extensions in ``extensions`` have been set up. Its signature is
    # the one this replaces.
    app.connect('autodoc-process-signature', restore_class_signature, priority=400)
    # NB: after the ``update_defvalue`` that autodoc's legacy documenters connect
    # at the default 500; the current ones preserve the defaults before emitting.
    app.connect('autodoc-before-process-signature', name_aliased_defaults, priority=600)
    # NB: after ``name_aliased_defaults``, which writes to the wrapper.
    app.connect('autodoc-before-process-signature', sign_wrapped_function, priority=700)
    app.connect('viewcode-follow-imported', follow_builtins_alias)
    # NB: before furo's ``html-page-context`` handler, which connects at the default
    # 500 and builds the page's navigation tree.
    app.connect('html-page-context', share_module_navigation, priority=400)
    app.connect('env-updated', forget_module_navigation)
    app.connect('builder-inited', index_type_entries)
    app.connect('source-read', freeze_heap)
    app.connect('env-updated', freeze_heap)
    app.add_post_transform(DropTableWrapperIds)
    app.add_directive('list-table', MergingListTable, override=True)
    app.add_directive('wontfix-ledger', WontfixLedger)
    app.connect('doctree-resolved', link_pcap_module)
    app.connect('doctree-read', resolve_builtins_exactly)
    app.connect('doctree-read', qualify_type_parameters)
    app.connect('doctree-read', link_release_docs)
    app.connect('config-inited', check_ieee_standards)
    app.add_role('ieee', IEEEStandard())
    # NB: either side of napoleon's ``autodoc-process-docstring`` handler, which
    # connects at the default 500.
    app.connect('autodoc-process-docstring', save_enum_member_docstring, priority=400)
    app.connect('autodoc-process-docstring', restore_enum_member_docstring, priority=600)
    # NB: napoleon looks its section parsers up afresh for every docstring it
    # parses, so replacing one on the class reaches every docstring of the build.
    GoogleDocstring._parse_warns_section = parse_warns_section  # pylint: disable=protected-access
    # NB: ``aenum``'s metaclass derives from the standard library's, and autodoc
    # picks a getter by :func:`isinstance` on the class it reads, so one covers both.
    app.add_autodoc_attrgetter(enum.EnumMeta, read_own_enum_new)
