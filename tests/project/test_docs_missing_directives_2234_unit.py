# -*- coding: utf-8 -*-
"""Pins the API entries of members whose docstring no directive would otherwise render (#2234).

* ``Protocol.context`` -- a public property of every protocol, listed on the
  ``Protocol`` autoclass and in the ``ProtocolBase`` property group beside its
  siblings.
* ``IPX._next_exthdr_depth`` -- an override of the
  ``Internet._next_exthdr_depth`` hook, which ``internet.rst`` documents, so the
  override is contract too.
* ``held_body`` and ``FlagsField`` in
  :mod:`pcapkit.protocols.misc.pcapng.schema`, and ``PACKET_FLAGS`` in
  :mod:`pcapkit.protocols.misc.pcapng.const` (#2896) -- listed beside the length
  callbacks, the option fields and the ``autodata`` constants respectively.
* ``TRUST_ANCHOR_SKI_HASHES`` and ``TRUST_ANCHOR_EXPERIMENTAL`` in
  :mod:`pcapkit.protocols.internet.icmpv6.const` (#3545) -- listed after
  ``SPARE_BITS``, each with the ``versionadded`` its siblings carry, and the
  ``MIMIC_RULES`` of :mod:`pcapkit.protocols.internet.icmpv6.mimic` (#4327) keeps
  its ``:no-value:``.

Each entry is checked as declared on its page and as naming a real object, the
textual precondition a plain (non-nitpicky) build would not notice losing.

"""

from __future__ import annotations

import importlib
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
API = ROOT / 'docs' / 'source' / 'pcapkit' / 'protocols'

#: The pcapng schema module, whose helpers ``pcapng.rst`` documents.
SCHEMA = 'pcapkit.protocols.misc.pcapng.schema'

#: The pcapng const module, whose constants ``pcapng.rst`` documents.
CONST = 'pcapkit.protocols.misc.pcapng.const'

#: The ICMPv6 const module, whose constants ``icmpv6.rst`` documents.
ICMPV6_CONST = 'pcapkit.protocols.internet.icmpv6.const'


def _block(text: 'str', directive: 'str') -> 'str':
    """The body of the top-level ``directive`` in ``text``, up to the next unindented line."""
    lines = text.splitlines()
    start = lines.index(directive)
    body = []
    for line in lines[start + 1:]:
        if line and not line[0].isspace():
            break
        body.append(line)
    return '\n'.join(body)


def _group(block: 'str', directive: 'str') -> 'list[str]':
    """The names of a grouped ``directive`` (e.g. ``py:property``) inside ``block``, options left out."""
    match = re.search(rf'^( *)\.\. {re.escape(directive)}:: (\S+)\n((?:\1 +[^:\s]\S*\n)*)', block + '\n', re.M)
    if match is None:
        return []
    return [match.group(2)] + match.group(3).split()


class ProtocolContextTests(unittest.TestCase):
    """``context`` is documented on ``Protocol`` and linked from ``ProtocolBase``."""

    text = (API / 'protocol.rst').read_text(encoding='utf-8')

    def test_protocol_autoclass_lists_context(self) -> 'None':
        """Listed after ``schema``, the property it follows in the class."""
        block = _block(self.text, '.. autoclass:: pcapkit.protocols.protocol.Protocol')
        self.assertIn('   .. autoproperty:: schema\n   .. autoproperty:: context\n', block)

    def test_protocolbase_group_lists_and_links_context(self) -> 'None':
        """In the property group, and linked to its ``Protocol`` entry."""
        block = _block(self.text, '.. autoclass:: pcapkit.protocols.protocol.ProtocolBase')
        self.assertIn('context', _group(block, 'py:property'))
        self.assertIn(':attr:`~Protocol.context`', block)

    def test_context_is_a_property_of_protocolbase(self) -> 'None':
        """The entry names a real property, defined where the group says."""
        from pcapkit.protocols.protocol import ProtocolBase  # pylint: disable=import-outside-toplevel
        self.assertIsInstance(ProtocolBase.__dict__.get('context'), property)


class IPXNextExthdrDepthTests(unittest.TestCase):
    """The ``_next_exthdr_depth`` override on ``IPX`` has an entry."""

    def test_ipx_autoclass_lists_the_override(self) -> 'None':
        """Listed on the ``IPX`` autoclass beside ``_make_data``."""
        text = (API / 'internet' / 'ipx.rst').read_text(encoding='utf-8')
        block = _block(text, '.. autoclass:: pcapkit.protocols.internet.ipx.protocol.IPX')
        self.assertIn('   .. automethod:: _next_exthdr_depth\n', block)

    def test_the_hook_it_overrides_is_documented(self) -> 'None':
        """The base hook has its own entry, which makes the override contract."""
        text = (API / 'internet' / 'internet.rst').read_text(encoding='utf-8')
        self.assertIn('   .. automethod:: _next_exthdr_depth\n', text)

    def test_ipx_defines_its_own_override(self) -> 'None':
        """The entry documents the method ``IPX`` defines, not an inherited one."""
        from pcapkit.protocols.internet.ipx.protocol import IPX  # pylint: disable=import-outside-toplevel
        self.assertIn('_next_exthdr_depth', IPX.__dict__)


class PCAPNGSchemaHelperTests(unittest.TestCase):
    """``held_body``, ``FlagsField`` and ``PACKET_FLAGS`` have entries on ``pcapng.rst``."""

    text = (API / 'misc' / 'pcapng.rst').read_text(encoding='utf-8')

    #: Each name, the module defining it, and the directive that documents it.
    ENTRIES = {
        'held_body': (SCHEMA, f'.. autofunction:: {SCHEMA}.held_body\n'),
        'FlagsField': (SCHEMA, f'.. autoclass:: {SCHEMA}.FlagsField\n   :members:\n   :show-inheritance:\n'),
        'PACKET_FLAGS': (CONST, f'.. autodata:: {CONST}.PACKET_FLAGS\n   :no-value:\n'),
    }

    def test_each_entry_is_declared(self) -> 'None':
        """Each directive appears once, with the options its siblings carry."""
        for name, (_, directive) in self.ENTRIES.items():
            with self.subTest(name=name):
                self.assertEqual(self.text.count(directive), 1)

    def test_each_entry_names_a_real_object(self) -> 'None':
        """Each documented name exists in its module."""
        for name, (module_name, _) in self.ENTRIES.items():
            with self.subTest(name=name):
                self.assertTrue(hasattr(importlib.import_module(module_name), name))


class ICMPv6TrustAnchorConstantTests(unittest.TestCase):
    """``TRUST_ANCHOR_SKI_HASHES`` and ``TRUST_ANCHOR_EXPERIMENTAL`` have entries on ``icmpv6.rst``."""

    text = (API / 'internet' / 'icmpv6.rst').read_text(encoding='utf-8')

    #: The constants, in the order the module defines them.
    NAMES = ('TRUST_ANCHOR_SKI_HASHES', 'TRUST_ANCHOR_EXPERIMENTAL')

    def test_each_entry_is_declared(self) -> 'None':
        """Listed once, between ``SPARE_BITS`` and ``CODE_REGISTRIES``, with no option of its own."""
        entries = ''.join(f'.. autodata:: {ICMPV6_CONST}.{name}\n' for name in ('SPARE_BITS', *self.NAMES,
                                                                                'CODE_REGISTRIES'))
        self.assertEqual(self.text.count(entries), 1)

    def test_mimic_table_keeps_its_option(self) -> 'None':
        """``MIMIC_RULES`` keeps ``:no-value:`` directly under it, so its table is not rendered."""
        self.assertEqual(self.text.count('.. autodata:: pcapkit.protocols.internet.icmpv6.mimic.MIMIC_RULES\n'
                                         '   :no-value:\n'), 1)

    def test_each_names_its_version(self) -> 'None':
        """Each doc comment ends in the ``versionadded`` its siblings carry."""
        source = (ROOT / 'pcapkit' / 'protocols' / 'internet' / 'icmpv6' / 'const.py').read_text(encoding='utf-8')
        for name in self.NAMES:
            with self.subTest(name=name):
                self.assertIn(f'#:\n#: .. versionadded:: 1.13.0\n{name} = ', source)
                self.assertTrue(hasattr(importlib.import_module(ICMPV6_CONST), name))


if __name__ == '__main__':
    unittest.main()
