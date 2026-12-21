# -*- coding: utf-8 -*-
"""#3545: every public class ICMPv6's data and schema modules define is in the module's ``__all__``.

That holds for the field classes too, ``NDOptionField`` and ``MLDv2RecordField``, as other
packages export theirs: ``mh.schema.MessageField``, ``ppp.schema.OptionListField``,
``pppoe.schema.TagListField`` and ``httpv2.schema.FrameField``. A private class, such as
``_ScapyListAhead``, is not exported, as no protocol package exports one.

"""

from __future__ import annotations

import inspect
import unittest

#: Test tier (#1958): one rule of one protocol, case by case.
__tier__ = 'LATEST'


class ExportTests(unittest.TestCase):
    """Each module's ``__all__`` against the classes it defines."""

    def test_every_public_class_is_exported(self) -> None:
        from pcapkit.protocols.internet.icmpv6 import data, schema

        for module in (data, schema):
            with self.subTest(module=module.__name__):
                defined = {name for name, value in vars(module).items()
                           if inspect.isclass(value) and value.__module__ == module.__name__}
                exported = list(module.__all__)
                self.assertEqual(sorted(name for name in defined - set(exported) if not name.startswith('_')), [])
                self.assertEqual(sorted(name for name in exported if name.startswith('_') or name not in defined),
                                 [])
                self.assertEqual(len(exported), len(set(exported)))

    def test_the_names_the_issue_lists(self) -> None:
        """The SEND and 6LoWPAN-ND classes #3545 adds, and the field classes."""
        from pcapkit.protocols.internet.icmpv6 import data, schema

        options = ['CGAOption', 'TrustAnchorOption', 'CertificateOption', 'AddressRegistrationOption',
                   'SixLoWPANContextOption', 'AuthoritativeBorderRouterOption', 'SixLoWPANCapabilityIndicationOption']
        self.assertEqual([name for name in ['CGAExtension', 'CGAParameters', *options] if name not in data.__all__],
                         [])
        self.assertEqual([name for name in [*options, 'NDOptionField', 'MLDv2RecordField']
                          if name not in schema.__all__], [])
        self.assertNotIn('_ScapyListAhead', schema.__all__)
