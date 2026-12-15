# -*- coding: utf-8 -*-
"""Unit tests for the pycrate-sourced crawlers of the AP family's other members (#3012).

Each member's ``procedure_code`` and ``protocol_ie`` crawlers subclass
:mod:`pcapkit.vendor.ngap`'s and name their own specification by ``ASN1``;
:mod:`tests.vendor.test_vendor_ngap_unit` covers NGAP's. Like those, they only
import |pycrate|_, so nothing here fetches anything.

.. |pycrate| replace:: ``pycrate``
.. _pycrate: https://github.com/pycrate-org/pycrate

"""
from __future__ import annotations

import importlib
import importlib.util
import pathlib
import sys
import unittest
from unittest import mock

#: Test tier (#1958): as tests/vendor/test_vendor_ngap_unit.py, the crawlers are pure
#: Python over an optional dependency.
__tier__ = 'LATEST'

HAS_PYCRATE = importlib.util.find_spec('pycrate_asn1dir') is not None

#: Each member's package under :mod:`pcapkit.vendor`, and its module under ``pycrate_asn1dir``.
MEMBERS = {
    's1ap': 'S1AP', 'rua': 'RUA', 'hnbap': 'HNBAP', 'nbap': 'NBAP', 'x2ap': 'X2AP', 'sabp': 'SABP',
    'rna': 'RNA', 'm2ap': 'M2AP', 'm3ap': 'M3AP', 'xwap': 'XwAP', 'xnap': 'XnAP', 'f1ap': 'F1AP',
    'e1ap': 'E1AP', 'e2ap': 'E2AP',
}
#: Each crawler's module and class.
CRAWLERS = (('procedure_code', 'ProcedureCode'), ('protocol_ie', 'ProtocolIE'))
REPO = pathlib.Path(__file__).resolve().parents[2]


def _crawler(package: str, module: str, name: str) -> 'type':
    return getattr(importlib.import_module(f'pcapkit.vendor.{package}.{module}'), name)


class APFamilyVendorTests(unittest.TestCase):
    """What needs no |pycrate|_."""

    def test_each_crawler_subclasses_ngaps_and_names_its_specification(self) -> None:
        for package, asn1 in MEMBERS.items():
            for module, name in CRAWLERS:
                with self.subTest(package=package, crawler=name):
                    crawler = _crawler(package, module, name)
                    self.assertTrue(issubclass(crawler, _crawler('ngap', module, name)))
                    self.assertEqual(crawler.ASN1, asn1)

    def test_request_reports_the_missing_optional_dependency(self) -> None:
        for package, asn1 in MEMBERS.items():
            for module, name in CRAWLERS:
                with self.subTest(package=package, crawler=name):
                    crawler = object.__new__(_crawler(package, module, name))  # type: ignore[misc]
                    with mock.patch.dict(sys.modules, {f'pycrate_asn1dir.{asn1}': None}):
                        with self.assertRaises(ImportError) as caught:
                            crawler._request()
                    self.assertIn(f'pycrate_asn1dir.{asn1}', str(caught.exception))
                    self.assertIn('pypcapkit[asn1]', str(caught.exception))
                    self.assertIn('#880', str(caught.exception))
                    self.assertIsInstance(caught.exception.__cause__, ImportError)


@unittest.skipUnless(HAS_PYCRATE, "the optional 'pycrate' dependency is not installed")
class APFamilyVendorCrawlerTests(unittest.TestCase):
    """:meth:`_request` against the real, installed |pycrate|_ package."""

    def test_requests_are_unique_ascending_and_disjoint(self) -> None:
        for package in MEMBERS:
            with self.subTest(package=package):
                found = []
                for module, name in CRAWLERS:
                    entries = object.__new__(_crawler(package, module, name))._request()  # type: ignore[misc]
                    self.assertTrue(entries)
                    names = [entry[0] for entry in entries]
                    values = [entry[1] for entry in entries]
                    self.assertEqual(len(names), len(set(names)), 'pycrate named a duplicate identifier')
                    self.assertEqual(values, sorted(set(values)), 'values repeat or are out of order')
                    self.assertEqual(entries, object.__new__(_crawler(package, module, name))._request())
                    found.append(set(names))
                self.assertEqual(found[0] & found[1], set())

    def test_context_renders_the_generated_file_byte_for_byte(self) -> None:
        for package in MEMBERS:
            for module, name in CRAWLERS:
                with self.subTest(package=package, crawler=name):
                    cls = _crawler(package, module, name)
                    crawler = object.__new__(cls)  # type: ignore[misc]
                    crawler.NAME = cls.__name__
                    crawler.DOCS = cls.__doc__
                    rendered = crawler.context(crawler._request()).strip()
                    on_disk = (REPO / 'pcapkit' / 'const' / package / f'{module}.py').read_text().strip()
                    self.assertEqual(rendered, on_disk)


if __name__ == '__main__':
    unittest.main()
