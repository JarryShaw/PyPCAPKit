# -*- coding: utf-8 -*-
"""``from_data`` and a data-model item refuse a key their builder never reads (#4079), on octets built here.

The runtime module reaches the refusals through the sample captures; these build
their own octets, and run the arms no capture takes: a family whose fields
cannot be known, an item for a builder whose models cannot be, and a builder
whose first parameter is no ``self``.

"""
from __future__ import annotations

import unittest
import warnings
from unittest import mock

#: Test tier (#1958): a few cases per helper, no sweep.
__tier__ = 'LATEST'


class UnreadKeyUnitTests(unittest.TestCase):
    """A key no field names is refused; where the fields cannot be known, every key is taken."""

    def test_from_data_refuses_an_unread_key(self) -> None:
        """``from_data`` builds a parse's keys and refuses a misspelt one."""
        from pcapkit.protocols.transport.tcp import TCP
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            built = TCP.from_fields(srcport=1, dstport=2)
            parsed = TCP(built.data).info.to_dict()
            self.assertEqual(bytes(TCP.from_data(parsed).data), bytes(built.data))
            with self.assertRaisesRegex(UnexpectedKeyword, r"^TCP: unexpected key\(s\) of data: 'srcprot'"):
                TCP.from_data({**parsed, 'srcprot': 5})

    def test_item_refuses_an_unread_key(self) -> None:
        """A data-model item holding a key no field names is refused, as the same key in a mapping is."""
        from pcapkit.const.tcp.option import Option as Enum_Option
        from pcapkit.protocols.transport.tcp import TCP
        from pcapkit.protocols.transport.tcp.data import Option
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        mss = Enum_Option.Maximum_Segment_Size
        fields = {'kind': mss, 'length': 4, 'mss': 1460}
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            self.assertEqual(TCP.from_fields(options=[(mss, Option.from_dict(fields))]).data[20:].hex(), '020405b4')
            with self.assertRaisesRegex(UnexpectedKeyword, r"^TCP: \[OptNo 2\] unexpected keyword\(s\): 'bogus'"):
                TCP.from_fields(options=[(mss, Option.from_dict({**fields, 'bogus': 1}))])

    def test_family_fields_unknown(self) -> None:
        """``Data`` itself, a class outside it, and a family one of whose fields cannot be known name none."""
        from pcapkit.corekit.infoclass import Info
        from pcapkit.protocols.data import Data
        from pcapkit.protocols.protocol import _family_fields
        from pcapkit.protocols.transport.tcp.data import TCP as Data_TCP

        self.assertIsNone(_family_fields(Data))
        self.assertIsNone(_family_fields(Info))
        self.assertIn('srcport', _family_fields(Data_TCP))
        # NOTE: A model's fields cannot be known where its module's code cannot be read, as a bytecode install.
        with mock.patch('pcapkit.protocols.protocol._fields_of', return_value=None):
            self.assertIsNone(_family_fields(Data_TCP))

    def test_keyword_defaults_drop_a_bound_self_alone(self) -> None:
        """A bound builder's ``self`` is dropped before the positional count; a keyword-only first one is kept."""
        from pcapkit.protocols.protocol import _keyword_defaults

        def method(self: object, code: int, opt: object = None, *, mss: int = 0) -> None:
            """A builder taking ``self``."""

        def keywords(*, mss: int = 0, kind: int = 2) -> None:
            """A builder taking keywords alone."""

        self.assertEqual(dict(_keyword_defaults(method, 2, True)), {'mss': 0})
        self.assertEqual(dict(_keyword_defaults(method, 2, False)), {'opt': None, 'mss': 0})
        self.assertEqual(dict(_keyword_defaults(keywords, 0, True)), {'mss': 0, 'kind': 2})

    def test_fill_item_takes_every_key_where_the_models_cannot_be_known(self) -> None:
        """An item for a builder whose models cannot be known is handed on as given, no default added."""
        from pcapkit.corekit.infoclass import Info
        from pcapkit.protocols.application.httpv2.protocol import HTTPv2

        proto = object.__new__(HTTPv2)
        self.assertGreater(set(proto._fill_item(proto._make_http_data, {'data': b'ab'}, positional=0)), {'data'})
        with mock.patch('pcapkit.protocols.protocol._model_fields', return_value=None):
            filled = proto._fill_item(proto._make_http_data, {'data': b'ab'}, positional=0)
        self.assertIsInstance(filled, Info)
        self.assertEqual(dict(filled), {'data': b'ab'})


if __name__ == '__main__':
    unittest.main()
