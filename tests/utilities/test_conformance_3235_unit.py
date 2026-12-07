# -*- coding: utf-8 -*-
"""A format or value rule refuses a construction and warns of a parse (GitHub issue #3235).

:func:`pcapkit.utilities.conformance.nonconforming` is what a reader calls where a value
breaks such a rule, and :func:`~pcapkit.utilities.conformance.anomalous` where no rule
covers an odd value, as ruled on #3234. Both read how the layer being read was built
from :data:`pcapkit.utilities.contextvars.constructing`, which these tests set directly:

* a parse (``None``) warns once and reads on;
* a rebuild (``'data'``) warns too, and is never refused;
* a construction (``'fields'``) is refused a rule's value and warned of an odd one;
* ``mimic``, which the caller passes where a mimic setting covers the site, accepts the
  value silently everywhere at ``'accept'``, a construction included (#3234 Q4), and
  refuses a parse and a construction at ``'refuse'`` (#3234 Q3).

The warning goes through :func:`~pcapkit.utilities.warnings.warn`, so
:class:`~pcapkit.utilities.warnings.hold_warnings` holds and replays it, and the
refusal is quiet under a :class:`~pcapkit.utilities.exceptions.CaughtByCaller` block,
as a next-layer fallback opens (#2588).
:mod:`tests.protocols.link.test_ppp_control_length_3235_unit` covers how
:class:`~pcapkit.protocols.protocol.Protocol` sets the context.

"""
from __future__ import annotations

import contextlib
import unittest
from typing import TYPE_CHECKING

from tests._support import reimport_once_per_class
from tests.protocols._rebuild import reported

if TYPE_CHECKING:
    from typing import Iterator, Optional

#: Test tier (#1958): the warning and exception hooks, and a context variable.
__tier__ = 'ALL'

#: The message every case reports.
MESSAGE = 'Proto: invalid field: 3'
#: What a warning reports, on the logger and the :mod:`warnings` channel.
WARNED = [f'logged: {MESSAGE}', f'warned: {MESSAGE}']
#: What a refusal outside a fallback reports, as any ProtocolError does.
REFUSED = [f'logged: ProtocolError: {MESSAGE}']


class ConformanceTests(unittest.TestCase):
    """Each way a layer is built, under each ``mimic``."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    @contextlib.contextmanager
    def built(self, how: 'Optional[str]') -> 'Iterator[None]':
        """Read as a layer built ``how``, as :data:`constructing` records it."""
        from pcapkit.utilities.contextvars import constructing

        token = constructing.set(how)  # type: ignore[arg-type]
        try:
            yield
        finally:
            constructing.reset(token)

    def outcome(self, name: str, how: 'Optional[str]', mimic: 'Optional[str]') -> 'tuple[str, list[str]]':
        """``'raised'`` or ``'read on'``, and what calling ``name`` reported."""
        from pcapkit.utilities import conformance
        from pcapkit.utilities.exceptions import ProtocolError

        with reported() as messages, self.built(how):
            try:
                getattr(conformance, name)(MESSAGE, mimic=mimic)
            except ProtocolError as error:
                self.assertEqual(str(error), MESSAGE)
                return 'raised', messages
        return 'read on', messages

    def assertTable(self, name: str, construction: 'tuple[str, list[str]]') -> None:  # pylint: disable=invalid-name
        """``name`` follows the shared table, with ``construction`` where no ``mimic`` is given."""
        cases = {
            (None, None): ('read on', WARNED),
            ('data', None): ('read on', WARNED),
            ('fields', None): construction,
            (None, 'accept'): ('read on', []),
            ('data', 'accept'): ('read on', []),
            ('fields', 'accept'): ('read on', []),
            (None, 'refuse'): ('raised', REFUSED),
            ('data', 'refuse'): ('read on', WARNED),
            ('fields', 'refuse'): ('raised', REFUSED),
        }
        for (how, mimic), expected in cases.items():
            with self.subTest(function=name, built=how, mimic=mimic):
                self.assertEqual(self.outcome(name, how, mimic), expected)

    def test_a_rule_refuses_a_construction(self) -> None:
        self.assertTable('nonconforming', ('raised', REFUSED))

    def test_an_odd_value_is_reported_on_a_construction_too(self) -> None:
        self.assertTable('anomalous', ('read on', WARNED))

    def test_the_warning_is_a_protocol_warning(self) -> None:
        import warnings

        from pcapkit.utilities.conformance import anomalous, nonconforming
        from pcapkit.utilities.warnings import ProtocolWarning

        for report in (nonconforming, anomalous):
            with self.subTest(function=report.__name__):
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    report(MESSAGE)
                self.assertEqual([(item.category, str(item.message)) for item in caught],
                                 [(ProtocolWarning, MESSAGE)])

    def test_a_held_warning_is_replayed_or_dropped_with_its_block(self) -> None:
        from pcapkit.utilities.conformance import nonconforming
        from pcapkit.utilities.warnings import hold_warnings

        for discard, expected in ((False, WARNED), (True, [])):
            with self.subTest(discard=discard):
                with reported() as messages:
                    with hold_warnings() as held:
                        nonconforming(MESSAGE)
                        self.assertEqual(messages, [])
                        held.discard = discard
                self.assertEqual(messages, expected)

    def test_the_refusal_is_quiet_under_a_fallback(self) -> None:
        from pcapkit.utilities.conformance import nonconforming
        from pcapkit.utilities.exceptions import CaughtByCaller, ProtocolError

        with reported() as messages, self.built('fields'), CaughtByCaller(ProtocolError):
            with self.assertRaises(ProtocolError):
                nonconforming(MESSAGE)
        self.assertEqual(messages, [])


if __name__ == '__main__':
    unittest.main()
