# -*- coding: utf-8 -*-
"""The warning and log collectors the protocol tests share (#3649).

A collector that drops what it should keep fails no test that uses it to check
for silence, so each one's contract is pinned here: what it keeps, what it
drops, and when its list fills. They are :func:`tests._support.collect_protocol_warnings`,
:func:`~tests._support.collect_warnings`, :func:`~tests._support.collect_logs_and_warnings`,
:func:`~tests._support.collect_logged_and_caught` and :func:`tests.protocols._rebuild.reported`,
and the :class:`tests.protocols.application._tls.Collect` handler.

The module builds no packet and reads no capture.

"""
from __future__ import annotations

import logging
import unittest
import warnings

from tests._support import (collect_logged_and_caught, collect_logs_and_warnings,
                            collect_protocol_warnings, collect_warnings)
from tests.protocols._rebuild import reported
from tests.protocols.application._tls import Collect

#: Test tier (#1958): the warning and logging hooks, which can differ between interpreters.
__tier__ = 'ALL'


class CollectProtocolWarningsTests(unittest.TestCase):
    """:func:`~tests._support.collect_protocol_warnings` keeps the ProtocolWarnings alone."""

    def test_a_protocol_warning_is_kept_and_another_category_dropped(self) -> None:
        from pcapkit.utilities.warnings import ProtocolWarning

        with collect_protocol_warnings() as messages:
            warnings.warn('kept', ProtocolWarning)
            warnings.warn('dropped', UserWarning)
        self.assertEqual(messages, ['kept'])

    def test_the_list_fills_once_the_block_ends(self) -> None:
        from pcapkit.utilities.warnings import ProtocolWarning

        with collect_protocol_warnings() as messages:
            warnings.warn('kept', ProtocolWarning)
            self.assertEqual(messages, [])
        self.assertEqual(messages, ['kept'])

    def test_a_block_that_raises_leaves_the_list_empty(self) -> None:
        from pcapkit.utilities.warnings import ProtocolWarning

        with self.assertRaises(LookupError), collect_protocol_warnings() as messages:
            warnings.warn('lost', ProtocolWarning)
            raise LookupError
        self.assertEqual(messages, [])


class CollectWarningsTests(unittest.TestCase):
    """:func:`~tests._support.collect_warnings` keeps every category."""

    def test_every_category_is_kept_once_the_block_ends(self) -> None:
        from pcapkit.utilities.warnings import ProtocolWarning

        with collect_warnings() as messages:
            warnings.warn('protocol', ProtocolWarning)
            warnings.warn('user', UserWarning)
            self.assertEqual(messages, [])
        self.assertEqual(messages, ['protocol', 'user'])

    def test_a_block_that_raises_leaves_the_list_empty(self) -> None:
        with self.assertRaises(LookupError), collect_warnings() as messages:
            warnings.warn('lost', UserWarning)
            raise LookupError
        self.assertEqual(messages, [])


class CollectLogsAndWarningsTests(unittest.TestCase):
    """:func:`~tests._support.collect_logs_and_warnings` keeps the log records, then the warnings."""

    def test_a_record_of_any_level_then_each_warning(self) -> None:
        logger = logging.getLogger('pcapkit')
        state = (logger.handlers, logger.level, logger.propagate)
        with collect_logs_and_warnings() as messages:
            warnings.warn('loud', UserWarning)
            logger.debug('quiet')
            self.assertEqual(messages, [])
        self.assertEqual(messages, ['DEBUG: quiet', 'warned: loud'])
        self.assertEqual((logger.handlers, logger.level, logger.propagate), state)

    def test_a_block_that_raises_leaves_the_list_empty(self) -> None:
        with self.assertRaises(LookupError), collect_logs_and_warnings() as messages:
            logging.getLogger('pcapkit').warning('lost')
            raise LookupError
        self.assertEqual(messages, [])


class CollectLoggedAndCaughtTests(unittest.TestCase):
    """:func:`~tests._support.collect_logged_and_caught` keeps the records and the warnings apart."""

    def test_records_arrive_as_logged_and_warnings_as_raised(self) -> None:
        from pcapkit.utilities.warnings import ProtocolWarning

        with collect_logged_and_caught() as (logged, caught):
            logging.getLogger('pcapkit').warning('noted')
            self.assertEqual(logged, ['logged: noted'])
            warnings.warn('raised', ProtocolWarning)
        self.assertEqual(logged, ['logged: noted'])
        self.assertEqual([(item.category, str(item.message)) for item in caught], [(ProtocolWarning, 'raised')])


class ReportedTests(unittest.TestCase):
    """:func:`~tests.protocols._rebuild.reported` keeps the records as they arrive, then the warnings."""

    def test_records_arrive_as_logged_and_warnings_once_the_block_ends(self) -> None:
        with reported() as messages:
            logging.getLogger('pcapkit').warning('noted')
            warnings.warn('raised', UserWarning)
            self.assertEqual(messages, ['logged: noted'])
        self.assertEqual(messages, ['logged: noted', 'warned: raised'])

    def test_a_block_that_raises_keeps_the_records_alone(self) -> None:
        with self.assertRaises(LookupError), reported() as messages:
            logging.getLogger('pcapkit').warning('kept')
            warnings.warn('lost', UserWarning)
            raise LookupError
        self.assertEqual(messages, ['logged: kept'])


class CollectTests(unittest.TestCase):
    """:class:`~tests.protocols.application._tls.Collect` keeps a record of any level."""

    def test_a_debug_record_is_kept(self) -> None:
        logger = logging.getLogger('tests.test_warning_collectors_3649_unit')
        handler = Collect()
        logger.addHandler(handler)
        self.addCleanup(logger.removeHandler, handler)
        self.addCleanup(setattr, logger, 'propagate', logger.propagate)
        self.addCleanup(logger.setLevel, logger.level)
        logger.setLevel(logging.DEBUG)
        logger.propagate = False

        logger.debug('low')
        self.assertEqual([(record.levelno, record.getMessage()) for record in handler.records],
                         [(logging.DEBUG, 'low')])


if __name__ == '__main__':
    unittest.main()
