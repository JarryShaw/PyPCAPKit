# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.bgpv3.protocol.BGPv3` Constant Enumerations
========================================================================================

.. module:: pcapkit.const.bgpv3

This module contains all constant enumerations of
:class:`~pcapkit.protocols.application.bgpv3.protocol.BGPv3` implementations, which
reads those of :mod:`pcapkit.const.bgpv2` but for its OPEN Message Error
Subcodes. Available enumerations include:

.. list-table::

   * - :class:`BGPv3_OpenMessageError <pcapkit.const.bgpv3.open_message_error.OpenMessageError>`
     - BGP-3 OPEN Message Error Subcodes [*]_

.. [*] https://datatracker.ietf.org/doc/html/rfc1267#section-4.5

"""

from typing import TYPE_CHECKING

from pcapkit.utilities.importlib import lazy_exports

if TYPE_CHECKING:
    from pcapkit.const.bgpv3.open_message_error import OpenMessageError as BGPv3_OpenMessageError

__all__ = ['BGPv3_OpenMessageError']

__getattr__, __dir__ = lazy_exports(__name__, globals(), {
    'BGPv3_OpenMessageError': ('open_message_error', 'OpenMessageError'),
})
