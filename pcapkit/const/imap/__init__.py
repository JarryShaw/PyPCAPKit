# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.imap.protocol.IMAP` Constant Enumerations
======================================================================================

.. module:: pcapkit.const.imap

This module contains all constant enumerations of
:class:`~pcapkit.protocols.application.imap.protocol.IMAP` implementations. Available
enumerations include:

.. list-table::

   * - :class:`IMAP_Command <pcapkit.const.imap.command.Command>`
     - IMAP Commands [*]_
   * - :class:`IMAP_ResponseCode <pcapkit.const.imap.response_code.ResponseCode>`
     - IMAP Response Codes [*]_

.. [*] https://www.rfc-editor.org/rfc/rfc9051#section-6
.. [*] https://www.iana.org/assignments/imap-response-codes/imap-response-codes.xhtml#imap-response-codes-1

"""

from typing import TYPE_CHECKING

from pcapkit.utilities.importlib import lazy_exports

if TYPE_CHECKING:
    from pcapkit.const.imap.command import Command as IMAP_Command
    from pcapkit.const.imap.response_code import ResponseCode as IMAP_ResponseCode

__all__ = ['IMAP_Command', 'IMAP_ResponseCode']

__getattr__, __dir__ = lazy_exports(__name__, globals(), {
    'IMAP_Command': ('command', 'Command'),
    'IMAP_ResponseCode': ('response_code', 'ResponseCode'),
})
