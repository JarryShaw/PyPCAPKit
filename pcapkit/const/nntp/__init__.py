# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.nntp.protocol.NNTP` Constant Enumerations
======================================================================================

.. module:: pcapkit.const.nntp

This module contains all constant enumerations of
:class:`~pcapkit.protocols.application.nntp.protocol.NNTP` implementations. Available
enumerations include:

.. list-table::

   * - :class:`NNTP_Command <pcapkit.const.nntp.command.Command>`
     - NNTP Commands [*]_
   * - :class:`NNTP_ResponseCode <pcapkit.const.nntp.response_code.ResponseCode>`
     - NNTP Response Codes [*]_

.. [*] https://www.rfc-editor.org/rfc/rfc3977#appendix-B
.. [*] https://www.rfc-editor.org/rfc/rfc3977#appendix-C

"""

from typing import TYPE_CHECKING

from pcapkit.utilities.importlib import lazy_exports

if TYPE_CHECKING:
    from pcapkit.const.nntp.command import Command as NNTP_Command
    from pcapkit.const.nntp.response_code import ResponseCode as NNTP_ResponseCode

__all__ = ['NNTP_Command', 'NNTP_ResponseCode']

__getattr__, __dir__ = lazy_exports(__name__, globals(), {
    'NNTP_Command': ('command', 'Command'),
    'NNTP_ResponseCode': ('response_code', 'ResponseCode'),
})
