# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.pop3.protocol.POP3` Constant Enumerations
======================================================================================

.. module:: pcapkit.const.pop3

This module contains all constant enumerations of
:class:`~pcapkit.protocols.application.pop3.protocol.POP3` implementations. Available
enumerations include:

.. list-table::

   * - :class:`POP3_Command <pcapkit.const.pop3.command.Command>`
     - POP3 Commands [*]_
   * - :class:`POP3_ResponseCode <pcapkit.const.pop3.response_code.ResponseCode>`
     - POP3 Response Codes [*]_

.. [*] https://www.rfc-editor.org/rfc/rfc1939#section-9
.. [*] https://www.iana.org/assignments/pop3-extension-mechanism/pop3-extension-mechanism.xhtml#pop3-extension-mechanism-2

"""

from typing import TYPE_CHECKING

from pcapkit.utilities.importlib import lazy_exports

if TYPE_CHECKING:
    from pcapkit.const.pop3.command import Command as POP3_Command
    from pcapkit.const.pop3.response_code import ResponseCode as POP3_ResponseCode

__all__ = ['POP3_Command', 'POP3_ResponseCode']

__getattr__, __dir__ = lazy_exports(__name__, globals(), {
    'POP3_Command': ('command', 'Command'),
    'POP3_ResponseCode': ('response_code', 'ResponseCode'),
})
