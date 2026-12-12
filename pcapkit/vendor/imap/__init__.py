# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.imap.protocol.IMAP` Vendor Crawlers
================================================================================

.. module:: pcapkit.vendor.imap

This module contains all vendor crawlers of
:class:`~pcapkit.protocols.application.imap.protocol.IMAP` implementations. Available
enumerations include:

.. list-table::

   * - :class:`IMAP_Command <pcapkit.vendor.imap.command.Command>`
     - IMAP Commands [*]_
   * - :class:`IMAP_ResponseCode <pcapkit.vendor.imap.response_code.ResponseCode>`
     - IMAP Response Codes [*]_

.. [*] https://www.rfc-editor.org/rfc/rfc9051#section-6
.. [*] https://www.iana.org/assignments/imap-response-codes/imap-response-codes.xhtml#imap-response-codes-1

"""

from pcapkit.vendor.imap.command import Command as IMAP_Command
from pcapkit.vendor.imap.response_code import ResponseCode as IMAP_ResponseCode

__all__ = ['IMAP_Command', 'IMAP_ResponseCode']
