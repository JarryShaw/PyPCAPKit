# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.nntp.protocol.NNTP` Vendor Crawlers
================================================================================

.. module:: pcapkit.vendor.nntp

This module contains all vendor crawlers of
:class:`~pcapkit.protocols.application.nntp.protocol.NNTP` implementations. Available
enumerations include:

.. list-table::

   * - :class:`NNTP_Command <pcapkit.vendor.nntp.command.Command>`
     - NNTP Commands [*]_
   * - :class:`NNTP_ResponseCode <pcapkit.vendor.nntp.response_code.ResponseCode>`
     - NNTP Response Codes [*]_

.. [*] https://www.rfc-editor.org/rfc/rfc3977#appendix-B
.. [*] https://www.rfc-editor.org/rfc/rfc3977#appendix-C

"""

from pcapkit.vendor.nntp.command import Command as NNTP_Command
from pcapkit.vendor.nntp.response_code import ResponseCode as NNTP_ResponseCode

__all__ = ['NNTP_Command', 'NNTP_ResponseCode']
