# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.link.l2f.protocol.L2F` Vendor Crawlers
=======================================================================

.. module:: pcapkit.vendor.l2f

This module contains all vendor crawlers of
:class:`~pcapkit.protocols.link.l2f.protocol.L2F` implementations. Available
enumerations include:

.. list-table::

   * - :class:`L2F_Protocol <pcapkit.vendor.l2f.protocol.Protocol>`
     - L2F Protocol Types [*]_
   * - :class:`L2F_MessageType <pcapkit.vendor.l2f.message_type.MessageType>`
     - L2F Management Message Types [*]_
   * - :class:`L2F_ConfSuboption <pcapkit.vendor.l2f.conf_suboption.ConfSuboption>`
     - L2F_CONF Sub-Options [*]_
   * - :class:`L2F_OpenSuboption <pcapkit.vendor.l2f.open_suboption.OpenSuboption>`
     - L2F_OPEN Sub-Options [*]_
   * - :class:`L2F_CloseSuboption <pcapkit.vendor.l2f.close_suboption.CloseSuboption>`
     - L2F_CLOSE Sub-Options [*]_
   * - :class:`L2F_AuthType <pcapkit.vendor.l2f.auth_type.AuthType>`
     - L2F Authentication Types [*]_
   * - :class:`L2F_CloseReason <pcapkit.vendor.l2f.close_reason.CloseReason>`
     - L2F_CLOSE Reasons [*]_

.. [*] https://www.rfc-editor.org/rfc/rfc2341#section-4.2.4
.. [*] https://www.rfc-editor.org/rfc/rfc2341#section-4.4
.. [*] https://www.rfc-editor.org/rfc/rfc2341#section-4.4.2
.. [*] https://www.rfc-editor.org/rfc/rfc2341#section-4.4.4
.. [*] https://www.rfc-editor.org/rfc/rfc2341#section-4.4.5
.. [*] https://www.rfc-editor.org/rfc/rfc2341#section-4.4.4
.. [*] https://www.rfc-editor.org/rfc/rfc2341#section-4.4.5

"""

from pcapkit.vendor.l2f.auth_type import AuthType as L2F_AuthType
from pcapkit.vendor.l2f.close_reason import CloseReason as L2F_CloseReason
from pcapkit.vendor.l2f.close_suboption import CloseSuboption as L2F_CloseSuboption
from pcapkit.vendor.l2f.conf_suboption import ConfSuboption as L2F_ConfSuboption
from pcapkit.vendor.l2f.message_type import MessageType as L2F_MessageType
from pcapkit.vendor.l2f.open_suboption import OpenSuboption as L2F_OpenSuboption
from pcapkit.vendor.l2f.protocol import Protocol as L2F_Protocol

__all__ = ['L2F_Protocol', 'L2F_MessageType', 'L2F_ConfSuboption', 'L2F_OpenSuboption',
           'L2F_CloseSuboption', 'L2F_AuthType', 'L2F_CloseReason']
