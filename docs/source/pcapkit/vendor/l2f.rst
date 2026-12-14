=================================================================
:class:`~pcapkit.protocols.link.l2f.protocol.L2F` Vendor Crawlers
=================================================================

.. module:: pcapkit.vendor.l2f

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

.. versionadded:: 1.12.0

.. note::

   The crawlers do not crawl: they read a ``DATA`` literal and define no ``LINK``
   (:ref:`const-vendor-pairing`), since :rfc:`2341` requests no IANA registry
   for the codes it defines.

L2F Protocol Types
==================

.. module:: pcapkit.vendor.l2f.protocol

Generates :class:`pcapkit.const.l2f.protocol.Protocol`.

.. autoclass:: pcapkit.vendor.l2f.protocol.Protocol
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.l2f.protocol.DATA
   :no-value:

L2F Management Message Types
============================

.. module:: pcapkit.vendor.l2f.message_type

Generates :class:`pcapkit.const.l2f.message_type.MessageType`.

.. autoclass:: pcapkit.vendor.l2f.message_type.MessageType
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.l2f.message_type.DATA
   :no-value:

L2F_CONF Sub-Options
====================

.. module:: pcapkit.vendor.l2f.conf_suboption

Generates :class:`pcapkit.const.l2f.conf_suboption.ConfSuboption`.

.. autoclass:: pcapkit.vendor.l2f.conf_suboption.ConfSuboption
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.l2f.conf_suboption.DATA
   :no-value:

L2F_OPEN Sub-Options
====================

.. module:: pcapkit.vendor.l2f.open_suboption

Generates :class:`pcapkit.const.l2f.open_suboption.OpenSuboption`.

.. autoclass:: pcapkit.vendor.l2f.open_suboption.OpenSuboption
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.l2f.open_suboption.DATA
   :no-value:

L2F_CLOSE Sub-Options
=====================

.. module:: pcapkit.vendor.l2f.close_suboption

Generates :class:`pcapkit.const.l2f.close_suboption.CloseSuboption`.

.. autoclass:: pcapkit.vendor.l2f.close_suboption.CloseSuboption
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.l2f.close_suboption.DATA
   :no-value:

L2F Authentication Types
========================

.. module:: pcapkit.vendor.l2f.auth_type

Generates :class:`pcapkit.const.l2f.auth_type.AuthType`.

.. autoclass:: pcapkit.vendor.l2f.auth_type.AuthType
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.l2f.auth_type.DATA
   :no-value:

L2F_CLOSE Reasons
=================

.. module:: pcapkit.vendor.l2f.close_reason

Generates :class:`pcapkit.const.l2f.close_reason.CloseReason`.

.. autoclass:: pcapkit.vendor.l2f.close_reason.CloseReason
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.l2f.close_reason.DATA
   :no-value:

.. rubric:: Footnotes

.. [*] https://www.rfc-editor.org/rfc/rfc2341#section-4.2.4
.. [*] https://www.rfc-editor.org/rfc/rfc2341#section-4.4
.. [*] https://www.rfc-editor.org/rfc/rfc2341#section-4.4.2
.. [*] https://www.rfc-editor.org/rfc/rfc2341#section-4.4.4
.. [*] https://www.rfc-editor.org/rfc/rfc2341#section-4.4.5
.. [*] https://www.rfc-editor.org/rfc/rfc2341#section-4.4.4
.. [*] https://www.rfc-editor.org/rfc/rfc2341#section-4.4.5
