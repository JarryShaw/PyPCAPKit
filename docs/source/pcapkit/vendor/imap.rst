==================================================================================
:class:`~pcapkit.protocols.application.imap.protocol.IMAP` Vendor Crawlers
==================================================================================

.. module:: pcapkit.vendor.imap

.. list-table::

   * - :class:`IMAP_Command <pcapkit.vendor.imap.command.Command>`
     - IMAP Commands [*]_
   * - :class:`IMAP_ResponseCode <pcapkit.vendor.imap.response_code.ResponseCode>`
     - IMAP Response Codes [*]_

.. versionadded:: 1.11.0

.. note::

   The command crawler does not crawl. No registry lists the IMAP commands:
   :rfc:`3501` and :rfc:`9051` give them in their text, so they are
   transcribed into the ``DATA`` mapping of its module, and its class defines
   no ``LINK``.

IMAP Command
============

.. module:: pcapkit.vendor.imap.command

Generates :class:`pcapkit.const.imap.command.Command`.

.. autoclass:: pcapkit.vendor.imap.command.Command
   :show-inheritance:

IMAP Response Code
==================

.. module:: pcapkit.vendor.imap.response_code

Generates :class:`pcapkit.const.imap.response_code.ResponseCode`.

.. autoclass:: pcapkit.vendor.imap.response_code.ResponseCode
   :members: LINK
   :show-inheritance:

.. rubric:: Footnotes

.. [*] https://www.rfc-editor.org/rfc/rfc9051#section-6
.. [*] https://www.iana.org/assignments/imap-response-codes/imap-response-codes.xhtml#imap-response-codes-1
