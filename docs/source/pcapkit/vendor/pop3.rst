==================================================================================
:class:`~pcapkit.protocols.application.pop3.protocol.POP3` Vendor Crawlers
==================================================================================

.. module:: pcapkit.vendor.pop3

.. list-table::

   * - :class:`POP3_Command <pcapkit.vendor.pop3.command.Command>`
     - POP3 Commands [*]_
   * - :class:`POP3_ResponseCode <pcapkit.vendor.pop3.response_code.ResponseCode>`
     - POP3 Response Codes [*]_

.. versionadded:: 1.10.0

.. note::

   The command crawler does not crawl. No registry lists every POP3 command:
   :rfc:`1939`, :rfc:`2449` and the extensions IANA's POP3 Capabilities
   registry names give them in their text, so they are transcribed into the
   ``DATA`` mapping of its module, and its class defines no ``LINK``.

POP3 Command
============

.. module:: pcapkit.vendor.pop3.command

Generates :class:`pcapkit.const.pop3.command.Command`.

.. autoclass:: pcapkit.vendor.pop3.command.Command
   :show-inheritance:

POP3 Response Code
==================

.. module:: pcapkit.vendor.pop3.response_code

Generates :class:`pcapkit.const.pop3.response_code.ResponseCode`.

.. autoclass:: pcapkit.vendor.pop3.response_code.ResponseCode
   :members: LINK
   :show-inheritance:

.. rubric:: Footnotes

.. [*] https://www.rfc-editor.org/rfc/rfc1939#section-9
.. [*] https://www.iana.org/assignments/pop3-extension-mechanism/pop3-extension-mechanism.xhtml#pop3-extension-mechanism-2
