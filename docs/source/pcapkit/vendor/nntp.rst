==================================================================================
:class:`~pcapkit.protocols.application.nntp.protocol.NNTP` Vendor Crawlers
==================================================================================

.. module:: pcapkit.vendor.nntp

.. list-table::

   * - :class:`NNTP_Command <pcapkit.vendor.nntp.command.Command>`
     - NNTP Commands [*]_
   * - :class:`NNTP_ResponseCode <pcapkit.vendor.nntp.response_code.ResponseCode>`
     - NNTP Response Codes [*]_

.. versionadded:: 1.12.0

.. note::

   Neither crawler crawls. No registry lists the NNTP commands or response
   codes: :rfc:`3977` and its extensions give them in their text, so each is
   transcribed into the ``DATA`` mapping of its module, and neither class
   defines a ``LINK``.

NNTP Command
============

.. module:: pcapkit.vendor.nntp.command

Generates :class:`pcapkit.const.nntp.command.Command`.

.. autoclass:: pcapkit.vendor.nntp.command.Command
   :show-inheritance:

NNTP Response Code
==================

.. module:: pcapkit.vendor.nntp.response_code

Generates :class:`pcapkit.const.nntp.response_code.ResponseCode`.

.. autoclass:: pcapkit.vendor.nntp.response_code.ResponseCode
   :members: FLAG
   :show-inheritance:

.. rubric:: Footnotes

.. [*] https://www.rfc-editor.org/rfc/rfc3977#appendix-B
.. [*] https://www.rfc-editor.org/rfc/rfc3977#appendix-C
