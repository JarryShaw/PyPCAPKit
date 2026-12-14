================================================================================
:class:`~pcapkit.protocols.application.ssh.protocol.SSH` Vendor Crawlers
================================================================================

.. module:: pcapkit.vendor.ssh

.. list-table::

   * - :class:`SSH_MessageNumber <pcapkit.vendor.ssh.message_number.MessageNumber>`
     - SSH Message Numbers [*]_

.. versionadded:: 1.11.0

SSH Message Number
==================

.. module:: pcapkit.vendor.ssh.message_number

Generates :class:`pcapkit.const.ssh.message_number.MessageNumber`.

.. autoclass:: pcapkit.vendor.ssh.message_number.MessageNumber
   :members: FLAG, LINK
   :show-inheritance:

.. rubric:: Footnotes

.. [*] https://www.iana.org/assignments/ssh-parameters/ssh-parameters.xhtml#ssh-parameters-1
