========================================================================
:class:`~pcapkit.protocols.application.rip.protocol.RIP` Vendor Crawlers
========================================================================

.. module:: pcapkit.vendor.rip

.. list-table::

   * - :class:`RIP_Command <pcapkit.vendor.rip.command.Command>`
     - RIP Commands [*]_
   * - :class:`RIP_AddressFamily <pcapkit.vendor.rip.address_family.AddressFamily>`
     - RIP Address Family Identifiers [*]_
   * - :class:`RIP_Authentication <pcapkit.vendor.rip.authentication.Authentication>`
     - RIP Authentication Types [*]_
   * - :class:`RIP_RIPngCommand <pcapkit.vendor.rip.ripng_command.RIPngCommand>`
     - RIPng Commands [*]_

.. versionadded:: 1.13.0

RIP Commands
============

.. module:: pcapkit.vendor.rip.command

Generates :class:`pcapkit.const.rip.command.Command`.

.. autoclass:: pcapkit.vendor.rip.command.Command
   :members: FLAG, LINK
   :show-inheritance:

RIP Address Family Identifiers
==============================

.. module:: pcapkit.vendor.rip.address_family

Generates :class:`pcapkit.const.rip.address_family.AddressFamily`.

.. autoclass:: pcapkit.vendor.rip.address_family.AddressFamily
   :members: FLAG, LINK, rename
   :show-inheritance:

RIP Authentication Types
========================

.. module:: pcapkit.vendor.rip.authentication

Generates :class:`pcapkit.const.rip.authentication.Authentication`.

.. autoclass:: pcapkit.vendor.rip.authentication.Authentication
   :members: FLAG, LINK
   :show-inheritance:

RIPng Commands
==============

.. module:: pcapkit.vendor.rip.ripng_command

Generates :class:`pcapkit.const.rip.ripng_command.RIPngCommand`.

.. autoclass:: pcapkit.vendor.rip.ripng_command.RIPngCommand
   :members: FLAG, LINK
   :show-inheritance:

.. rubric:: Footnotes

.. [*] https://www.iana.org/assignments/rip-types/rip-types.xhtml#rip-types-1
.. [*] https://www.iana.org/assignments/rip-types/rip-types.xhtml#rip-types-3
.. [*] https://www.iana.org/assignments/rip-types/rip-types.xhtml#rip-types-4
.. [*] https://www.iana.org/assignments/rip-types/rip-types.xhtml#rip-types-5
