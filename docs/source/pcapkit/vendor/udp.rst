========================================================================
:class:`~pcapkit.protocols.transport.udp.protocol.UDP` Vendor Crawlers
========================================================================

.. module:: pcapkit.vendor.udp

.. list-table::

   * - :class:`UDP_Option <pcapkit.vendor.udp.option.Option>`
     - UDP Option Kind Numbers [*]_
   * - :class:`UDP_ExID <pcapkit.vendor.udp.exid.ExID>`
     - UDP Experimental Option Experiment Identifiers [*]_

.. versionadded:: 1.13.0

UDP Option Kind Numbers
=======================

.. module:: pcapkit.vendor.udp.option

Generates :class:`pcapkit.const.udp.option.Option`.

.. autoclass:: pcapkit.vendor.udp.option.Option
   :members: LINK
   :show-inheritance:

UDP Experimental Option Experiment Identifiers
==============================================

.. module:: pcapkit.vendor.udp.exid

Generates :class:`pcapkit.const.udp.exid.ExID`.

.. autoclass:: pcapkit.vendor.udp.exid.ExID
   :members: FLAG, rows
   :show-inheritance:

.. rubric:: Footnotes

.. [*] https://www.iana.org/assignments/udp/udp.xhtml#udp-options
.. [*] https://www.iana.org/assignments/tcp-parameters/tcp-parameters.xhtml#tcp-udp-exids
