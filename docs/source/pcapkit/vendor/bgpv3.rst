============================================================================
:class:`~pcapkit.protocols.application.bgpv3.protocol.BGPv3` Vendor Crawlers
============================================================================

.. module:: pcapkit.vendor.bgpv3

.. list-table::

   * - :class:`BGPv3_OpenMessageError <pcapkit.vendor.bgpv3.open_message_error.OpenMessageError>`
     - BGP-3 OPEN Message Error Subcodes [*]_

.. versionadded:: 1.13.0

BGP-3 OPEN Message Error Subcodes
=================================

.. module:: pcapkit.vendor.bgpv3.open_message_error

Generates :class:`pcapkit.const.bgpv3.open_message_error.OpenMessageError`.

.. note::

   This crawler does not crawl, as those of :mod:`pcapkit.vendor.bgpv2` do not: its
   source is :rfc:`1267`, so the data is maintained by hand in the ``DATA`` mapping
   of :mod:`pcapkit.vendor.bgpv3.open_message_error`, and the class defines no
   ``LINK``.

.. autoclass:: pcapkit.vendor.bgpv3.open_message_error.OpenMessageError
   :members: FLAG
   :show-inheritance:

.. rubric:: Footnotes

.. [*] https://datatracker.ietf.org/doc/html/rfc1267#section-4.5
