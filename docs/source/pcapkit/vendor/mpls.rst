=====================================================================
:class:`~pcapkit.protocols.link.mpls.protocol.MPLS` Vendor Crawlers
=====================================================================

.. module:: pcapkit.vendor.mpls

.. list-table::

   * - :class:`MPLS_Label <pcapkit.vendor.mpls.label.Label>`
     - Base Special-Purpose MPLS Label Values [*]_
   * - :class:`MPLS_ExtendedLabel <pcapkit.vendor.mpls.extended_label.ExtendedLabel>`
     - Extended Special-Purpose MPLS Label Values [*]_

.. versionadded:: 1.13.0

Base Special-Purpose MPLS Label Values
======================================

.. module:: pcapkit.vendor.mpls.label

Generates :class:`pcapkit.const.mpls.label.Label`.

.. autoclass:: pcapkit.vendor.mpls.label.Label
   :members: FLAG, LINK, PROTO_DEST
   :show-inheritance:

Extended Special-Purpose MPLS Label Values
==========================================

.. module:: pcapkit.vendor.mpls.extended_label

Generates :class:`pcapkit.const.mpls.extended_label.ExtendedLabel`.

.. autoclass:: pcapkit.vendor.mpls.extended_label.ExtendedLabel
   :members: FLAG, LINK, safe_name
   :show-inheritance:

.. rubric:: Footnotes

.. [*] https://www.iana.org/assignments/mpls-label-values/mpls-label-values.xhtml#special-purpose
.. [*] https://www.iana.org/assignments/mpls-label-values/mpls-label-values.xhtml#extended
