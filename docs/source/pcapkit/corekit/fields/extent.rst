Declared Extent
---------------

.. module:: pcapkit.corekit.fields.extent

:mod:`pcapkit.corekit.fields.extent` holds :class:`Extent`, which declares, once on a
header schema, the extent its Length field gives a message and the trailer field past
it (:issue:`4323`), :class:`Covers`, what that Length counts, and :class:`TrailerBlock`,
a block a specification places in the trailer. :class:`Extent` is no
field itself: it puts the trailer's :class:`~pcapkit.corekit.fields.misc.PayloadField`
in the schema.

The trailer starts where the Length's extent ends, counted from the first octet it
counts: the packet's start for :attr:`Covers.PACKET`, the end of the Length for
:attr:`Covers.PAYLOAD`, and the end of a fixed header for :attr:`Covers.REST`, as an
IPv6 Payload Length counts (:rfc:`8200#section-3`).

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.corekit.fields.extent.Extent
   :no-members:

   .. automethod:: __set_name__

.. autoclass:: pcapkit.corekit.fields.extent.Covers
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.corekit.fields.extent.TrailerBlock
   :members: name, when, size

Hand-Written Trailers
~~~~~~~~~~~~~~~~~~~~~

Where no Length field bounds a layer, its trailer stays read by hand rather than
declared as an :class:`Extent` (:issue:`4323`):

* :class:`~pcapkit.protocols.link.ieee802_11.protocol.IEEE802_11` has no Length,
  and its trailer is an FCS the capture cut short.
* :class:`~pcapkit.protocols.application.ntp_control.protocol.NTPControl`'s Count
  covers only the data.
* :class:`~pcapkit.protocols.application.ntp_message.protocol.NTPMessage` and
  :class:`~pcapkit.protocols.application.ripv2.protocol.RIPv2` end in optional blocks
  (:rfc:`7822`, :rfc:`4822#section-2.1`).
* :class:`~pcapkit.protocols.transport.sctp.protocol.SCTP` ends after its last whole
  chunk.
* :class:`~pcapkit.protocols.application.dns.protocol.DNS` and
  :class:`~pcapkit.protocols.application.cdp.protocol.CDP` read their trailer outside
  the schema.
