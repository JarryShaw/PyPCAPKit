Declared Extent
---------------

.. module:: pcapkit.corekit.fields.extent

:mod:`pcapkit.corekit.fields.extent` holds :class:`Extent`, which declares, once on a
header schema, the extent its Length field gives a message and the trailer field past
it (:issue:`4323`), :class:`Covers`, what that Length counts, and :class:`TrailerBlock`,
a block a specification places in the trailer. :class:`Extent` is no
field itself: it puts the trailer's :class:`~pcapkit.corekit.fields.misc.PayloadField`
in the schema.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.corekit.fields.extent.Extent
   :no-members:

   .. automethod:: __set_name__

.. autoclass:: pcapkit.corekit.fields.extent.Covers
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.corekit.fields.extent.TrailerBlock
   :members: name, when, size
