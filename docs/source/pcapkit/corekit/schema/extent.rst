Declared Extent
===============

.. module:: pcapkit.corekit.schema.extent

:mod:`pcapkit.corekit.schema.extent` reads the
:class:`~pcapkit.corekit.fields.extent.Extent` a header schema declares: the protocol's
reader keeps the trailer past it on its data, and the rebuild gives it back to the
maker (:issue:`4323`).

.. versionadded:: 1.13.0

.. autofunction:: pcapkit.corekit.schema.extent.extent_of

.. autofunction:: pcapkit.corekit.schema.extent.placed

.. autofunction:: pcapkit.corekit.schema.extent.keep_trailer
