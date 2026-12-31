Conditional Fields
==================

.. module:: pcapkit.corekit.schema.conditional

:mod:`pcapkit.corekit.schema.conditional` walks every
:class:`~pcapkit.corekit.fields.misc.ConditionalField` wrapping a field, however
deeply they nest, to the field a packet holds, so a field is absent wherever any of
their conditions fails, as :meth:`Schema.unpack <pcapkit.protocols.schema.Schema.unpack>`
reads it (:issue:`4400`). Its walkers are private, so it exports nothing.

.. versionadded:: 1.13.0
