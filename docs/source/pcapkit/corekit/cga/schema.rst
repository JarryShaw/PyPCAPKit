CGA Parameters Schemas
======================

.. module:: pcapkit.corekit.cga.schema

:mod:`pcapkit.corekit.cga.schema` contains the header schemas of the CGA
Parameters data structure [:rfc:`3972#section-3`] and of its extension fields
[:rfc:`4581`].

.. versionadded:: 1.13.0

   Moved here from :mod:`pcapkit.protocols.internet.mh.schema`, with
   :func:`cga_public_key_length` and :func:`extension_length` (:issue:`4111`).

.. autoclass:: pcapkit.corekit.cga.schema.CGAParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.corekit.cga.schema.ExtensionFields
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.corekit.cga.schema.CGAExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.corekit.cga.schema.UnknownExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.corekit.cga.schema.MultiPrefixExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.corekit.cga.schema.ExperimentalExtension
   :members:
   :show-inheritance:

.. autofunction:: pcapkit.corekit.cga.schema.cga_public_key_length
.. autofunction:: pcapkit.corekit.cga.schema.extension_length

Type Stubs
~~~~~~~~~~

.. autoclass:: pcapkit.corekit.cga.schema.ANSIKeyLengthTest
   :members:
   :undoc-members:
   :show-inheritance:

.. autoclass:: pcapkit.corekit.cga.schema.MultiPrefixExtensionFlags
   :members:
   :undoc-members:
   :show-inheritance:
