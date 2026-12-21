CGA Parameters Data Models
==========================

.. module:: pcapkit.corekit.cga.data

:mod:`pcapkit.corekit.cga.data` contains the data models of the CGA Parameters
data structure [:rfc:`3972#section-3`] and of its extension fields
[:rfc:`4581`].

.. versionadded:: 1.13.0

   Moved here from :mod:`pcapkit.protocols.internet.mh.data` (:issue:`4111`).

.. autoclass:: pcapkit.corekit.cga.data.CGAParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.corekit.cga.data.CGAExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.corekit.cga.data.UnknownExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.corekit.cga.data.MultiPrefixExtension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.corekit.cga.data.ExperimentalExtension
   :members:
   :show-inheritance:
