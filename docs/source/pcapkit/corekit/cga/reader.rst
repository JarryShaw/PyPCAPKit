CGA Extension Fields Reader
===========================

.. module:: pcapkit.corekit.cga.reader

:mod:`pcapkit.corekit.cga.reader` reads the Extension Fields of CGA Parameters
[:rfc:`4581#section-3`] into their data models, for both protocols carrying
them: the Mobility Header's CGA Parameters option, and ICMPv6's CGA option
[:rfc:`3971#section-5.1`].

.. versionadded:: 1.13.0

.. autofunction:: pcapkit.corekit.cga.reader.read_extension_fields
.. autofunction:: pcapkit.corekit.cga.reader.read_extensions
.. autofunction:: pcapkit.corekit.cga.reader.read_extension
.. autofunction:: pcapkit.corekit.cga.reader.read_unknown_extension
.. autofunction:: pcapkit.corekit.cga.reader.read_multiprefix_extension
.. autofunction:: pcapkit.corekit.cga.reader.read_experimental_extension
