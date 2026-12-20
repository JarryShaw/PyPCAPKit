# -*- coding: utf-8 -*-
"""The :mod:`pcapkit` test suite.

``PCAPKIT_MIMIC`` is dropped here, since :mod:`pcapkit.utilities.config` reads it on
every import and this package is what both runners, :program:`pytest` through
:file:`tests/conftest.py` and :file:`util/run_unittest_leg.py`, import before
:mod:`pcapkit`. A test pins an engine with :func:`tests._support.mimic`, or sets
the variable itself for a child process (#4087).

"""
import os

os.environ.pop('PCAPKIT_MIMIC', None)
