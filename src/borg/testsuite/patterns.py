"""Run the patterns tests via their historical file name.

The patterns tests live in ``patterns_test.py`` (the testsuite naming
convention). This module only re-exports them, so they can also be run by
pointing pytest at this file name directly, e.g.::

    pytest src/borg/testsuite/patterns.py
"""

from .patterns_test import *  # NOQA
