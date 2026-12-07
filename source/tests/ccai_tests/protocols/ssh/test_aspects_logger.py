"""
    Tests that protocol-ssh keeps the enhanced default aspects logger now that it takes its aspects from
    codecraftai-foundations instead of codecraftai-interop (D64).
"""

import unittest

import ccai.protocols.ssh  # noqa: F401  (importing the package installs the factory)

from ccai.aspects.aspectscmd import AspectsCmd, DEFAULT_CMD_ASPECTS, get_default_logger_factory
from ccai.xmodules.xlogging.enhancedloggers import getEnhancedLogger


class TestDefaultAspectsLogger(unittest.TestCase):

    def test_importing_the_package_installs_the_enhanced_logger_factory(self):
        self.assertIs(get_default_logger_factory(), getEnhancedLogger)
        return

    def test_new_aspects_and_the_module_default_get_the_enhanced_logger(self):
        enhanced_type = type(getEnhancedLogger())
        self.assertIsInstance(AspectsCmd().logger, enhanced_type)
        self.assertIsInstance(DEFAULT_CMD_ASPECTS.logger, enhanced_type)
        return


if __name__ == "__main__":
    unittest.main()
