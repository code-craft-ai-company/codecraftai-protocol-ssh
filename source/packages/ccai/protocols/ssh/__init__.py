"""
SSH implementation package.
"""

from ccai.aspects.aspectscmd import set_default_logger_factory
from ccai.xmodules.xlogging.enhancedloggers import getEnhancedLogger

# Aspects objects built without a logger default to xmodules' enhanced root logger, as they did when
# protocol-ssh took its aspects from codecraftai-interop (D64).  Installing the same factory again, as
# interop's aspects module does, changes nothing.
set_default_logger_factory(getEnhancedLogger)
