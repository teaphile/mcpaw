"""MCPANYWHERE - a secure, cross-platform MCP server for your own machine.

Public API is intentionally tiny. Most users interact through the CLI
(``python -m mcp_anywhere`` / ``mcp-anywhere``).
"""

from ._version import __version__
from .capabilities import ALL_TOOLS, TOOL_SPECS
from .config import DEFAULTS, PROFILES, ConfigError, load_config, validate_config
from .policy import Policy
from .tools import Toolbox

__all__ = [
    "__version__", "ConfigError", "DEFAULTS", "PROFILES", "load_config",
    "validate_config", "ALL_TOOLS", "TOOL_SPECS", "Policy", "Toolbox",
]
