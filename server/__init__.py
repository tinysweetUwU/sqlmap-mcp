"""sqlmap-mcp package: FastMCP server wrapping sqlmap's full feature set."""
from .app import mcp  # noqa: F401

__all__ = ["mcp"]
__version__ = "1.0.0"
