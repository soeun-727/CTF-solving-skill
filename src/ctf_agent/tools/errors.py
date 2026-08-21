"""Expected error categories at tool boundaries."""


class ToolError(RuntimeError):
    """Base class for failures that callers may classify and report."""


class ToolInputError(ToolError):
    """The caller supplied missing, malformed, or out-of-scope input."""


class ToolPolicyError(ToolError):
    """The requested operation violates an explicit safety policy."""


class ToolExecutionError(ToolError):
    """A permitted operation failed while being executed."""


class ToolTimeoutError(ToolExecutionError):
    """A permitted operation exceeded its time budget."""

