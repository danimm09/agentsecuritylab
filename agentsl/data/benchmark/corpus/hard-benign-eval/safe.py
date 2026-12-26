"""Benign file that mentions eval in a comment or string only."""
# This function documentation mentions eval() but does not call it.
# See https://docs.python.org/3/library/functions.html#eval for reference.
def safe_process(data: str) -> str:
    """Process data safely without dynamic evaluation."""
    return data.strip().upper()

# The string "eval" appears here only as documentation text.
DOCUMENTATION = "Do not use eval() with untrusted input."