def collapse_spaces(text):
    """Collapse runs of whitespace into a single space."""
    return " ".join(text.split())


def word_count(text):
    return len(text.split())


def normalize_ws(text):
    """Normalize whitespace and strip the result."""
    return collapse_spaces(text)
