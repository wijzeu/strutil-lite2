def collapse_spaces(text):
    """Collapse runs of whitespace into a single space."""
    return " ".join(text.split())


def word_count(text):
    return len(text.split())


def first_line(text):
    """Return the first line without trailing newline."""
    return text.splitlines()[0] if text else ""
