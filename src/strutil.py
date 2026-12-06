def collapse_spaces(text):
    """Collapse runs of whitespace into a single space."""
    return " ".join(text.split())


def word_count(text):
    return len(text.split())


def first_word(text):
    """Return the first whitespace-delimited word."""
    parts = text.split()
    return parts[0] if parts else ""
