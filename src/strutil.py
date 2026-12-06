def collapse_spaces(text):
    """Collapse runs of whitespace into a single space."""
    return " ".join(text.split())


def word_count(text):
    return len(text.split())


def last_word(text):
    """Return the last whitespace-separated word (or '')."""
    words = text.split()
    return words[-1] if words else ""
