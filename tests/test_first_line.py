from src.strutil import first_line


def test_first_line():
    assert first_line("a\nb") == "a"
    assert first_line("") == ""
