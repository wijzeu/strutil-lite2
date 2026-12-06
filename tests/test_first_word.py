from src.strutil import first_word


def test_first_word():
    assert first_word("  hello world ") == "hello"
    assert first_word("") == ""
