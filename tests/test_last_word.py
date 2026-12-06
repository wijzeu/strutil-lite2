from src.strutil import last_word


def test_last_word():
    assert last_word("a b  c") == "c"
    assert last_word("") == ""
