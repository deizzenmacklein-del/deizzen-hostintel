from intelligence.dns.dns_intel import is_null_mx, classify_mx


def test_null_mx_detection():
    assert is_null_mx(["0 ."]) is True
    assert classify_mx(["0 ."]) == "NULL_MX"


def test_regular_mx():
    assert is_null_mx(["10 mail.example.com."]) is False
    assert classify_mx(["10 mail.example.com."]) == "PRESENT"


def test_no_mx():
    assert classify_mx([]) == "NONE"
