from app.virustotal import encode_url


def test_encode_url():
    result = encode_url("https://example.com/login")

    assert isinstance(result, str)
    assert result != ""
    assert "/" not in result
