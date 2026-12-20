from app.core.security import hash_password, verify_password, create_access_token, decode_token

def test_password_hash_and_verify():
    h = hash_password("secret123")
    assert h != "secret123"
    assert verify_password("secret123", h)
    assert not verify_password("wrong", h)

def test_token_roundtrip():
    token = create_access_token(42)
    assert decode_token(token) == 42

def test_bad_token():
    assert decode_token("not-a-token") is None