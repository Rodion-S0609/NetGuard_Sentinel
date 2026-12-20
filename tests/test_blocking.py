from app.core.blocking import block_ip, is_blocked, auto_block_from_threats

def test_block_and_check(db_session):
    block_ip(db_session, "1.2.3.4", reason="test")
    assert is_blocked(db_session, "1.2.3.4") is True

def test_no_duplicate(db_session):
    r1 = block_ip(db_session, "5.6.7.8")
    r2 = block_ip(db_session, "5.6.7.8")  # повторно
    assert r1 is not None
    assert r2 is None                                 # дубликат не создаётся

def test_auto_block_only_high(db_session):
    threats = [
        {"severity": "high", "src_ip": "9.9.9.9", "threat_type": "bruteforce", "description": "x"},
        {"severity": "low", "src_ip": "8.8.8.8", "threat_type": "bruteforce", "description": "y"},
    ]
    count = auto_block_from_threats(db_session, threats)
    assert count == 1                      # заблокирован только high
    assert is_blocked(db_session, "9.9.9.9") is True
    assert is_blocked(db_session, "8.8.8.8") is False
