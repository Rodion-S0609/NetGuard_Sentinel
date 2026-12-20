from app.core.pcap_parser import parse_pcap
from app.core.detection import run_detection

def test_demo_pcap_has_all_threats():
    packets = parse_pcap("sample_data/demo_attack.pcap")
    threats = run_detection(packets)
    types = {t["threat_type"] for t in threats}
    assert "bruteforce" in types   # брутфорс найден
    assert "ddos" in types         # DDoS найден
    assert "blacklist" in types    # blacklist найден
