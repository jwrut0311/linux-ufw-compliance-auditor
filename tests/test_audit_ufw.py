from audit_ufw import evaluate_ufw

def test_flags_open_ports_and_disabled_logging():
    sample = """
Status: active
Logging: off
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
443/tcp                    ALLOW IN    Anywhere
22/tcp (v6)                ALLOW IN    Anywhere (v6)
"""
    findings = evaluate_ufw(sample)
    checks = [f["Check_Name"] for f in findings]
    assert "Firewall Event Logging" in checks
    assert "Unauthorized Inbound Rule (443/tcp)" in checks
    assert "Unauthorized Inbound Rule (22/tcp)" in checks

def test_clean_baseline_passes():
    sample = """
Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
"""
    assert evaluate_ufw(sample) == []
