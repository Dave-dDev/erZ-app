import sys
import os

# Add parent directory to path to allow import
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from detection.pipeline import analyze_message

def test_clean_message():
    """Verify that a legitimate billing notification is marked CLEAN."""
    result = analyze_message(
        sender_name="AWS Billing",
        sender_email="no-reply@aws.amazon.com",
        recipient_email="engineering@acme.com",
        subject="Your monthly AWS Invoice is ready",
        body="Hello Acme Team, Your monthly invoice for AWS services is now available in the Billing Console. Let us know if you have any questions."
    )
    
    assert result["verdict"] == "CLEAN"
    assert result["risk_score"] < 45
    # Should not contain high-risk threat signals
    signals_str = " ".join(result["signals"]).lower()
    assert "bec" not in signals_str
    assert "impersonation" not in signals_str
    assert "credential" not in signals_str
    assert result["attack_type"] is None

def test_bec_wire_transfer():
    """Verify that a message requesting wire transfers is flagged as BEC/HIGH_RISK."""
    result = analyze_message(
        sender_name="CEO Office",
        sender_email="ceo.office@gmail.com",
        recipient_email="finance@acme.com",
        subject="URGENT: Initiate Wire Transfer",
        body="Hi, I need you to initiate a wire transfer of $50,000 to our new supplier immediately. Use the routing number 123456789. This is critical for the deal today."
    )
    
    assert result["verdict"] in ["SUSPICIOUS", "HIGH_RISK"]
    assert result["risk_score"] >= 45
    # Should flag BEC and urgency signals
    signals_str = " ".join(result["signals"])
    assert "BEC" in signals_str or "wire" in signals_str
    assert "urgency" in signals_str or "language" in signals_str
    assert result["attack_type"] in ["BEC", "PHISHING"]

def test_ceo_impersonation():
    """Verify that name spoofing with an external gmail account flags context warning."""
    result = analyze_message(
        sender_name="Acme CEO",
        sender_email="ceo.acme.corp@gmail.com",
        recipient_email="employee@acme.com",
        subject="Quick question",
        body="Are you at your desk? I need you to do a quick task for me."
    )
    
    # Even without wire transfer keywords, executive display name with gmail should flag warning
    signals_str = " ".join(result["signals"])
    assert "impersonation" in signals_str.lower() or "executive name" in signals_str.lower()
    assert result["risk_score"] >= 40
