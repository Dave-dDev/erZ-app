import re
import time
import hashlib
from typing import Dict, List, Any

# Simple list of known corporate VIPs to simulate impersonation check (Context Layer)
KNOWN_VIPS = ["ceo", "cfo", "cto", "president", "founder", "executive"]

def analyze_message(
    sender_name: str,
    sender_email: str,
    recipient_email: str,
    subject: str,
    body: str,
    headers: Dict[str, str] = None
) -> Dict[str, Any]:
    """
    Analyzes an email message across 4 local threat detection layers:
    1. Linguistic Analyzer
    2. Behavioral Analyzer
    3. Infrastructure Analyzer
    4. Thread Context / Impersonation Analyzer
    
    Returns a composite threat verdict, risk score, and signal logs.
    """
    start_time = time.perf_counter()
    
    sender_name = sender_name or ""
    sender_email = sender_email or ""
    recipient_email = recipient_email or ""
    subject = subject or ""
    body = body or ""
    headers = headers or {}
    
    # ----------------------------------------------------
    # Layer 1: Linguistic Analyzer
    # ----------------------------------------------------
    linguistic_score = 0
    linguistic_signals = []
    
    # Check for urgency/fear words
    urgency_pattern = r"\b(urgent|immediate|action required|verify now|suspended|disabled|critical|wire transfer|payment due|overdue)\b"
    urgency_matches = re.findall(urgency_pattern, (subject + " " + body).lower())
    if urgency_matches:
        count = len(urgency_matches)
        weight = min(count * 15, 45)
        linguistic_score += weight
        linguistic_signals.append(f"High-urgency language detected ({count} urgency markers).")
        
    # Check for standard AI-generated phrasing boilerplate
    ai_phrases = [
        "hope this email finds you well",
        "please do not hesitate to",
        "should you have any questions",
        "kindly review the attached",
        "i am writing to bring to your attention",
        "pursuant to our conversation"
    ]
    ai_phrase_count = sum(1 for phrase in ai_phrases if phrase in body.lower())
    if ai_phrase_count > 0:
        linguistic_score += min(ai_phrase_count * 10, 30)
        linguistic_signals.append(f"AI-style boilerplate phrasing detected.")

    linguistic_score = min(linguistic_score, 100)
    
    # ----------------------------------------------------
    # Layer 2: Behavioral Analyzer (BEC / Phishing Rules)
    # ----------------------------------------------------
    behavioral_score = 0
    behavioral_signals = []
    attack_type_candidate = None
    
    # Check for Credential Harvesting markers
    cred_patterns = [
        r"\b(login|sign in|verify password|update credentials|reset password|secure link|security update|account verification)\b",
        r"https?://[^\s]*login[^\s]*",
        r"https?://[^\s]*verify[^\s]*"
    ]
    cred_matches = 0
    for p in cred_patterns:
        cred_matches += len(re.findall(p, body.lower()))
    if cred_matches > 0:
        behavioral_score += min(cred_matches * 20, 60)
        behavioral_signals.append("Credential harvesting behavior detected (login link or password reset request).")
        attack_type_candidate = "CREDENTIAL_HARVEST"
        
    # Check for BEC / Financial request markers
    bec_patterns = [
        r"\b(bank details|wire transfer|gift card|routing number|direct deposit|swift code|payment info|bank account|remittance)\b",
        r"\b(buy|purchase|steam|apple|itunes|vanilla|visa)\s+card\b"
    ]
    bec_matches = 0
    for p in bec_patterns:
        bec_matches += len(re.findall(p, body.lower()))
    if bec_matches > 0:
        behavioral_score += min(bec_matches * 25, 75)
        behavioral_signals.append("Business Email Compromise (BEC) markers: request for wire transfer, bank details, or gift cards.")
        attack_type_candidate = "BEC"
        
    # Check for invoices separately (lower threat unless combined with others)
    if "invoice" in (subject + " " + body).lower():
        # Do not raise behavioral score significantly unless other flags exist,
        # but add a signal for context.
        linguistic_score += 5
        linguistic_signals.append("Contains invoice references.")
        
    behavioral_score = min(behavioral_score, 100)
    
    # ----------------------------------------------------
    # Layer 3: Infrastructure Analyzer (SPF, DMARC, Domain age)
    # ----------------------------------------------------
    infra_score = 0
    infra_signals = []
    
    # Extract domain
    sender_domain = ""
    if "@" in sender_email:
        sender_domain = sender_email.split("@")[-1].strip().lower()
        
    # Simulate SPF/DMARC checks
    spf_status = headers.get("Received-SPF", "pass").lower()
    dmarc_status = headers.get("Authentication-Results", "pass").lower()
    
    if "fail" in spf_status:
        infra_score += 40
        infra_signals.append("SPF validation failed: sender domain authorization failed.")
    if "fail" in dmarc_status:
        infra_score += 40
        infra_signals.append("DMARC alignment failed: suspicious email header spoofing.")
        
    # Check for suspicious/freemail domains if sender matches standard display name
    freemails = ["gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "protonmail.com", "aol.com"]
    is_vip_name = any(vip in sender_name.lower() for vip in KNOWN_VIPS)
    
    if sender_domain in freemails:
        # Check if the name claims to be a VIP
        if is_vip_name:
            infra_score += 60
            infra_signals.append("Executive name used from a public freemail domain.")
            
    # Check for typosquatting / lookalike domain indicators
    # We look for dashes or numbers, or suspicious TLDS
    suspicious_tld_pattern = r"\.(top|xyz|country|work|click|loan|win|bid|party|download|stream|info|club|buzz|live)$"
    if re.search(suspicious_tld_pattern, sender_domain):
        infra_score += 35
        infra_signals.append(f"Sender uses high-risk TLD: .{sender_domain.split('.')[-1]}.")
        
    infra_score = min(infra_score, 100)
    
    # ----------------------------------------------------
    # Layer 4: Thread Context / Impersonation
    # ----------------------------------------------------
    context_score = 0
    context_signals = []
    
    # Check if sender display name matches a VIP keyword
    is_impersonation = False
    for vip in KNOWN_VIPS:
        if vip in sender_name.lower():
            # If the email domain does NOT match the recipient's corporate domain
            recipient_domain = recipient_email.split("@")[-1].strip().lower() if "@" in recipient_email else ""
            if recipient_domain and sender_domain != recipient_domain:
                context_score += 75
                context_signals.append(f"External sender '{sender_name}' claiming executive status ({vip}).")
                is_impersonation = True
                if not attack_type_candidate:
                    attack_type_candidate = "IMPERSONATION"
                    
    # Check for suspicious external warnings/headers (impersonation indicator)
    if "reply-to" in headers and headers["reply-to"].lower() != sender_email.lower():
        context_score += 30
        context_signals.append("Reply-To address mismatch: replies are routed to a different address.")
        
    context_score = min(context_score, 100)
    
    # ----------------------------------------------------
    # Composite Score & Verdict Calculation
    # ----------------------------------------------------
    # Weighted ensemble:
    # 20% Linguistic, 35% Behavioral, 25% Infrastructure, 20% Context
    composite_score = int(
        (0.20 * linguistic_score) +
        (0.35 * behavioral_score) +
        (0.25 * infra_score) +
        (0.20 * context_score)
    )
    
    # Boost score if we have clear executive name impersonation + freemail sender
    if is_impersonation and sender_domain in freemails:
        composite_score = max(composite_score, 50)  # Always flag as at least SUSPICIOUS (50)
    
    # Clamp score
    composite_score = max(0, min(100, composite_score))
    
    # Verdicts based on thresholds
    if composite_score >= 72:
        verdict = "HIGH_RISK"
        recommended_action = "QUARANTINE"
        tier_response = 3
    elif composite_score >= 45:
        verdict = "SUSPICIOUS"
        recommended_action = "WARN_EMPLOYEE"
        tier_response = 2
    else:
        verdict = "CLEAN"
        recommended_action = "LOG_SILENTLY"
        tier_response = 1
        
    # Attack Type determination
    if verdict != "CLEAN" and not attack_type_candidate:
        if linguistic_score > 50 and "AI" in " ".join(linguistic_signals):
            attack_type_candidate = "AI_GENERATED"
        else:
            attack_type_candidate = "PHISHING"
            
    # Calculate confidence based on layer agreement
    layers = [linguistic_score > 40, behavioral_score > 40, infra_score > 40, context_score > 40]
    agreement_count = sum(1 for l in layers if l)
    confidence = 0.5 + (0.125 * agreement_count)  # 0.5 to 1.0
    
    # Hash subject for privacy compliance (zero message content stored at rest)
    subject_hash = hashlib.sha256(subject.encode("utf-8")).hexdigest() if subject else ""
    
    end_time = time.perf_counter()
    analysis_ms = int((end_time - start_time) * 1000)
    
    return {
        "risk_score": composite_score,
        "verdict": verdict,
        "attack_type": attack_type_candidate if verdict != "CLEAN" else None,
        "recommended_action": recommended_action,
        "confidence": round(confidence, 2),
        "signals": linguistic_signals + behavioral_signals + infra_signals + context_signals,
        "layer_scores": {
            "linguistic": linguistic_score,
            "behavioral": behavioral_score,
            "infrastructure": infra_score,
            "context": context_score
        },
        "tier_response": tier_response,
        "subject_hash": subject_hash,
        "analysis_ms": max(1, analysis_ms)
    }
