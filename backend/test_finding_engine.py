from finding_engine import generate_finding_candidates
from final_finding_engine import build_final_findings

def test_regression_existing_rules():
    print("=== Test 1: Existing Rules Regression Test == mock evidence with accessible file ===")
    mock_evidence = {
        "results": [
            {
                "url": "http://localhost:3000/ftp/incident-support.kdbx",
                "access_status": "accessible_candidate",
                "http_status": 200,
                "content_type": "application/octet-stream",
                "file_signature": {"detected": True, "type": "KeePass KDBX"},
                "html_analysis": {"possible_directory_listing": False},
                "sensitive_indicators": {}
            }
        ],
        "zap_alerts": []
    }
    res = generate_finding_candidates(mock_evidence)
    print("Candidates generated:", res["candidate_count"])
    assert res["candidate_count"] > 0
    print("Test 1 passed successfully.")

def test_zap_alert_single():
    print("\n=== Test 2: Single ZAP Alert Input Test ===")
    mock_evidence = {"results": [], "zap_alerts": []}
    mock_alerts = [
        {
            "pluginId": "10020",
            "alert": "X-Frame-Options Header Not Set",
            "risk": "Medium",
            "confidence": "Medium",
            "url": "http://localhost:3000/#/",
            "method": "GET",
            "param": "",
            "attack": "",
            "evidence": "",
            "description": "X-Frame-Options header is not included.",
            "solution": "Add X-Frame-Options header.",
            "reference": "https://owasp.org",
            "cweid": "1021",
            "wascid": "15"
        }
    ]
    res = generate_finding_candidates(mock_evidence, zap_alerts=mock_alerts)
    print("Candidate count:", res["candidate_count"])
    assert res["candidate_count"] == 1
    cand = res["candidates"][0]
    assert cand["rule_id"] == "ZAP_ALERT"
    assert cand["vulnerability_confirmed"] is False
    assert cand["cwe_candidates"][0]["cwe_id"] == "CWE-1021"
    print("Test 2 passed successfully.")

def test_zap_alert_duplicate():
    print("\n=== Test 3: Duplicate ZAP Alert Input Test ===")
    mock_evidence = {"results": [], "zap_alerts": []}
    alert = {
        "pluginId": "10020",
        "alert": "X-Frame-Options Header Not Set",
        "risk": "Medium",
        "confidence": "Medium",
        "url": "http://localhost:3000/#/",
        "method": "GET",
        "param": "",
    }
    mock_alerts = [alert, alert, alert]  # 3 identical alerts
    res = generate_finding_candidates(mock_evidence, zap_alerts=mock_alerts)
    print("Candidate count after deduplication:", res["candidate_count"])
    assert res["candidate_count"] == 1
    print("Test 3 passed successfully.")

def test_zap_alert_empty():
    print("\n=== Test 4: Empty Alert List Test ===")
    mock_evidence = {"results": [], "zap_alerts": []}
    res = generate_finding_candidates(mock_evidence, zap_alerts=[])
    print("Candidate count with empty alerts:", res["candidate_count"])
    assert res["candidate_count"] == 0
    print("Test 4 passed successfully.")

def test_final_finding_compatibility():
    print("\n=== Test 5: Final Finding Compatibility Test ===")
    finding_analysis = generate_finding_candidates(
        {"results": []},
        zap_alerts=[
            {
                "pluginId": "10021",
                "alert": "X-Content-Type-Options Header Missing",
                "risk": "Low",
                "confidence": "Medium",
                "url": "http://localhost:3000/",
                "method": "GET",
                "cweid": "693"
            }
        ]
    )
    validation_analysis = {"results": [{"url": "http://localhost:3000/", "candidate_title": "[ZAP Low] X-Content-Type-Options Header Missing"}]}
    final_res = build_final_findings(finding_analysis, validation_analysis)
    print("Total final findings:", final_res["total_final_findings"])
    assert final_res["total_final_findings"] == 1
    ff = final_res["final_findings"][0]
    assert ff["rule_id"] == "ZAP_ALERT"
    assert ff["vulnerability_confirmed"] is False
    assert len(ff["cwe_candidates"]) == 1
    assert ff["cwe_candidates"][0]["cwe_id"] == "CWE-693"
    print("Test 5 passed successfully.")

if __name__ == "__main__":
    test_regression_existing_rules()
    test_zap_alert_single()
    test_zap_alert_duplicate()
    test_zap_alert_empty()
    test_final_finding_compatibility()
    print("\nAll unit tests passed successfully!")
