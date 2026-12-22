from main import _summarize_zap_alerts

def test_summarize_zap_alerts():
    print("=== Test: ZAP Alert Prioritization & Summarization ===")
    
    # Mock alerts with various risks
    alerts = [
        {"risk": "Informational", "alert": "Info 1"},
        {"risk": "High", "alert": "High 1"},
        {"risk": "Low", "alert": "Low 1"},
        {"risk": "Medium", "alert": "Med 1"},
        {"risk": "High", "alert": "High 2"},
    ]
    
    alert_counts = {"High": 2, "Medium": 1, "Low": 1, "Informational": 1}
    
    summary = _summarize_zap_alerts(alerts, alert_counts)
    
    print("Total alerts:", summary["total_alerts"])
    print("Omitted count:", summary["omitted_alerts_count"])
    print("Summary note:", summary["summary_note"])
    print("Prioritized order risks:")
    for a in summary["alerts"]:
        print("  -", a["risk"], a["alert"])
        
    # Verify High comes first
    assert summary["alerts"][0]["risk"] == "High"
    assert summary["alerts"][1]["risk"] == "High"
    assert summary["alerts"][2]["risk"] == "Medium"
    assert summary["alerts"][3]["risk"] == "Low"
    assert summary["alerts"][4]["risk"] == "Informational"
    print("ZAP alert prioritization test passed successfully!")

if __name__ == "__main__":
    test_summarize_zap_alerts()
