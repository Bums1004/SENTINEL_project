from main import _summarize_zap_alerts
import json

def test_summarize_zap_alerts():
    print("=== Test: ZAP Alert Prioritization & Summarization ===")
    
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
    
    assert summary["alerts"][0]["risk"] == "High"
    assert summary["alerts"][1]["risk"] == "High"
    assert summary["alerts"][2]["risk"] == "Medium"
    assert summary["alerts"][3]["risk"] == "Low"
    assert summary["alerts"][4]["risk"] == "Informational"
    print("ZAP alert prioritization test passed successfully!")

def test_summarize_zap_alerts_comprehensive():
    print("\n=== Test: Comprehensive ZAP Alert Summary & Truncation (100 alerts, 30 High, long evidence) ===")
    
    alerts = []
    for i in range(30):
        alerts.append({
            "risk": "High",
            "alert": f"High Alert {i+1}",
            "description": "A" * 1000
        })
    for i in range(20):
        alerts.append({"risk": "Medium", "alert": f"Medium Alert {i+1}"})
    for i in range(50):
        alerts.append({"risk": "Low", "alert": f"Low Alert {i+1}"})
        
    alert_counts = {"High": 30, "Medium": 20, "Low": 50}
    
    summary = _summarize_zap_alerts(alerts, alert_counts)
    
    print("Total alerts:", summary["total_alerts"])
    print("Included alerts count:", len(summary["alerts"]))
    print("Omitted count:", summary["omitted_alerts_count"])
    print("Omitted by risk:", summary["omitted_by_risk"])
    print("Summary note:", summary["summary_note"])
    
    assert len(summary["alerts"]) == 25
    for a in summary["alerts"]:
        assert a["risk"] == "High"
        assert len(a.get("description", "")) <= 420
        
    assert summary["omitted_by_risk"]["High"] == 5
    assert summary["omitted_by_risk"]["Medium"] == 20
    assert summary["omitted_by_risk"]["Low"] == 50
    assert summary["omitted_alerts_count"] == 75
    
    serialized = json.dumps(summary, ensure_ascii=False)
    print("Serialized summary size (chars):", len(serialized))
    print("Comprehensive ZAP summary test passed successfully!")

if __name__ == "__main__":
    test_summarize_zap_alerts()
    test_summarize_zap_alerts_comprehensive()
