def build_evidence_package(instance, metrics, events, health, findings):
    return {
        "resource_context": instance,
        "metrics_summary": {
            metric_name: {
                "average": metric_data.get("average"),
                "max": metric_data.get("max"),
                "min": metric_data.get("min")
            }
            for metric_name, metric_data in metrics.items()
        },
        "recent_change_events": events[:10],
        "health_assessment": health,
        "rule_based_findings": findings
    }