from collections import defaultdict
from datetime import datetime, timezone
from sklearn.ensemble import IsolationForest


def detect_anomalies(events):
    windows = defaultdict(lambda: {
        "accepted": 0,
        "rejected": 0,
        "ports": set(),
        "sources": set()
    })

    # Group valid network records into one-minute windows.
    for event in events:
        fields = event["message"].split()

        if len(fields) != 14 or fields[13] != "OK":
            continue

        if fields[12] not in ("ACCEPT", "REJECT"):
            continue

        try:
            timestamp = int(fields[10]) // 60 * 60
        except ValueError:
            continue

        window = windows[timestamp]

        if fields[12] == "ACCEPT":
            window["accepted"] += 1
        else:
            window["rejected"] += 1
            window["sources"].add(fields[3])

            if fields[7] == "6":
                window["ports"].add(fields[6])

    timestamps = sorted(windows)
    features = []

    for timestamp in timestamps:
        window = windows[timestamp]
        total = window["accepted"] + window["rejected"]

        features.append([
            window["accepted"],
            window["rejected"],
            window["rejected"] / total,
            len(window["ports"]),
            len(window["sources"])
        ])

    # Train on older observations and evaluate newer ones.
    split = int(len(features) * 0.7)

    if split < 20 or len(features) - split < 5:
        return {
            "status": "Insufficient historical data",
            "observed_windows": len(features)
        }

    training_data = features[:split]
    evaluation_data = features[split:]

    model = IsolationForest(
        n_estimators=100,
        contamination="auto",
        random_state=42
    )

    model.fit(training_data)

    predictions = model.predict(evaluation_data)
    scores = model.decision_function(evaluation_data)

    anomalies = []

    for index, prediction in enumerate(predictions):
        if prediction == -1:
            anomalies.append({
                "window_utc": datetime.fromtimestamp(
                    timestamps[split + index],
                    timezone.utc
                ).isoformat(),
                "accepted_records": evaluation_data[index][0],
                "rejected_records": evaluation_data[index][1],
                "rejection_rate": round(
                    evaluation_data[index][2] * 100, 2
                ),
                "anomaly_score": round(float(scores[index]), 3)
            })

    anomalies.sort(key=lambda item: item["anomaly_score"])

    return {
        "status": "Historical evaluation complete",
        "algorithm": "Isolation Forest",
        "training_windows": len(training_data),
        "evaluation_windows": len(evaluation_data),
        "anomalies_detected": len(anomalies),
        "top_anomalies": anomalies[:5]
    }