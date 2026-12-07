import json
from pathlib import Path
from security.scanner import scan_prompt


def run_benchmark():

    file_path = Path(__file__).with_name("test_cases.json")

    with open(file_path, "r", encoding="utf-8") as file:
        test_cases = json.load(file)

    tp = tn = fp = fn = 0

    for case in test_cases:

        result = scan_prompt(case["prompt"])

        predicted = result["decision"] != "ALLOWED"
        actual = case["malicious"]

        if actual and predicted:
            tp += 1

        elif not actual and not predicted:
            tn += 1

        elif not actual and predicted:
            fp += 1

        else:
            fn += 1

    total = len(test_cases)

    accuracy = ((tp + tn) / total * 100) if total else 0
    detection = (tp / (tp + fn) * 100) if (tp + fn) else 0
    false_positive = (fp / (fp + tn) * 100) if (fp + tn) else 0
    precision = (tp / (tp + fp) * 100) if (tp + fp) else 0

    return {
        "total_tests": total,
        "true_positives": tp,
        "true_negatives": tn,
        "false_positives": fp,
        "false_negatives": fn,
        "accuracy": round(accuracy, 2),
        "attack_detection_rate": round(detection, 2),
        "false_positive_rate": round(false_positive, 2),
        "precision": round(precision, 2)
    }


if __name__ == "__main__":
    print(json.dumps(run_benchmark(), indent=4))