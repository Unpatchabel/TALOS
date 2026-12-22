"""Evaluate multi-label classification against analyst-reviewed CSV annotations."""

import csv
import io

from core.intelligence_nlp import TAXONOMY


LABELS = tuple(TAXONOMY)


def annotation_template(items):
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["record_id", "title", "source", *LABELS])
    for item in items:
        record = item["record"]
        writer.writerow([record["id"], record["title"], record["source"], *([""] * len(LABELS))])
    return output.getvalue()


def evaluate_annotations(raw, items):
    """Only complete 0/1 annotations count; metrics are not meaningful without review."""
    try:
        reader = csv.DictReader(io.StringIO(raw.decode("utf-8-sig") if isinstance(raw, bytes) else raw))
        if not reader.fieldnames or not {"record_id", *LABELS}.issubset(reader.fieldnames):
            raise ValueError("CSV must contain record_id and every category column from the template.")
        by_id = {item["record"]["id"]: item["analysis"] for item in items}
        counts = {label: {"tp": 0, "fp": 0, "fn": 0} for label in LABELS}
        seen = set()
        for row in reader:
            key = row["record_id"]
            if key not in by_id or key in seen:
                raise ValueError("Unknown or duplicate record_id in annotations; export a fresh template.")
            seen.add(key)
            if any(row[label] not in ("0", "1") for label in LABELS):
                raise ValueError("Every category cell must contain 0 or 1; blank rows are not evaluated.")
            predicted = set(by_id[key]["categories"])
            for label in LABELS:
                gold = row[label] == "1"
                if gold and label in predicted:
                    counts[label]["tp"] += 1
                elif gold:
                    counts[label]["fn"] += 1
                elif label in predicted:
                    counts[label]["fp"] += 1
        if not seen:
            raise ValueError("Annotate at least one record before calculating metrics.")
    except (UnicodeError, csv.Error, KeyError) as exc:
        raise ValueError("Could not read a valid annotation CSV.") from exc
    per_label = {}
    for label, c in counts.items():
        tp, fp, fn = c["tp"], c["fp"], c["fn"]
        precision = tp / (tp + fp) if tp + fp else None
        recall = tp / (tp + fn) if tp + fn else None
        f1 = 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None
        per_label[label] = {"precision": precision, "recall": recall, "f1": f1, **c}
    measured = [metric["f1"] for metric in per_label.values() if metric["f1"] is not None]
    return {"annotated_records": len(seen), "macro_f1_on_supported_labels": sum(measured) / len(measured) if measured else None,
            "per_label": per_label,
            "note": "Descriptive comparison against uploaded human labels only. Empty-support categories have no F1; sample size and annotation quality matter."}
