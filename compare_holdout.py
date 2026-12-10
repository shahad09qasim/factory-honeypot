"""يقارن نموذج التشغيل القديم والجديد على نفس الاختبار المحجوز."""

import argparse
import csv
from collections import Counter
from difflib import SequenceMatcher

from sklearn.metrics import classification_report, confusion_matrix, f1_score

import classifier as model


def normalize(text):
    return " ".join(text.casefold().split())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--independent", action="store_true",
                        help="Evaluate the new holdout without writing prediction files")
    args = parser.parse_args()
    training = model.load_rows()
    holdout = "independent_holdout.csv" if args.independent else "postfreeze_80.csv"
    cases = model.read_cases(holdout)
    # نتحقق من تداخل النصوص فقط. ملفات الاختبار ما تدخل بالتدريب.
    known = {normalize(row["text"]) for row in training}
    for filename in ("intent_training.csv", "diverse_training.csv", "evaluation_cases.csv",
                     "frozen_holdout_64.csv"):
        known.update(normalize(row["text"]) for row in model.read_cases(filename))
    if args.independent:
        known.update(normalize(row["text"]) for row in model.read_cases("postfreeze_80.csv"))
    texts = {normalize(row["text"]) for row in cases}
    counts = Counter(row["label"] for row in cases)
    expected_counts = dict.fromkeys(model.RISK, 3 if args.independent else 10)
    if "" in texts or len(texts) != len(cases) or texts & known or counts != expected_counts:
        raise ValueError("Invalid hold-out: check overlap, labels and sample counts")
    if args.independent:
        checked = set(known)
        for text in sorted(texts):
            for other in checked:
                similarity = SequenceMatcher(None, text, other)
                if similarity.real_quick_ratio() >= 0.95 and similarity.ratio() >= 0.95:
                    raise ValueError(f"Near-duplicate hold-out sample: {text!r}")
            checked.add(text)

    # هذه نفس وصفة التدريب اللي كانت مستخدمة قبل التعديل.
    old = model.train(training, "balanced", improve_intent=True)
    before = old.predict([row["text"] for row in cases])
    results = []
    for row, old_label in zip(cases, before):
        new_label, _ = model.classify_command(row["text"])
        results.append(dict(row, before=old_label, after=new_label))
    if not args.independent:
        path = model.DATASET.with_name("postfreeze_predictions.csv")
        with path.open("w", encoding="utf-8", newline="") as file:
            writer = csv.DictWriter(file, fieldnames=results[0])
            writer.writeheader()
            writer.writerows(results)

    labels = sorted(model.RISK)
    expected = [row["label"] for row in results]
    for version in ("before", "after"):
        predicted = [row[version] for row in results]
        correct = sum(actual == guess for actual, guess in zip(expected, predicted))
        missed = sum(row["label"] != "normal" and row[version] == "normal" for row in results)
        false_alarms = sum(row["label"] == "normal" and row[version] != "normal" for row in results)
        macro_f1 = f1_score(expected, predicted, labels=labels, average="macro", zero_division=0)
        print(f"\n{version}: correct={correct}/{len(cases)}, macro F1={macro_f1:.3f}, "
              f"false alarms={false_alarms}/{counts['normal']}, "
              f"non-normal called normal={missed}/{len(cases)-counts['normal']}")
        print(classification_report(expected, predicted, labels=labels, zero_division=0))
        print("Confusion matrix (rows: expected, columns: predicted)")
        print("Order:", ", ".join(labels))
        print(confusion_matrix(expected, predicted, labels=labels))
    print("\nCurrent model errors (expected -> predicted)")
    for row in results:
        if row["label"] != row["after"]:
            print(f"  {row['label']} -> {row['after']}: {row['text']}")


if __name__ == "__main__":
    main()
