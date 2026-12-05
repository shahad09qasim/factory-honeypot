"""يقارن نموذج التشغيل القديم والجديد على نفس الاختبار المحجوز."""

import csv
from collections import Counter

import classifier as model


def normalize(text):
    return " ".join(text.casefold().split())


def main():
    training = model.load_rows()
    cases = model.read_cases("postfreeze_80.csv")
    # نتحقق من تداخل النصوص فقط. ملفات الاختبار ما تدخل بالتدريب.
    known = {normalize(row["text"]) for row in training}
    for filename in ("intent_training.csv", "diverse_training.csv", "evaluation_cases.csv",
                     "frozen_holdout_64.csv"):
        known.update(normalize(row["text"]) for row in model.read_cases(filename))
    texts = {normalize(row["text"]) for row in cases}
    counts = Counter(row["label"] for row in cases)
    if len(texts) != len(cases) or texts & known or counts != dict.fromkeys(model.RISK, 10):
        raise ValueError("Invalid hold-out: check overlap, labels and sample counts")

    # هذه نفس وصفة التدريب اللي كانت مستخدمة قبل التعديل.
    old = model.train(training, "balanced", improve_intent=True)
    before = old.predict([row["text"] for row in cases])
    results = []
    for row, old_label in zip(cases, before):
        new_label, _ = model.classify_command(row["text"])
        results.append(dict(row, before=old_label, after=new_label))
    path = model.DATASET.with_name("postfreeze_predictions.csv")
    with path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=results[0])
        writer.writeheader()
        writer.writerows(results)

    for version in ("before", "after"):
        hits = Counter(row["label"] for row in results if row[version] == row["label"])
        missed = sum(row["label"] != "normal" and row[version] == "normal" for row in results)
        print(f"{version}: correct={sum(hits.values())}/{len(cases)}, "
              f"attack called normal={missed}/{len(cases)-counts['normal']}")
        for label, total in sorted(counts.items()):
            print(f"  {label}: {hits[label]}/{total}")


if __name__ == "__main__":
    main()
