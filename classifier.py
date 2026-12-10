"""يدرّب مصنّف نصوص ويسوي تقييم على بيانات مصطنعة."""

import csv
import re
from collections import Counter
from functools import lru_cache
from pathlib import Path

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import FeatureUnion, make_pipeline

DATASET = Path(__file__).with_name("dataset.csv")
SEED = 42
RISK = {
    "normal": 0.0,
    "recon": 0.6,
    "rapid_scan": 0.7,
    "brute_force": 0.8,
    "privilege_escalation": 0.85,
    "destructive": 0.95,
    "sql_injection": 0.95,
    "honeytoken": 1.0,
}


def load_rows():
    with DATASET.open(encoding="utf-8", newline="") as file:
        return list(csv.DictReader(file))


def read_cases(filename):
    with DATASET.with_name(filename).open(encoding="utf-8", newline="") as file:
        return list(csv.DictReader(file))


def intent_text(text):
    # نجمع الأفعال المتقاربة بالمعنى فقط داخل وصف المحاكاة.
    text = text.lower().strip()
    words = text.split()
    if len(words) >= 2 and words[0] == "demo":
        for action, verbs in ACTIONS.items():
            if words[1] in verbs:
                return f"{text} action={action}"
    return text


ACTIONS = {
    "observe": {"inspect", "enumerate", "list", "discover", "display", "show", "inventory"},
    "change_role": {"elevate", "escalate", "promote", "grant", "assume", "switch",
                    "acquire", "gain", "obtain", "become", "raise", "assign"},
    "remove_data": {"delete", "erase", "wipe", "purge", "destroy"},
}


def train(rows, class_weight, *, improve_intent=False):
    if improve_intent:
        # نضيف أمثلة مصطنعة تفرق بين قراءة الصلاحية وطلب تغييرها.
        rows = rows + read_cases("intent_training.csv")
    # نحول أجزاء النص لأرقام، وبعدها ندرّب النموذج.
    model = make_pipeline(
        TfidfVectorizer(analyzer="char", ngram_range=(2, 5), min_df=2,
                        preprocessor=intent_text if improve_intent else None),
        LogisticRegression(class_weight=class_weight, max_iter=1000, random_state=SEED),
    )
    return model.fit([row["text"] for row in rows], [row["label"] for row in rows])


@lru_cache(maxsize=2)
def runtime_model(*, include_normal_candidate=False):
    # نحذف أرقام العينات الوهمية حتى ما يتعلم النموذج من رقم المثال.
    rows = load_rows() + read_cases("intent_training.csv") + read_cases("diverse_training.csv")
    if include_normal_candidate:
        rows += read_cases("normal_candidate_training.csv")
    samples = dict.fromkeys(
        (re.sub(r" (?:client=demo|target=sample)\d+$", "", row["text"]), row["label"])
        for row in rows
    )
    texts, labels = zip(*samples)
    features = FeatureUnion([
        ("characters", TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5))),
        ("words", TfidfVectorizer(ngram_range=(1, 2))),
    ])
    return make_pipeline(features, LogisticRegression(
        class_weight="balanced", max_iter=1000, random_state=SEED
    )).fit(texts, labels)


def known_pattern(text):
    # نقرأ مسار الطلب والعدادات المنظّمة فقط. باقي النصوص تروح للنموذج.
    parts = text.split()
    if len(parts) < 2:
        return None
    method, path = parts[:2]
    if method in {"GET", "POST"}:
        path = path.partition("?")[0]
        fields = dict(part.split("=", 1) for part in parts[2:] if "=" in part)
        if method == "GET" and path in {"/maintenance/archive", "/shutdown"}:
            return "honeytoken"
        if method == "POST" and path == "/":
            if fields.get("indicator") == "SQL_SYNTAX":
                return "sql_injection"
            if int_counter(fields.get("failures", "")) >= 10:
                return "brute_force"
            # محاولة أو محاولتان ببيانات عدّاد واضحة ما تكفي لإطلاق إنذار تخمين.
            if fields.get("attempts") in {"1", "2"} and fields.get("failures") in {"0", "1", "2"}:
                return "normal"
        if method == "GET" and int_counter(fields.get("paths", "")) >= 20:
            return "rapid_scan"
    return None


def int_counter(value):
    return int(value) if re.fullmatch(r"[0-9]{1,9}", value) else 0


def classify_command(text):
    """يرجع الفئة ودرجة خطورتها من صفر لواحد."""
    label = known_pattern(text) or str(runtime_model().predict([text.strip()])[0])
    return label, RISK[label]


def split_rows(rows):
    # نقسم حسب العائلة حتى أمثلة نفس القالب تبقى بجهة واحدة.
    families = {row["family"]: (row["source"], row["label"]) for row in rows}
    groups = sorted(families)
    train_groups, test_groups = train_test_split(
        groups, test_size=0.2, random_state=SEED,
        stratify=["/".join(families[group]) for group in groups],
    )
    train_groups = set(train_groups)
    test_groups = set(test_groups)
    return (
        [row for row in rows if row["family"] in train_groups],
        [row for row in rows if row["family"] in test_groups],
    )


def baseline_rows(rows):
    # نقلل عائلات normal لكل مصدر حتى نسوي مقارنة محلية على نفس الاختبار.
    keep = set()
    for source in ("shell", "web"):
        families = sorted({row["family"] for row in rows
                           if row["source"] == source and row["label"] == "normal"})
        keep.update(families[:len(families) // 2])
    return [row for row in rows if row["label"] != "normal" or row["family"] in keep]


def evaluate(name, rows, test, class_weight, *, improve_intent=False):
    model = train(rows, class_weight, improve_intent=improve_intent)
    expected = [row["label"] for row in test]
    predicted = model.predict([row["text"] for row in test])
    labels = sorted(set(expected) | set(predicted))
    matrix = confusion_matrix(expected, predicted, labels=labels)
    normal = sum(actual == "normal" and guess != actual for actual, guess in zip(expected, predicted))
    pair = {"privilege_escalation", "destructive"}
    swapped = sum({actual, guess} == pair for actual, guess in zip(expected, predicted))
    pair_total = sum(label in pair for label in expected)
    pair_errors = sum(actual in pair and actual != guess for actual, guess in zip(expected, predicted))
    train_size = len(rows) + (len(read_cases("intent_training.csv")) if improve_intent else 0)
    print(f"\n{name}: train={train_size}, test={len(test)}, train_normal={Counter(row['label'] for row in rows)['normal']}")
    print(f"NORMAL flagged: {normal}/{expected.count('normal')}")
    print(f"Privilege/destructive swaps: {swapped}/{pair_total}")
    print(f"Privilege/destructive total errors: {pair_errors}/{pair_total}")
    print(f"Accuracy: {accuracy_score(expected, predicted):.4f}")
    print(classification_report(expected, predicted, labels=labels, digits=4, zero_division=0))
    print("Confusion matrix (rows=actual, columns=predicted):")
    print(", ".join(labels))
    print(matrix)
    return model


def main():
    rows = load_rows()
    training, test = split_rows(rows)
    print(f"SYNTHETIC dataset: {len(rows)} examples")
    evaluate("Local baseline", baseline_rows(training), test, class_weight=None)
    previous = evaluate("Balanced + more NORMAL", training, test, class_weight="balanced")
    current = evaluate("Improved intent", training, test, class_weight="balanced", improve_intent=True)
    cases = read_cases("evaluation_cases.csv")
    print("\nHistorical comparison (ML only): correct / total")
    for label in sorted({case["label"] for case in cases}):
        texts = [case["text"] for case in cases if case["label"] == label]
        print(f"{label}: before={sum(previous.predict(texts) == label)}/{len(texts)}, "
              f"after={sum(current.predict(texts) == label)}/{len(texts)}")
    print("\nclassify_command('whoami'):", classify_command("whoami"))


if __name__ == "__main__":
    main()
