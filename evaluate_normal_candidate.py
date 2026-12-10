"""Compare current and candidate classifiers on synthetic, held-out descriptions."""

from sklearn.metrics import f1_score

from classifier import RISK, classify_command, known_pattern, load_rows, read_cases, runtime_model
from compare_holdout import normalize


def main():
    training = load_rows()
    for filename in ("intent_training.csv", "diverse_training.csv", "normal_candidate_training.csv"):
        training.extend(read_cases(filename))
    training_texts = {normalize(row["text"]) for row in training}
    candidate = runtime_model(include_normal_candidate=True)
    suites = {
        "Post-freeze": read_cases("postfreeze_80.csv"),
        "Independent + expanded normal": (
            read_cases("independent_holdout.csv") + read_cases("normal_expanded_holdout.csv")
        ),
    }
    seen = set(training_texts)
    for name, cases in suites.items():
        texts = {normalize(row["text"]) for row in cases}
        if len(texts) != len(cases) or texts & seen:
            raise ValueError(f"Duplicate or overlapping cases in {name}")
        seen.update(texts)
        expected = [row["label"] for row in cases]
        inputs = [row["text"].strip() for row in cases]
        current = [classify_command(text)[0] for text in inputs]
        proposed = [known_pattern(text) or guess for text, guess in zip(inputs, candidate.predict(inputs))]

        print(f"\n{name}")
        for version, guesses in (("Current", current), ("Candidate", proposed)):
            pairs = list(zip(expected, guesses))
            correct = sum(actual == guess for actual, guess in pairs)
            false_alarms = sum(actual == "normal" and guess != "normal" for actual, guess in pairs)
            missed = sum(actual != "normal" and guess == "normal" for actual, guess in pairs)
            f1 = f1_score(expected, guesses, labels=list(RISK), average="macro", zero_division=0)
            print(f"{version}: correct={correct}/{len(cases)}, macro F1={f1:.3f}, "
                  f"false alarms={false_alarms}/{expected.count('normal')}, "
                  f"non-normal called normal={missed}/{len(cases) - expected.count('normal')}")


if __name__ == "__main__":
    main()
