import math
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import recall_score
from sklearn.model_selection import StratifiedKFold, cross_val_score
from sklearn.pipeline import Pipeline

from prepare_dataset import load_training_data


VULNERABLE_THRESHOLD = 0.30

# Probability calibration parameters
# Maps raw compressed probabilities into intuitive, well-separated margins
CALIBRATION_THRESHOLD = 0.38
TEMPERATURE = 0.35


def calibrate_probability(raw_probability, threshold=CALIBRATION_THRESHOLD, temp=TEMPERATURE):
    """Calibrate raw probability around decision threshold using temperature scaling."""
    p = min(max(float(raw_probability), 0.0001), 0.9999)
    threshold = min(max(float(threshold), 0.01), 0.99)
    logit = (math.log(p / (1.0 - p)) - math.log(threshold / (1.0 - threshold))) / temp
    calibrated = 1.0 / (1.0 + math.exp(-logit))
    return min(max(calibrated, 0.0), 1.0)


training_data = [

    # Vulnerable code

    (
        "query = 'SELECT * FROM users WHERE name=' + username\n"
        "cursor.execute(query)",
        1
    ),

    (
        "user = input('name')\n"
        "query = f'SELECT * FROM users WHERE name={user}'\n"
        "cursor.execute(query)",
        1
    ),

    (
        "os.system('ping ' + host)",
        1
    ),

    (
        "subprocess.run(command, shell=True)",
        1
    ),

    (
        "open('/tmp/' + filename)",
        1
    ),

    (
        "return mark_safe('<h1>' + username + '</h1>')",
        1
    ),

    (
        "eval(user_input)",
        1
    ),

    (
        "exec(code_from_request)",
        1
    ),

    # Safe code

    (
        "cursor.execute("
        "'SELECT * FROM users WHERE name=?', "
        "(username,))",
        0
    ),

    (
        "cursor.execute("
        "'SELECT * FROM users WHERE id=?', "
        "(user_id,))",
        0
    ),

    (
        "subprocess.run("
        "['ping', host], shell=False)",
        0
    ),

    (
        "path = Path('/tmp') / safe_filename",
        0
    ),

    (
        "return escape(username)",
        0
    ),

    (
        "print('Hello', username)",
        0
    ),

    (
        "total = price * quantity",
        0
    ),

    (
        "if username == 'admin':\n"
        "    print('Welcome')",
        0
    )
]

training_data.extend(load_training_data())


texts = [
    item[0]
    for item in training_data
]

labels = [
    item[1]
    for item in training_data
]


model = Pipeline([
    (
        "tfidf",
        TfidfVectorizer(
            analyzer="char_wb",
            ngram_range=(3, 5)
        )
    ),

    (
        "classifier",
        LogisticRegression(
            max_iter=1000,
            random_state=42
        )
    )
])


model.fit(texts, labels)


def _recall_at_threshold(estimator, features, actual_labels):
    probabilities = estimator.predict_proba(features)
    vulnerable_index = list(estimator.classes_).index(1)
    predictions = probabilities[:, vulnerable_index] >= VULNERABLE_THRESHOLD
    return recall_score(actual_labels, predictions)


def evaluate_model():
    """Evaluate vulnerable-code recall with stratified five-fold CV."""
    cross_validation = StratifiedKFold(
        n_splits=5,
        shuffle=True,
        random_state=42,
    )
    fold_recalls = cross_val_score(
        model,
        texts,
        labels,
        cv=cross_validation,
        scoring=_recall_at_threshold,
    )

    return {
        "fold_recalls": [round(float(score), 4) for score in fold_recalls],
        "mean_recall": round(float(fold_recalls.mean()), 4),
        "std_recall": round(float(fold_recalls.std()), 4),
    }


def predict(code):

    probabilities = model.predict_proba([code])[0]

    classes = list(model.classes_)

    raw_vulnerable_probability = probabilities[
        classes.index(1)
    ]

    calibrated_vulnerable_prob = calibrate_probability(raw_vulnerable_probability)
    calibrated_safe_prob = 1.0 - calibrated_vulnerable_prob

    vulnerable = bool(raw_vulnerable_probability >= VULNERABLE_THRESHOLD)

    return {
        "vulnerable": vulnerable,

        "vulnerable_probability":
            round(float(calibrated_vulnerable_prob), 4),

        "safe_probability":
            round(float(calibrated_safe_prob), 4)
    }


if __name__ == "__main__":
    evaluation = evaluate_model()
    print("Stratified 5-fold vulnerable recall:")
    print("Per-fold:", evaluation["fold_recalls"])
    print("Mean:", evaluation["mean_recall"])
    print("Standard deviation:", evaluation["std_recall"])