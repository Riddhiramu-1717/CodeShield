import csv
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent

CSV_FILE = BASE_DIR / "BenchmarkPython" / "expectedresults-0.1.csv"

CODE_DIR = BASE_DIR / "BenchmarkPython" / "testcode"


# CWE categories currently supported by CodeShield
SUPPORTED_CWES = {
    "22",   # Path Traversal
    "78",   # Command Injection
    "79",   # XSS
    "89",   # SQL Injection
    "94",   # Code Injection
    "95"    # Eval/Exec
}


def load_training_data():
    training_data = []

    with open(CSV_FILE, "r", encoding="utf-8") as file:
        reader = csv.reader(
            line for line in file
            if not line.startswith("#")
        )

        for row in reader:
            test_name = row[0]
            real_vulnerability = row[2].lower()
            cwe = row[3]

            if cwe not in SUPPORTED_CWES:
                continue

            code_file = CODE_DIR / f"{test_name}.py"

            if not code_file.exists():
                print(f"File not found: {code_file}")
                continue

            code = code_file.read_text(encoding="utf-8")
            label = 1 if real_vulnerability == "true" else 0
            training_data.append((code, label))

    return training_data


if __name__ == "__main__":
    training_data = load_training_data()

    print("Dataset created")
    print("----------------")
    print("Total samples:", len(training_data))
    print(
        "Vulnerable samples:",
        sum(1 for _, label in training_data if label == 1)
    )
    print(
        "Safe samples:",
        sum(1 for _, label in training_data if label == 0)
    )