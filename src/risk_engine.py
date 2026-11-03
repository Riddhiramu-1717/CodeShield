from src.ast_analyzer import analyze_code
from src.rule_engine import run_rules
from src.ml_model import predict


SEVERITY_SCORE = {
    "LOW": 20,
    "MEDIUM": 50,
    "HIGH": 80,
}


def calculate_risk(findings):
    if not findings:
        return {
            "score": 0,
            "level": "LOW",
        }

    highest_score = 0

    for finding in findings:
        severity = finding.get("severity", "LOW")
        score = SEVERITY_SCORE.get(severity, 20)

        if score > highest_score:
            highest_score = score

    if highest_score >= 70:
        level = "HIGH"
    elif highest_score >= 35:
        level = "MEDIUM"
    else:
        level = "LOW"

    return {
        "score": highest_score,
        "level": level,
    }


def scan_code(code):
    ast_result = analyze_code(code)

    if not ast_result["valid_python"]:
        return {
            "valid_python": False,
            "syntax_error": ast_result["syntax_error"],
            "findings": [],
            "ml": None,
            "risk": {
                "score": 0,
                "level": "INVALID",
            },
            "summary": "The submitted code contains a Python syntax error.",
        }

    findings = run_rules(code)

    ml_result = predict(code)

    risk = calculate_risk(findings)

    if findings:
        summary = (
            f"{len(findings)} security issue(s) detected. "
            f"Risk level: {risk['level']}."
        )
    else:
        summary = (
            "No known security vulnerability pattern was detected "
            "by the rule engine."
        )

    return {
        "valid_python": True,
        "syntax_error": None,
        "findings": findings,
        "ml": ml_result,
        "risk": risk,
        "summary": summary,
    }