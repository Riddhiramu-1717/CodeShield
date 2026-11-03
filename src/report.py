import json


def create_report(code, result, explanation):
    return {
        "code": code,
        "result": result,
        "explanation": explanation,
    }


def report_as_json(report):
    def default(value):
        if hasattr(value, "item"):
            return value.item()
        raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")

    return json.dumps(report, indent=2, default=default)
