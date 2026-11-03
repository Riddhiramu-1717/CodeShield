import json
import os

import requests


OLLAMA_URL = os.getenv(
    "OLLAMA_URL",
    "http://localhost:11434/api/generate"
)

OLLAMA_MODEL = os.getenv(
    "OLLAMA_MODEL",
    "llama3.2"
)


FALLBACK_EXPLANATIONS = {
    "SQL Injection": {
        "why_vulnerable": (
            "User-controlled input is directly combined with a SQL "
            "query. This can allow the input to affect the structure "
            "of the SQL statement."
        ),
        "safer_version": (
            "Use a parameterized query instead of concatenating "
            "user input into the SQL statement."
        ),
        "why_safer": (
            "Parameterized queries keep user input separate from "
            "the SQL command, so the input is treated as data "
            "rather than SQL code."
        ),
    },

    "Command Injection": {
        "why_vulnerable": (
            "User-controlled input is passed to a system command. "
            "An attacker may be able to influence the command "
            "that is executed."
        ),
        "safer_version": (
            "Avoid constructing shell commands from user input. "
            "Use a fixed executable and pass validated arguments "
            "as separate arguments."
        ),
        "why_safer": (
            "Separating the executable from its arguments reduces "
            "the possibility of user input being interpreted as "
            "part of a system command."
        ),
    },

    "Path Traversal": {
        "why_vulnerable": (
            "A user-controlled filename is used to construct a "
            "file path without sufficient validation."
        ),
        "safer_version": (
            "Resolve the requested path and verify that it remains "
            "inside the intended base directory before accessing it."
        ),
        "why_safer": (
            "The directory-boundary check prevents a user from "
            "accessing files outside the intended directory."
        ),
    },

    "XSS": {
        "why_vulnerable": (
            "User-controlled content is rendered as HTML without "
            "sufficient output encoding."
        ),
        "safer_version": (
            "Escape user-controlled content before rendering it "
            "as HTML, and avoid marking untrusted content as safe."
        ),
        "why_safer": (
            "Output encoding prevents browser-executable content "
            "from being interpreted as trusted HTML or JavaScript."
        ),
    },

    "Insecure Code Execution": {
        "why_vulnerable": (
            "The application dynamically executes code using "
            "eval() or exec(). If the input is attacker-controlled, "
            "this can result in arbitrary code execution."
        ),
        "safer_version": (
            "Avoid eval() and exec(). Replace dynamic execution "
            "with explicit functions or controlled operations."
        ),
        "why_safer": (
            "Removing dynamic code execution prevents untrusted "
            "input from being interpreted as executable Python code."
        ),
    },
}


def fallback_explanation(finding):
    vulnerability = finding.get("type", "Security vulnerability")

    explanation = FALLBACK_EXPLANATIONS.get(
        vulnerability,
        {
            "why_vulnerable": finding.get(
                "message",
                "A potentially unsafe code pattern was detected."
            ),
            "safer_version": (
                "Review the flagged code and replace the unsafe "
                "operation with a validated and secure implementation."
            ),
            "why_safer": (
                "The recommended approach reduces the possibility "
                "of attacker-controlled input reaching a dangerous operation."
            ),
        },
    )

    return {
        "source": "fallback",
        "vulnerability": vulnerability,
        "why_vulnerable": explanation["why_vulnerable"],
        "safer_version": explanation["safer_version"],
        "why_safer": explanation["why_safer"],
    }


def explain_with_ollama(code, result):
    findings = result.get("findings", [])
    prompt = f"""
You are CodeShield, a defensive cybersecurity code reviewer.
Explain the risks in this Python source and recommend specific secure fixes.
Do not claim the code is safe if the scan reports findings.

Scan result:
{json.dumps(result, indent=2, default=str)}

Python source:
```python
{code}
```
"""

    payload = {
        "model": OLLAMA_MODEL,
        "prompt": prompt,
        "stream": False,
        "options": {"temperature": 0.2},
    }

    try:
        response = requests.post(
            OLLAMA_URL,
            json=payload,
            timeout=(5, 180),
        )
        response.raise_for_status()
        data = response.json()
        text = data.get("response") or data.get("message", {}).get("content")
        if isinstance(text, str) and text.strip():
            return {
                "source": f"{OLLAMA_MODEL} via Ollama",
                "text": text.strip(),
            }
        error = "Ollama returned an empty response."
    except (requests.RequestException, ValueError) as exc:
        error = str(exc)

    if findings:
        fallback_text = "\n\n".join(
            (
                f'{item["vulnerability"]}: {item["why_vulnerable"]}\n'
                f'Safer approach: {item["safer_version"]}\n'
                f'Why it helps: {item["why_safer"]}'
            )
            for item in (fallback_explanation(finding) for finding in findings)
        )
    else:
        fallback_text = (
            "No known vulnerability pattern was detected. "
            "This does not prove the code is completely secure; "
            "manual review is still recommended."
        )

    return {
        "source": f"fallback (Ollama request failed: {error})",
        "text": fallback_text,
    }