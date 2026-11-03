import sys
from pathlib import Path

import streamlit as st


ROOT = Path(__file__).resolve().parent.parent

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


from src.risk_engine import scan_code
from src.llm import explain_with_ollama
from src.report import (
    create_report,
    report_as_json
)


st.set_page_config(
    page_title="CodeShield",
    page_icon="🛡️",
    layout="wide"
)


st.title("🛡️ CodeShield")

st.subheader(
    "AI-Powered Code Security Reviewer"
)

st.write(
    "CodeShield combines AST analysis, "
    "rule-based security detection, "
    "machine learning and optional "
    "local Generative AI."
)


default_code = '''username = input("Enter username")

query = "SELECT * FROM users WHERE username = '" + username + "'"

cursor.execute(query)
'''


code = st.text_area(
    "Paste Python source code",
    value=default_code,
    height=350
)


if st.button(
    "Scan Code",
    type="primary"
):

    if not code.strip():

        st.warning(
            "Please enter Python code."
        )

        st.stop()


    with st.spinner(
        "Analyzing code..."
    ):

        result = scan_code(code)


    if not result["valid_python"]:

        st.error(
            "Invalid Python syntax"
        )

        st.code(
            result["syntax_error"]
        )

        st.stop()


    risk = result["risk"]


    st.markdown(
        "### Security Result"
    )


    col1, col2, col3 = st.columns(3)


    with col1:

        st.metric(
            "Risk Level",
            risk["level"]
        )


    with col2:

        st.metric(
            "Risk Score",
            f'{risk["score"]}/100'
        )


    with col3:

        st.metric(
            "Findings",
            len(result["findings"])
        )


    st.info(
        result["summary"]
    )


    st.markdown(
        "### Vulnerabilities"
    )


    if result["findings"]:

        for index, finding in enumerate(
            result["findings"],
            1
        ):

            with st.expander(
                f'{index}. '
                f'{finding["type"]} — '
                f'{finding["severity"]}',
                expanded=True
            ):

                st.write(
                    f'**CWE:** '
                    f'{finding["cwe"]}'
                )

                st.write(
                    f'**Line:** '
                    f'{finding["line"]}'
                )

                st.write(
                    f'**Message:** '
                    f'{finding["message"]}'
                )

                if finding["source"]:

                    st.code(
                        finding["source"],
                        language="python"
                    )

    else:

        st.success(
            "No explicit rule-based "
            "vulnerability was detected."
        )


    st.markdown(
        "### ML Analysis (Experimental)"
    )

    st.caption(
        "The model is tuned to prioritize finding vulnerable examples, "
        "but is trained on a small benchmark dataset and may produce "
        "false positives or miss vulnerabilities. These scores are not "
        "proof that code is safe; review the rule-based findings and code."
    )

    if result["findings"]:
        st.warning(
            "The rule engine detected known vulnerability patterns above. "
            "Those findings take precedence over the experimental ML score."
        )


    ml = result["ml"]


    st.write(
        "Vulnerable probability: "
        f'{ml["vulnerable_probability"]:.2%}'
    )

    st.write(
        "Safe probability: "
        f'{ml["safe_probability"]:.2%}'
    )


    st.markdown(
        "### AI Security Explanation"
    )


    with st.spinner(
        "Generating explanation..."
    ):

        explanation = explain_with_ollama(
            code,
            result
        )


    st.caption(
        "Explanation source: "
        f'{explanation["source"]}'
    )

    st.write(
        explanation["text"]
    )


    report = create_report(
        code,
        result,
        explanation
    )


    st.download_button(
        "📄 Download JSON Security Report",

        data=report_as_json(report),

        file_name="codeshield_report.json",

        mime="application/json"
    )