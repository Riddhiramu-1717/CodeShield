# CodeShield


AI-Powered Code Security Reviewer

CodeShield is an AI-powered source code security reviewer that combines cybersecurity, machine learning, program analysis, and Generative AI to detect and remediate vulnerabilities in source code.

## Machine-learning model

The experimental classifier combines character TF-IDF features with logistic
regression, using the supported CWE samples from the OWASP Benchmark for Python
and a small set of additional examples. Run `python -m src.ml_model` from the
project root to evaluate vulnerable-code recall using stratified five-fold
cross-validation. The command reports recall for each fold, the mean, and the
standard deviation.

These cross-validation results are specific to this benchmark dataset and do
not guarantee performance on new projects. Related benchmark examples may also
make cross-validation scores more optimistic than performance on unrelated
code. The model is retrained on the full combined dataset for app predictions.
It can still miss vulnerabilities or produce false positives. The rule engine
supplies the explicit findings and risk level; treat its known-pattern findings
as more actionable than the experimental ML score, and do not interpret a high
safe score as proof of security.