import ast


def get_call_name(node):

    if isinstance(node.func, ast.Name):
        return node.func.id

    if isinstance(node.func, ast.Attribute):

        parts = []
        current = node.func

        while isinstance(current, ast.Attribute):
            parts.append(current.attr)
            current = current.value

        if isinstance(current, ast.Name):
            parts.append(current.id)
            return ".".join(reversed(parts))

    return ""


def source_code(code, node):

    try:
        return ast.get_source_segment(code, node) or ""
    except Exception:
        return ""


def detect_sql_injection(code):

    findings = []

    try:
        tree = ast.parse(code)
    except SyntaxError:
        return findings

    input_variables = set()
    assigned_queries = {}

    for node in ast.walk(tree):

        if isinstance(node, ast.Assign):

            if (
                isinstance(node.value, ast.Call)
                and get_call_name(node.value) == "input"
            ):

                for target in node.targets:

                    if isinstance(target, ast.Name):
                        input_variables.add(target.id)

            if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                assigned_queries[node.targets[0].id] = node.value

    def expr_has_input(expr):
        if expr is None:
            return False

        names = {
            n.id
            for n in ast.walk(expr)
            if isinstance(n, ast.Name)
        }
        return bool(names.intersection(input_variables))

    for node in ast.walk(tree):

        if not isinstance(node, ast.Call):
            continue

        if get_call_name(node) not in {
            "cursor.execute",
            "execute",
            "connection.execute"
        }:
            continue

        if not node.args:
            continue

        query = node.args[0]

        if isinstance(query, ast.Name) and query.id in assigned_queries:
            query = assigned_queries[query.id]

        if (
            isinstance(query, ast.BinOp)
            and isinstance(query.op, ast.Add)
            and expr_has_input(query)
        ):

            findings.append({
                "type": "SQL Injection",
                "severity": "HIGH",
                "line": node.lineno,
                "cwe": "CWE-89",
                "message":
                    "User input is concatenated into a SQL query.",
                "source": source_code(code, node)
            })

        elif (
            isinstance(query, ast.JoinedStr)
            and expr_has_input(query)
        ):

            findings.append({
                "type": "SQL Injection",
                "severity": "HIGH",
                "line": node.lineno,
                "cwe": "CWE-89",
                "message":
                    "User input is interpolated into a SQL query.",
                "source": source_code(code, node)
            })

    return findings


def detect_command_injection(code):

    findings = []

    try:
        tree = ast.parse(code)
    except SyntaxError:
        return findings

    dangerous_functions = {
        "os.system",
        "os.popen",
        "subprocess.run",
        "subprocess.call",
        "subprocess.Popen"
    }

    for node in ast.walk(tree):

        if not isinstance(node, ast.Call):
            continue

        name = get_call_name(node)

        if name not in dangerous_functions:
            continue

        has_variable = any(
            isinstance(n, ast.Name)
            for n in ast.walk(node)
        )

        if has_variable:

            findings.append({
                "type": "Command Injection",
                "severity": "HIGH",
                "line": node.lineno,
                "cwe": "CWE-78",
                "message":
                    "A variable is used in a system command.",
                "source": source_code(code, node)
            })

    return findings


def detect_path_traversal(code):

    findings = []

    try:
        tree = ast.parse(code)
    except SyntaxError:
        return findings

    file_functions = {
        "open",
        "os.open",
        "Path.open"
    }

    for node in ast.walk(tree):

        if not isinstance(node, ast.Call):
            continue

        if get_call_name(node) not in file_functions:
            continue

        if not node.args:
            continue

        path = node.args[0]

        if isinstance(
            path,
            (ast.Name, ast.BinOp, ast.JoinedStr)
        ):

            findings.append({
                "type": "Path Traversal",
                "severity": "MEDIUM",
                "line": node.lineno,
                "cwe": "CWE-22",
                "message":
                    "A variable is used as a file path without visible validation.",
                "source": source_code(code, node)
            })

    return findings


def detect_xss(code):

    findings = []

    try:
        tree = ast.parse(code)
    except SyntaxError:
        return findings

    risky_functions = {
        "mark_safe",
        "Markup",
        "render_template_string"
    }

    for node in ast.walk(tree):

        if not isinstance(node, ast.Call):
            continue

        if get_call_name(node) in risky_functions:

            findings.append({
                "type": "Cross-Site Scripting",
                "severity": "HIGH",
                "line": node.lineno,
                "cwe": "CWE-79",
                "message":
                    "Dynamic content is rendered without visible output encoding.",
                "source": source_code(code, node)
            })

    return findings


def detect_insecure_execution(code):

    findings = []

    try:
        tree = ast.parse(code)
    except SyntaxError:
        return findings

    for node in ast.walk(tree):

        if not isinstance(node, ast.Call):
            continue

        if get_call_name(node) in {"eval", "exec"}:

            findings.append({
                "type": "Insecure Code Execution",
                "severity": "HIGH",
                "line": node.lineno,
                "cwe": "CWE-95",
                "message":
                    "eval() or exec() can execute dynamically supplied code.",
                "source": source_code(code, node)
            })

    return findings


def run_rules(code):

    findings = []

    findings.extend(detect_sql_injection(code))
    findings.extend(detect_command_injection(code))
    findings.extend(detect_path_traversal(code))
    findings.extend(detect_xss(code))
    findings.extend(detect_insecure_execution(code))

    return findings