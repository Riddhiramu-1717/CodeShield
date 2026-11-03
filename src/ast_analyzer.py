import ast


class CodeAnalyzer(ast.NodeVisitor):

    def __init__(self):
        self.features = {
            "user_inputs": [],
            "calls": [],
            "dangerous_calls": [],
            "string_concatenations": [],
            "formatted_strings": []
        }

    def visit_Call(self, node):

        name = self._call_name(node)

        if name:
            self.features["calls"].append(name)

            dangerous = {
                "os.system",
                "os.popen",
                "subprocess.run",
                "subprocess.call",
                "subprocess.Popen",
                "eval",
                "exec",
                "cursor.execute",
                "execute"
            }

            if name in dangerous or name.endswith(".execute"):
                self.features["dangerous_calls"].append({
                    "name": name,
                    "line": node.lineno
                })

            if name == "input":
                self.features["user_inputs"].append({
                    "line": node.lineno
                })

        self.generic_visit(node)

    def visit_BinOp(self, node):

        if isinstance(node.op, ast.Add):
            self.features["string_concatenations"].append(
                node.lineno
            )

        self.generic_visit(node)

    def visit_JoinedStr(self, node):

        self.features["formatted_strings"].append(
            node.lineno
        )

        self.generic_visit(node)

    @staticmethod
    def _call_name(node):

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

        return None


def analyze_code(code):

    try:
        tree = ast.parse(code)

    except SyntaxError as error:

        return {
            "valid_python": False,
            "syntax_error": str(error),
            "features": None
        }

    analyzer = CodeAnalyzer()
    analyzer.visit(tree)

    return {
        "valid_python": True,
        "syntax_error": None,
        "features": analyzer.features
    }