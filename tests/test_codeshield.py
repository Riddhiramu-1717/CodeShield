import unittest

from src.ml_model import predict
from src.risk_engine import scan_code


class TestCodeShield(unittest.TestCase):

    def test_ml_prediction_probabilities_are_valid(self):
        prediction = predict("print('hello')")

        self.assertIsInstance(
            prediction["vulnerable"],
            bool
        )
        self.assertGreaterEqual(
            prediction["vulnerable_probability"],
            0
        )
        self.assertLessEqual(
            prediction["vulnerable_probability"],
            1
        )
        self.assertAlmostEqual(
            prediction["vulnerable_probability"]
            + prediction["safe_probability"],
            1,
            places=3
        )

    def test_sql_injection(self):

        code = '''
username = input("Username")

query = "SELECT * FROM users WHERE name='" + username + "'"

cursor.execute(query)
'''

        result = scan_code(code)

        self.assertTrue(
            result["valid_python"]
        )

        self.assertTrue(
            any(
                finding["type"]
                == "SQL Injection"

                for finding
                in result["findings"]
            )
        )

        self.assertEqual(
            result["risk"]["level"],
            "HIGH"
        )


    def test_safe_sql(self):

        code = '''
username = input("Username")

cursor.execute(
    "SELECT * FROM users WHERE name=?",
    (username,)
)
'''

        result = scan_code(code)

        self.assertFalse(
            any(
                finding["type"]
                == "SQL Injection"

                for finding
                in result["findings"]
            )
        )


    def test_command_injection(self):

        code = '''
import os

host = input("Host")

os.system("ping " + host)
'''

        result = scan_code(code)

        self.assertTrue(
            any(
                finding["type"]
                == "Command Injection"

                for finding
                in result["findings"]
            )
        )


    def test_path_traversal(self):

        code = '''
filename = input("File")

data = open(filename).read()
'''

        result = scan_code(code)

        self.assertTrue(
            any(
                finding["type"]
                == "Path Traversal"

                for finding
                in result["findings"]
            )
        )


    def test_eval(self):

        code = '''
user_code = input("Code")

eval(user_code)
'''

        result = scan_code(code)

        self.assertTrue(
            any(
                finding["type"]
                == "Insecure Code Execution"

                for finding
                in result["findings"]
            )
        )


    def test_syntax_error(self):

        code = '''
if True
    print("hello")
'''

        result = scan_code(code)

        self.assertFalse(
            result["valid_python"]
        )

        self.assertEqual(
            result["risk"]["level"],
            "INVALID"
        )


if __name__ == "__main__":
    unittest.main()