import sys
import os

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from src.sql_detector import detect_sql_injection


safe_delete = '''
name = input("Enter name")
query = "DELETE FROM users WHERE name = ?"
cursor.execute(query, (name,))
'''

print(detect_sql_injection(safe_delete))

multiple_vulnerable = '''
username = input("Username: ")
password = input("Password: ")

query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'"

cursor.execute(query)
'''

multiple_safe = '''
username = input("Username: ")
password = input("Password: ")

query = "SELECT * FROM users WHERE username = ? AND password = ?"

cursor.execute(query, (username, password))
'''

print(detect_sql_injection(multiple_vulnerable))
print(detect_sql_injection(multiple_safe))