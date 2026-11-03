import sys, os
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))



from src.sql_detector  import  detect_sql_injection


vulnerable_code = '''
username = input("Enter username")
query = "SELECT * FROM users WHERE username = '" + username + "'"
cursor.execute(query)
'''

safe_code = '''
email = input("Enter email")
query = "SELECT * FROM users WHERE email = ?"
cursor.execute(query, (email,))
'''

normal_code = '''
name = input("Enter name")
print(name)
'''

print(detect_sql_injection(vulnerable_code))
print(detect_sql_injection(safe_code))
print(detect_sql_injection(normal_code))

spacing_test = '''
user   =   input("Enter user")
query = "SELECT * FROM users WHERE name = '" + user + "'"
cursor.execute(query)
'''

print(detect_sql_injection(spacing_test))