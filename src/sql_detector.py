def detect_sql_injection(code):
    sql_keywords = ["SELECT", "INSERT", "UPDATE", "DELETE"]

    has_sql = False

    for keyword in sql_keywords:
        if keyword in code:
            has_sql = True

    if "input(" in code and has_sql and "execute(" in code:

        lines = code.splitlines()
        clean_code = code.replace(" ", "")

        for line in lines:
            clean_line = line.replace(" ", "")

            if "=input(" in clean_line:
                variable_name = clean_line.split("=")[0].strip()

                if "+" + variable_name in clean_code:
                    return True

    return False