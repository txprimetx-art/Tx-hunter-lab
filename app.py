# TX HUNTER AI - Security Testing Lab
# Intentionally vulnerable training example.
# Do not use in production.

def find_user(username):
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    print("Demo SQL query:", query)
    return query


def home():
    print("Welcome to TX HUNTER Security Lab")


if __name__ == "__main__":
    home()
    find_user("test_user")
