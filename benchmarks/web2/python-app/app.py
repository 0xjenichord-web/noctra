import sqlite3

def get_user_vulnerable(user_id):
    conn = sqlite3.connect('test.db')
    cursor = conn.cursor()
    
    # ❌ VULNERABLE: f-string formatting in SQL query
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(query)
    
    # ❌ VULNERABLE: .format() in SQL query
    cursor.execute("SELECT * FROM users WHERE name = '{}'".format(user_id))
    
    return cursor.fetchall()

def get_user_secure(user_id):
    conn = sqlite3.connect('test.db')
    cursor = conn.cursor()
    
    # ✅ SECURE: Parameterized query
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    
    return cursor.fetchall()
