import sqlite3

def process_user_data(user_input):
    conn = sqlite3.connect('app.db')
    cursor = conn.cursor()
    # ❌ BUG: SQL Injection via f-string langsung di dalam execute
    cursor.execute(f"SELECT * FROM tasks WHERE user_id = '{user_input}'")
    return cursor.fetchall()
# 🚨 Triggering Watch Mode Test!
