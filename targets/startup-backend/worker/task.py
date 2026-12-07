import sqlite3
def process_user_data(user_input):
    conn = sqlite3.connect('app.db')
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM tasks WHERE user_id = ?", (user_input,))
    return cursor.fetchall()
# Test dari Linux - Cepat sekali!
# Test Linux berhasil!
