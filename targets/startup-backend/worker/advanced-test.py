import sqlite3
from django.http import HttpRequest

def get_user_data(request):
    # SOURCE: Data dari user (Tainted!)
    user_id = request.GET['id']
    
    # PROPAGATION: Pindah ke variabel query
    query = f"SELECT * FROM users WHERE id = {user_id}"
    
    conn = sqlite3.connect('app.db')
    cursor = conn.cursor()
    
    # SINK: Eksekusi query
    # Pattern matching biasa akan melewatkan ini karena tidak ada f-string di sini!
    cursor.execute(query)
    
    return cursor.fetchall()
