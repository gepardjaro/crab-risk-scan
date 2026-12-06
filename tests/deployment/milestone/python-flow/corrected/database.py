def lookup(cursor, name):
    cursor.execute("SELECT id FROM items WHERE name = ?", (name,))
