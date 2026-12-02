def sorted_items(cursor, column):
    cursor.execute("SELECT name FROM items WHERE active = ? ORDER BY " + column, (1,))


def named_item(cursor, name):
    cursor.execute("SELECT name FROM items WHERE name = ?", (name,))


def allowed_items(cursor, column):
    cursor.execute("SELECT name FROM items ORDER BY " + column)
