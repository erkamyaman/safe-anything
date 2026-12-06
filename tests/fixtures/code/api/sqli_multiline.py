cur.execute(f"SELECT id FROM users WHERE id = {uid}")
msg = f"selected {n} files"
q = "SELECT " + cols + " FROM users WHERE id = " + uid
q2 = 'SELECT ' + cols + ' FROM users WHERE id = ' + uid
q3 = "SELECT " + cols + " FROM users WHERE id = '1'"
q4 = "SELECT " + cols +
    " FROM users WHERE id = " + uid
