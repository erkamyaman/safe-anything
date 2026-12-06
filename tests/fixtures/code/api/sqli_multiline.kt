val a = "SELECT id FROM users WHERE id = $id"
val c = """SELECT id
    FROM users
    WHERE id = $id"""
val d = "SELECT id FROM users WHERE id = ?"
val q = """SELECT "id" FROM users WHERE id = $id"""
val r = """SELECT "id"
    FROM users
    WHERE id = $id"""
val s = """SELECT "id" FROM users WHERE id = 1"""
val m = """Selected $n rows from $table"""
val n = """Select a date range: $from - $to"""
val o = """Select between ${from} and ${to}"""
val p = """Select rows between $dateFrom and $dateTo"""
val u = """SELECT id FROM "$table" WHERE id = 1"""
