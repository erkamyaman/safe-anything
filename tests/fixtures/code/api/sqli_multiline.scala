val a = s"SELECT id FROM users WHERE id = $id"
val b = s"""SELECT id
    FROM users
    WHERE id = $id"""
val d = s"Selected $n users from the list"
val q = s"""SELECT "id" FROM users WHERE id = $id"""
val r = s"""SELECT "id"
    FROM users
    WHERE id = $id"""
val s = s"""Selected $n users"""
val m = s"""Selected $n rows from $table"""
val n = s"""Select a date range: $from - $to"""
val o = s"""Select between ${from} and ${to}"""
val p = s"""Select rows between $dateFrom and $dateTo"""
val u = s"""SELECT id FROM "$table" WHERE id = 1"""
