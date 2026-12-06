User.find_by_sql("SELECT id FROM users WHERE id = #{id}")
sql = "SELECT id
  FROM users WHERE id = #{id}"
sql2 = "SELECT id
  FROM users WHERE id = " + id.to_s
User.where("name = ?", name)
