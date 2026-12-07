User.find_by_sql("SELECT id FROM users WHERE id = #{id}")
sql = "SELECT id
  FROM users WHERE id = #{id}"
sql2 = "SELECT id
  FROM users WHERE id = " + id.to_s
User.where("name = ?", name)
users = User.where("SELECT id
  FROM users WHERE id = #{connection.quote(id)}")
users = User.where("SELECT id FROM users WHERE id = #{connection.quote(id)}")
users = User.where("SELECT id FROM users WHERE id = #{id}
  AND n = #{n.to_i}")
sql = "SELECT #{col}
  FROM users WHERE id = #{connection.quote(id)}"
q = "SELECT #{col}
  FROM users WHERE id = " + connection.quote(id)
users = User.where("SELECT id
  FROM users WHERE name = '#{name}' AND id = #{connection.quote(id)}")
users = User.where("SELECT id
  FROM users WHERE id = #{connection.quote(id)} AND name = '#{name}'")
users = User.where("SELECT id FROM users WHERE id = #{connection.quote(id)} AND name = '#{name}'")
users = User.where("SELECT id FROM users WHERE id = #{connection.quote(id)} AND name = #{connection.quote(name)}")
