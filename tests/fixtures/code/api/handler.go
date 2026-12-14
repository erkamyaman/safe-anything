cmd := exec.Command("sh", "-c", userCmd)
cmd := exec.Command("git", "log")
q := fmt.Sprintf("SELECT * FROM users WHERE id = %s", id)
tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
h := md5.New()
resp, err := http.Get(r.FormValue("u"))
resp, err := http.Get("https://api.example.com")
resp, err := http.Get(url)
rows, err := db.Query("SELECT * FROM t WHERE id=" + r.URL.Query().Get("id"))
rows, err := db.Query("SELECT * FROM t WHERE id=?", id)
row := db.QueryRowContext(r.Context(), "SELECT name FROM users WHERE id = " + id)
_, err = tx.ExecContext(ctx, "DELETE FROM sessions WHERE user = $1", user)
q2 := fmt.Sprintf(`DELETE FROM users WHERE name = '%s'`, name)
q3 := fmt.Sprintf("UPDATE users AS u SET name = '%s'", name)
msg1 := fmt.Sprintf("updated: %d nodes", n)
msg2 := fmt.Sprintf("selection is larger than %d bytes", n)
msg3 := fmt.Sprintf("Deletes %s", name)
msg4 := fmt.Sprintf("update check returned %d", code)
q4 := fmt.Sprintf("SELECT id\nFROM users\nWHERE email = '%s'", email)
rows2, err := db.Query("SELECT id\nFROM users WHERE id = " + id)
rows3, err := db.Query("selected\n" + n)
sum := md5.Sum([]byte(password))
h2 := sha1.Sum(data)
sum256 := sha256.Sum256(data)
sum2 := md5.Sum (data)
cookie := &http.Cookie{Name: "session", Secure: false}
cookie2 := &http.Cookie{Name: "session", HttpOnly: false}
cookie.Secure = false
cookie.HttpOnly = false
safeCookie := &http.Cookie{Name: "session", Secure: true, HttpOnly: true}
safeCookie.Secure = true
safeCookie.HttpOnly = true
multi := &http.Cookie{
	Name:   "session",
	Secure: false,
}
nested := &http.Cookie{Expires: time.Time{}, Secure: false}
settings.Secure = false
compound := &http.Cookie{Secure: false || true, HttpOnly: true}
commented := &http.Cookie{Secure: true, HttpOnly: true, /* Secure: false */}
stringy := &http.Cookie{Name: "Secure: false", Secure: true}
cookie.Secure = false || true
cookieOpts.HttpOnly = false
nestedStr := &http.Cookie{Unparsed: []string{"}"}, HttpOnly: false}
commentedMulti := &http.Cookie{
	Secure: true, // Secure: false
}
commentedComma := &http.Cookie{Secure: true /* Secure: false, */}
rawStringy := &http.Cookie{Name: `Secure: false`, Secure: true}
after := &http.Cookie{Secure: false}
runeDiv := &http.Cookie{MaxAge: 120/'x', Secure: false}
cookie.Secure = true // cookie.Secure = false
hint := "cookie.Secure = false;"
rawHint := `cookie.Secure = false`
sessionCookie.Secure = false
/* cookie.Secure = false */ sessionCookie.HttpOnly = false
hintThenLive := "cookie.Secure = false;"; sessionCookie.Secure = false
c := &http.Cookie{Name: "session", Secure: true, HttpOnly: true}
c.Secure = false
c.HttpOnly = true
settings.HttpOnly = false
d := http.Cookie{Name: "session", Secure: true, HttpOnly: true}
d.HttpOnly = false
func grouped(a, b *http.Cookie) {
	a.Secure = false
	b.HttpOnly = false
}
var e, f http.Cookie
e.Secure = false
f.Secure = false
func other() {
	g := &http.Cookie{Secure: true}
	g.Secure = false
}
g.Secure = false
sé := &http.Cookie{Secure: true}
sé.Secure = false
é.Secure = false
func shadow() {
	h := &http.Cookie{Secure: true}
	{
		h := settings
		h.Secure = false
	}
	h.Secure = false
}
func paramShadow(i *http.Cookie) {
	i.Secure = false
}
i.Secure = false
func reuse(j *http.Cookie) {
	j, err := refresh(j)
	_ = err
	j.Secure = false
}
func initializerShadow(k *http.Cookie) {
	{
		k := func() Settings { k.Secure = false; return Settings{} }()
		k.Secure = false
		_ = k
	}
	k.Secure = false
}
