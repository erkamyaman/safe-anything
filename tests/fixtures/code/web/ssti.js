app.post("/a", (req, res) => res.send(ejs.render(req.body.tpl)));
app.post("/b", (req, res) => res.send(pug.render(req.body.tpl)));
app.post("/c", (req, res) => res.send(Handlebars.compile(req.body.tpl)({})));
app.post("/d", (req, res) => res.send(_.template(req.body.tpl)({})));
app.post("/e", (req, res) => res.send(ejs.render("<h1><%= name %></h1>", { name: req.body.name })));
app.post("/f", (req, res) => res.send(ejs.render(`<h1>${req.query.name}</h1>`)));
app.post("/g", (req, res) => res.send(lodash.template("<h1>" + req.query.name + "</h1>")({})));
app.post("/h", (req, res) => res.send(ejs.render(readFileSync("page.ejs", "utf8"), { q: req.query.q })));
app.post("/i", (req, res) => res.send(ejs.compile("<h1>" + escape(req.query.name) + "</h1>")({})));
