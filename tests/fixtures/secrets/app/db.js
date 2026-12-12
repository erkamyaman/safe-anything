const url = "postgres://admin:{{fake:db-password}}@db.acme-prod.io:5432/app";
const local = "postgres://user:password@localhost:5432/app";
const tpl = `postgres://${user}:${pass}@${host}/db`;
// a URL such as https://user:token@host/repo.git is redacted
const shown = "postgres://app_user:****@db-prod.acme.io/app";
AccessToken: "xoxp-...",
const atlas = "mongodb+srv://<username>:<password>@cluster0.abcde.mongodb.net/test";
const cache = "redis://:{{fake:db-password}}@cache.acme-prod.io:6379/0";
const cacheDocs = "redis://:<password>@cache.acme-prod.io:6379";
const caches = "redis://:<password>@cache.acme-prod.io|redis://admin:{{fake:db-password}}@cache.acme-prod.io:6379";
