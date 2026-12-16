let out = Command::new("sh").arg("-c").arg(format!("ls {}", name)).output();
let out = std::process::Command::new("bash").args(["-c", &cmd]).status();
let out = Command::new("cmd.exe").arg("/C").arg(&line).spawn();
let out = Command::new("git").args(["status"]).output();
let out = Command::new("sh").arg("script.sh").output();
let rows = sqlx::query(&format!("SELECT * FROM users WHERE name = '{}'", name));
let rows = sqlx::query_as::<_, User>(&format!("SELECT * FROM users WHERE id = {id}"));
conn.execute(&format!("DELETE FROM sessions WHERE user = '{}'", user), [])?;
let rows = sqlx::query("SELECT * FROM users WHERE id = $1").bind(id);
let rows = sqlx::query!("SELECT * FROM users WHERE id = $1", id);
let msg = query(&format!("selected {} rows", n));
let client = reqwest::Client::builder().danger_accept_invalid_certs(true).build();
let tls = native_tls::TlsConnector::builder().danger_accept_invalid_hostnames(true).build();
let client = reqwest::Client::builder().danger_accept_invalid_certs(false).build();
let digest = md5::compute(data);
let mut hasher = Sha1::new();
let safe = Sha256::digest(data);
validation.insecure_disable_signature_validation();
let unchecked = jsonwebtoken::dangerous_insecure_decode::<Claims>(token);
let checked = decode::<Claims>(token, &key, &Validation::new(Algorithm::HS256));
let rows = diesel::sql_query(format!("SELECT id FROM users WHERE name = '{}'", name));
let fixed = diesel::sql_query("SELECT id FROM users WHERE name = $1").bind::<Text, _>(name);
let out = Command::new("sh")
    .arg("-c")
    .arg(&user_cmd)
    .output();
let deploy = Command::new("sh")
    .arg("deploy.sh")
    .output();
let one = client.query_one(&format!("SELECT * FROM users WHERE id = '{}'", id), &[]).await;
let opt = client.query_opt(&format!("SELECT * FROM users WHERE id = '{id}'"), &[]).await;
let stmt = conn.prepare_cached(&format!("SELECT * FROM users WHERE id = '{}'", id));
let safe_one = client.query_one("SELECT * FROM users WHERE id = $1", &[&id]).await;
let z = Command::new("zsh").arg("-c").arg(&user_cmd).output();
let p = Command::new("powershell").args(["-Command", &user_cmd]).output();
let build = Command::new("zsh").arg("build.zsh").output();
let des = Des::new_from_slice(&key).unwrap();
let tdes = TdesEde3::new(&key.into());
let rc4 = Rc4::<U16>::new(&key.into());
let ecb_enc = ecb::Encryptor::<aes::Aes128>::new(&key.into(), &iv.into());
let ecb_dec = ecb::Decryptor::<aes::Aes128>::new(&key.into());
type Aes128Ecb = Ecb<Aes128, Pkcs7>;
let gcm = Aes256Gcm::new_from_slice(&key).unwrap();
let cbc_enc = cbc::Encryptor::<aes::Aes128>::new(&key.into(), &iv.into());
let tdes_eee = TdesEee2::new_from_slice(&key).unwrap();
