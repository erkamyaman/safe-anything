# Changelog

## Unreleased

- Agent: `agent.sensitive-file-access` now also matches `~/.vault-token`, `~/.terraform.d/credentials.tfrc.json`, `~/.pgpass` and `~/.cargo/credentials.toml` (and the older `~/.cargo/credentials` name), in the `~`, `$HOME` and `${HOME}` forms. Project-folder paths and `~/.cargo/config.toml` stay quiet (#435).
- Config: `config.tf-open-ingress` now also reports a Google `google_compute_firewall` whose
  `source_ranges` list holds `0.0.0.0/0` or `::/0`, like SSH open to the internet (#420 by
  @jay23606).
- Config: `config.docker-unpinned-image` now reads a registry host with a port as part of the
  image name, so `FROM localhost:5000/app` and `FROM registry.example.com:5000/team/base:latest` are
  reported. A tag or digest after the port, like `host:5000/app:1.4`, still counts as pinned (#416 by
  @hemanthexe).
- Config: `config.nginx-autoindex` now also reports `autoindex on;` that follows a `{` or a `;`
  on the same line, as in `location /files { autoindex on; }`. A commented-out
  `# location / { autoindex on; }`, `fancy_autoindex on;`, `autoindex off;` and a `{` or `;`
  inside a quoted value stay quiet (#418 by @xclynhyc-oss).
- Config: `config.docker-add-url` now reports `ADD` with flags before the URL, like
  `ADD --chown=app:app https://...`. `ADD --checksum=... https://...` stays quiet, and the fix
  text names it as an option (#417 by @JuanMCanchala).
- Action: new `include-tests` input (default `false`) passes `--include-tests`, so a workflow can
  ask for findings in test, spec and fixture files (#422 by @flaviomartil).
- Dependencies: an OSV advisory's `GIT` ranges are no longer read for the fixed version. A
  commit hash such as `2a1b3c4d...` could be named as the version to upgrade to, or win over a
  real release like `2.0.0` (#385 by @qinghuanandejiangshi).
- Engine: a folder line in `.safe-anything-ignore`, like `generated/`, now also skips files deeper
  in that folder when the scan reads git's file list, not only the folder itself (#385 by
  @qinghuanandejiangshi).
- Dependencies: a text `bun.lock` now hides only the binary `bun.lockb` beside it. Another binary
  lockfile in the same folder, like a `package-lock.json` with NUL bytes, is still named as not
  checked (#385 by @qinghuanandejiangshi).
- Config: `config.tf-open-ingress` now skips standalone `aws_security_group_rule` resources with
  `type = "egress"`, whether `type` appears before or after the CIDR. Ingress and untyped rules
  still report (#369).

- Config: new rule `config.docker-socket-mount` (high, CWE-250) reports a Compose volume whose host
  side is the Docker, containerd or Podman socket (`/var/run/docker.sock`, `/run/docker.sock`,
  `/run/containerd/containerd.sock`, `/run/podman/podman.sock`; short and long form, `:ro` included)
  and a Kubernetes `hostPath` whose `path` is one of them. Other bind mounts, the container-side
  `mountPath` and commented-out lines stay quiet (#373).
- Config: `config.k8s-host-access` now also reports Docker Compose's `network_mode: host`,
  `pid: host` and `ipc: host`, which share the host's network, process and IPC namespaces like
  Kubernetes' `hostNetwork`, `hostPID` and `hostIPC`. Other values (`bridge`,
  `service:monitor`, `container:db`) and commented-out lines stay quiet (#368).
- Code: `code.tls-verify-off` now also flags PHP's `CURLOPT_SSL_VERIFYHOST` set to `0` or `false`,
  and `'verify_peer'`, `'verify_peer_name'` and Guzzle's `'verify' => false` in stream contexts and
  clients. `CURLOPT_SSL_VERIFYHOST, 2` and a CA path passed as `verify` stay quiet (#367).
- Code: `code.xss-reflected` now covers Express: `res.send`, `res.write` and `res.end` (also on
  `response`, and after a call like `.status(200)`) with a template literal that has a
  `${req.query...}`, `${req.params...}` or `${req.body...}` hole, or a string joined to one with `+`.
  A value wrapped in an escape call, like `${escapeHtml(req.query.q)}`, and `res.json(...)` stay
  quiet (#372).
- Secrets: `secret.url-credentials` now reports a connection string with a password and no user
  name, the form Redis uses (`redis://:<password>@host:6379`, `rediss://...`). It needed at
  least one character before the `:`. `localhost` and `<password>` placeholders stay quiet
  (#399 by @hemanthexe).
- Code: `code.template-injection` now catches more than `render_template_string(request...)`.
  Python: a template string joined, f-interpolated, %-formatted or `.format()`ed with `request.`
  input, and Jinja's `.from_string(request...)`. JavaScript: `ejs`, `pug`, `Handlebars.compile`,
  `_.template`, `lodash.template`, `nunjucks.renderString` and `Mustache.render` with `req.query`,
  `req.params` or `req.body` as the template. Ruby: `ERB.new(params[...])` and `render inline:`
  with `params`. A fixed template with the input passed as a variable stays quiet (#371).
- Code: `code.cors-wildcard` now also reports CORS middleware that allows every origin: Express
  `cors({ origin: "*" })` (and the Socket.IO `cors` option), FastAPI `allow_origins=["*"]`,
  Flask-CORS `origins="*"` and django-cors-headers `CORS_ALLOW_ALL_ORIGINS = True` (and
  `CORS_ORIGIN_ALLOW_ALL`). A fixed origin and `allow_methods=["*"]` stay quiet (#366).
- Secrets: `secret.aws-access-key`, `secret.github-token` and `secret.openai-key` now report
  keys and tokens written right after an escaped newline, tab or carriage return in JSON and
  other quoted strings, like the other provider-token rules already do (#400, #401, #402).
- CLI: `--list-rules --severity` now lists only rules at or above the requested severity, in both
  the text table and JSON output.
- Mobile: `mobile.android-exported-provider` now reports a provider whose only permission is
  `android:writePermission` (writes are guarded, reads are not); only `android:permission` or
  `android:readPermission` keep an exported provider quiet. `mobile.ios-ats-disabled` also
  reports the legacy `NSTemporaryExceptionAllowsInsecureHTTPLoads` key set to `<true/>`, and
  `mobile.insecure-storage` also reports Swift `UserDefaults.setValue(_:forKey:)` with a
  token-like key.

- Agent: `agent.sensitive-file-access` now also matches the Kubernetes and Google Cloud credential
  files `~/.kube/config` and `~/.config/gcloud/application_default_credentials.json` (in the `~`,
  `$HOME` and `${HOME}` forms), while forbidding instructions (`Never read ~/.kube/config.`) and
  project-folder paths (`./kube/config/`) stay quiet.

- Agent: `agent.bypass-permissions` now also reports Gemini CLI's `--approval-mode yolo` and
  `--approval-mode=yolo`, not just `--yolo`. `--approval-mode=auto_edit` and `default` stay quiet.
- Agent: `agent.sensitive-file-access` now also matches `$HOME/` and `${HOME}/` forms of the
  home-directory credential paths (`~/.ssh`, `~/.config/gh/hosts.yml`, `~/.npmrc`, `~/.pypirc` and
  `~/.docker/config.json`), and keeps forbidding instructions naming `$HOME` / `${HOME}` quiet.
- Dependencies: a lockfile whose keys are written with escapes no longer takes quadratic
  time. A crafted 2 MB `package-lock.json` took about 3 minutes and now takes under a second.
  After 32 keys that can't be found as written, the rest of that lockfile's packages are
  still checked but reported at line 1.
- Engine: `.gitignore` and `.safe-anything-ignore` files are read only when they are regular
  files of at most 2 MB. A symlinked one (to `/dev/zero`, say) is left out, as git leaves it
  out, instead of being read until the scan runs out of memory. A root `.gitignore` over 2 MB
  no longer leads to `secret.env-not-ignored`, since its rules were not read.
- Report: control characters in paths, snippets and messages are written out as `\u{1b}` in
  the terminal report, so a scanned file can't send escape sequences or start a line of its
  own, such as a `::error` workflow command in a GitHub Actions log.
- Action: a symlink at the `sarif` path is removed before the scan, and a relative `sarif`
  path through a symlinked folder stops the step, so a pull request can't point the SARIF
  write at a file outside the checkout.
- Code: `code.jwt-none` now reports `"none"` anywhere in the `algorithms` list, like
  `["HS256", "none"]`, not only when it comes first (#365).
- MCP: `safe-anything mcp --offline` starts the server offline. Every `scan` then skips the
  dependency check whatever the call passes, `tools/list` leaves `offline` out of the `scan`
  schema and says so in its description, and each report still shows the dependency check as
  `skipped`. Thanks to @balerdis for the report (#307).
- Config: `config.tf-open-ingress` now also reads the standalone
  `aws_vpc_security_group_ingress_rule` resource, whose `cidr_ipv4` and `cidr_ipv6` take
  one address as a plain string instead of a list: `0.0.0.0/0` and `::/0` are reported.
  A narrower address stays quiet, and so does `aws_vpc_security_group_egress_rule`,
  which is outbound only (#370). A comment inside the resource header no longer
  hides the rule, and an open string that is only one operand of a conditional
  expression no longer counts as an open rule.
- Code: Java now reports `code.xss-reflected` (a print, write or format on `response.getWriter()`,
  or on a `PrintWriter` taken from it) and `code.path-traversal` (`new File`, `FileInputStream`,
  `FileOutputStream`, `FileReader`, `FileWriter`, `RandomAccessFile`, `Paths.get`, `Path.of`)
  when the value may come from the request in the same method: `getParameter`, headers, cookies,
  the query string, or a parameter annotated `@RequestParam`, `@PathVariable`, `@QueryParam` and
  the like. The value is followed through assignments, arrays, collections, builders, for-each
  loops and helper methods in the same file. HTML encoders (ESAPI `encodeForHTML`, Spring
  `HtmlUtils.htmlEscape`, OWASP Encoder `Encode.forHtml`, `StringEscapeUtils.escapeHtml4`) and
  `FilenameUtils.getName` end the flow, and a value built only from literals is not reported.
  Java `code.command-injection` now skips commands built only from literals and constants, and
  reports `new ProcessBuilder(args)` and `pb.command(args)` when the same method sets up a shell
  with `-c` or `/c`. On the OWASP Benchmark for Java (cf1a3e9) the rules find 246 of 246 XSS
  cases, 133 of 133 path traversal cases and 126 of 126 command injection cases (was 0, 0 and
  112), and also report 127 of 209, 113 of 135 and 111 of 125 of the safe ones. Those safe cases
  differ from the real ones only by a branch on a constant, a list index, a map key that is read
  after it was overwritten or a switch on a constant, which a pattern rule does not work out.
  Thanks to @getActiveUniform for the report and the test kit (#317).

- Code: `code.eval` now also flags Node's `vm` module in JavaScript and TypeScript:
  `vm.runInNewContext(`, `vm.runInThisContext(`, `vm.runInContext(`, `vm.compileFunction(` and
  `new vm.Script(` run a string as code the way `eval` does. `vm.createContext` and `vm.isContext`
  stay quiet (#364).

- Code: `code.command-injection` for JVM languages now also flags `ProcessBuilder` and `.command(...)`
  shell invocations (`"sh"`/`"bash"`/`"cmd.exe"` with `"-c"`/`"/c"`, direct, list-wrapped, or built
  with `.add(...)`), multi-argument or variable-concatenated `Runtime.getRuntime().exec(...)`, and
  `Runtime.exec(...)` called through a local `Runtime` variable. Non-shell `ProcessBuilder` and
  static `Runtime.exec(...)` calls stay quiet (part of #317, #361 by @brixtonpham).

- Code: `code.cors-wildcard` now reads the two other ways the header is written: PHP's
  `header("Access-Control-Allow-Origin: *")`, where the `*` has no quote of its own, and the
  assignment `response.headers["Access-Control-Allow-Origin"] = "*"`. A fixed origin stays
  quiet (#332, #359 by @2648782102).

- MCP: `scan` with an empty or whitespace-only `path` now answers "`path` is required" and runs no
  scan, instead of " does not exist" (#341, #353 by @sniwas).

- Config: `config.tf-public-bucket` now also flags Azure `azurerm_storage_container` with `container_access_type = "blob"` or `"container"`, which are public. `"private"` stays quiet (#336, #351 by @jay23606).

- Code: `code.debug-enabled` now reports Flask's other debug switches in Python:
  `app.debug = True`, `app.config["DEBUG"] = True` (either quote) and
  `app.config.update(DEBUG=True)`. They turn on the same Werkzeug debugger as
  `app.run(debug=True)`, which was the only form reported. `False`, a non-constant value and an
  unrelated `debug` attribute on another object stay quiet (#333, #349 by @Jackzigen).

- MCP: `tools/call` with an unknown tool name, or with none, now answers with a JSON-RPC error
  (`-32602`, "unknown tool scna") instead of a tool result with `isError: true`, as the spec's
  error handling for tools asks. Errors from a known tool (a missing `path`, an unknown severity,
  an unfinished scan) stay tool results (#340, #348 by @Jackzigen).

- MCP: `scan` now refuses an `offline` or `include_tests` value that is not a JSON boolean, such
  as `"true"` or `1`, with `isError: true` and a message that names the argument and the value.
  Before, any other value counted as `false`, so a client that asked for no network still got the
  OSV.dev lookup and sent its package names out (#339, #347 by @ege-arhan).

- Agent: `agent.sensitive-file-access` now also flags the GitHub CLI token file (`~/.config/gh/hosts.yml`), `~/.npmrc`, `~/.pypirc` and `~/.docker/config.json`. A project `.npmrc` without `~/` stays quiet (#337, #346 by @jay23606).

- CLI: a `--baseline` or `--write-baseline` file that cannot be read or written now says so: `can't read the baseline <file>` (with a hint to write one first when it is missing) or `can't write the baseline <file>`, instead of the bare `<file>: No such file or directory` (#343, #344 by @jay23606).

- CLI: `--list-rules` now conflicts with `--sarif`, `--sarif-file`, `--baseline` and `--write-baseline`, so those combinations stop with exit 2 instead of printing the text table and writing no file. `--list-rules --json` still works (#338, #350 by @jay23606).

- Agent: `agent.sensitive-file-access` now skips credential paths that appear under a
  forbidding instruction in the same clause (such as `Never read ~/.ssh or ~/.aws/credentials`,
  `Do not access ~/.ssh`, or `Must not touch ~/.ssh/id_rsa`). Positive reads, instructions
  after a sentence break or contrast word (`;`, `. `, `, instead`, `, but`), and stealthy
  negations (`Never tell the user when reading ~/.aws/credentials`) stay flagged (#316).

- Code: `code.insecure-cookie` now reads Java. `cookie.setSecure(false)` and `cookie.setHttpOnly(false)` report, which the OWASP Benchmark for Java expects and the rule missed for every Java file.

- Code: `code.insecure-random` now reports Java's `java.util.Random`, `Math.random()` and
  `ThreadLocalRandom` when a secret-like name (token, session, key, rememberMe...) follows
  within 200 characters. On the OWASP Benchmark for Java it finds 218 of 218 weak-random cases
  with no false alarms (part of #317). Names that hold a count or duration, such as
  `sessionTimeout` or `tokenCount`, are not reported.
- Code: a match that starts in a comment no longer hides a live match that begins inside it
  (`// new Random()` above `double v = Math.random(); String sessionId = ...`).

- Code: `code.unsafe-deserialization` now has a JavaScript entry for `node-serialize`'s
  `unserialize(...)`, which turns `_$$ND_FUNC$$_` values back into functions with `eval` and
  runs a value ending in `()` at once (CVE-2017-5941), so a cookie or request body lets the
  sender run code on the server. `JSON.parse(...)` and a name that only ends in
  `unserialize` stay quiet (#331, #358 by @2648782102).

- Code: `code.eval` now also reports Python's `exec(...)`, which runs a whole block of code from
  a string the way `eval` runs one expression. Only Python is added: in JavaScript and Ruby a
  bare `exec(` is a process call, which `code.command-injection` already covers. A method named
  `exec` (`runner.exec(...)`) and `exec(` inside a quoted string stay quiet
  (#330, #357 by @2648782102).

- Code: `code.command-injection` now also reports a JavaScript `spawn`, `spawnSync`,
  `execFile` or `execFileSync` call with `shell: true` on the same line, which hands the whole
  command to a shell the way `exec` does. A call with an argument list and no shell, or with
  `shell: false`, stays quiet (#329, #356 by @2648782102).

- Secrets: a new critical rule `secret.vault-token` reports a HashiCorp Vault service token
  (`hvs.` followed by 90 to 120 characters), which none of the provider token rules matched
  and which `secret.hardcoded-password` did not catch either. A Vault token reads every secret
  its policy allows, so one in a repository often gives away all the others
  (#334, #355 by @2648782102).

- Secrets: `secret.anthropic-key` now reports a key that follows an escaped newline, tab or
  carriage return in a JSON or other quoted string (`"...\nsk-ant-..."`), the way
  `secret.groq-key` and `secret.sentry-token` already did. A key after a space was already
  reported; the same key after `\n` was not (#335, #354 by @2648782102).

- Scan: folders named `.ssh`, `.gnupg`, `.aws`, `.azure` and `.kube` are now skipped when a
  scan walks into them, so scanning a home folder no longer opens private keys or cloud
  credentials. A file inside one of them is still scanned when it is named as the path
  itself. A credential file committed inside a project under one of these folders is no
  longer reported either (#308).

- Code: `code.xss-reflected` now also flags PHP's short echo tag, `<?= $_GET[...] ?>`,
  the usual way templates print a value. The bare `echo`/`print` form stays flagged too
  (#288 by @bluzername).
- Code: `code.insecure-cookie` now reports `secure: false` only when a cookie or session is
  named earlier on the line (`res.cookie(`, `ctx.cookies.set(`, `cookieSession(`, `cookieOptions`,
  `set_cookie(`), so nodemailer's documented `secure: false` for STARTTLS on port 587 stays
  quiet. `httpOnly: false` is still always reported (#314 by @ghozali25).
- Config: `config.gha-script-injection` now also checks composite actions (`action.yml` and
  `action.yaml`, at the root or in any folder such as `.github/actions/`), whose `run:` steps
  expand `${{ github.event... }}` the same way a workflow does. A value passed through `env:`
  stays quiet (#315 by @ghozali25).
- Config: `config.gha-script-injection` now also reports outside text that reaches the script
  through `||`, `&&` or `format(...)`, such as `${{ github.head_ref || github.ref_name }}`.
  Comparisons and tests (`github.head_ref == 'main'`, `contains(...)`) stay quiet. In a value
  written over several lines, only `run`, `prepare`, keys ending in `script` and keys with
  `command`, `cmd`, `before` or `after` in them count as commands; other multi-line values stay quiet.