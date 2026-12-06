// file: src/browser.rs
// 20261127 (NE): Disposable Chromium and read-only CDP instrumentation.
use crate::policy::{self, Config};
use anyhow::{bail, Context, Result};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    fs,
    net::TcpStream,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use tempfile::TempDir;
use tungstenite::{stream::MaybeTlsStream, Message, WebSocket};

#[derive(Default, Serialize, Deserialize)]
pub struct Observation {
    pub url: String,
    pub depth: usize,
    pub browser_version: Value,
    pub page_scripts_disabled_for_challenge_probe: bool,
    pub final_url: String,
    pub main_status: Option<u16>,
    pub elapsed_seconds: f64,
    pub findings: Vec<String>,
    pub warnings: Vec<String>,
    pub navigation_error: Option<String>,
    pub skipped_requests: Vec<Value>,
    pub responses: Vec<Value>,
    pub console: Vec<Value>,
    pub exceptions: Vec<Value>,
    pub network_failures: Vec<Value>,
    pub document: Value,
    pub screenshot: Option<String>,
    pub requests: usize,
    pub received_bytes: u64,
    pub instrumentation_complete: bool,
}
pub struct Browser {
    child: Child,
    _profile: TempDir,
    socket: WebSocket<MaybeTlsStream<TcpStream>>,
    next_id: u64,
    main_frame: String,
    started: Instant,
    loaded_at: Option<Instant>,
    pub obs: Observation,
    config: Config,
    requests: HashMap<String, String>,
    blocked_ids: std::collections::HashSet<String>,
    request_methods: HashMap<String, String>,
    event_count: usize,
    limit_hit: bool,
}
impl Drop for Browser {
    fn drop(&mut self) {
        // Ask the browser to terminate its own child processes before falling back
        // to killing only the exact process this auditor started.
        let _ = self.send("Browser.close", json!({}));
        let deadline = Instant::now();
        while deadline.elapsed() < Duration::from_secs(3) {
            if self.child.try_wait().ok().flatten().is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let _ = self.socket.close(None);
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
struct StartupChild(Option<Child>);
impl Drop for StartupChild {
    fn drop(&mut self) {
        if let Some(c) = &mut self.0 {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

pub fn find_browser(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        if path.is_file() {
            return Ok(path.to_owned());
        }
        bail!("Browser executable not found: {}", path.display());
    }
    let mut paths: Vec<PathBuf> = vec![];
    for var in ["PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"] {
        if let Some(base) = std::env::var_os(var) {
            for suffix in [
                "Google/Chrome/Application/chrome.exe",
                "Microsoft/Edge/Application/msedge.exe",
            ] {
                paths.push(PathBuf::from(&base).join(suffix));
            }
        }
    }
    paths.extend(
        [
            "/usr/bin/chromium",
            "/usr/bin/chromium-browser",
            "/usr/bin/google-chrome",
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        ]
        .iter()
        .map(PathBuf::from),
    );
    paths
        .into_iter()
        .find(|p| p.is_file())
        .context("Chrome/Edge not found. Pass --browser with its executable path")
}
impl Browser {
    pub fn launch(
        binary: &Path,
        config: &Config,
        url: &str,
        depth: usize,
        dir: &Path,
        headed: bool,
        mobile: bool,
    ) -> Result<Self> {
        let profile = tempfile::Builder::new().prefix("isip-audit-").tempdir()?;
        let stderr = fs::File::create(dir.join("browser-stderr.log"))?;
        let mut cmd = Command::new(binary);
        cmd.args([
            "--remote-debugging-port=0",
            "--remote-debugging-address=127.0.0.1",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-sync",
            "--disable-extensions",
            "--window-size=1440,1000",
        ])
        .arg(format!("--user-data-dir={}", profile.path().display()))
        .arg("about:blank")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(stderr);
        if !headed {
            cmd.arg("--headless=new");
        }
        // Only opt out of the Linux sandbox explicitly in a disposable test container.
        if std::env::var_os("ISIP_AUDIT_NO_SANDBOX").is_some() {
            cmd.arg("--no-sandbox");
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000);
        }
        let mut guard = StartupChild(Some(cmd.spawn().context("Launch browser")?));
        let wait = Instant::now();
        let port = loop {
            if let Ok(text) = fs::read_to_string(profile.path().join("DevToolsActivePort")) {
                if let Some(port) = text.lines().next().and_then(|p| p.parse::<u16>().ok()) {
                    break port;
                }
            }
            if guard.0.as_mut().unwrap().try_wait()?.is_some() {
                bail!("Browser exited; see browser-stderr.log");
            }
            if wait.elapsed() > Duration::from_secs(15) {
                bail!("Browser debugging port startup timed out");
            }
            thread::sleep(Duration::from_millis(100));
        };
        let client = reqwest::blocking::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()?;
        let targets: Value = client
            .get(format!("http://127.0.0.1:{port}/json/list"))
            .send()?
            .error_for_status()?
            .json()?;
        let ws_url = targets
            .as_array()
            .and_then(|a| a.iter().find(|v| v["type"] == "page"))
            .and_then(|p| p["webSocketDebuggerUrl"].as_str())
            .context("No browser page target")?;
        let (mut socket, _) = tungstenite::connect(ws_url)?;
        if let MaybeTlsStream::Plain(stream) = socket.get_mut() {
            stream.set_read_timeout(Some(Duration::from_millis(200)))?;
            stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        }
        let child = guard.0.take().unwrap();
        let mut b = Self {
            child,
            _profile: profile,
            socket,
            next_id: 0,
            main_frame: String::new(),
            started: Instant::now(),
            loaded_at: None,
            obs: Observation {
                url: url.into(),
                depth,
                instrumentation_complete: true,
                ..Default::default()
            },
            config: config.clone(),
            requests: HashMap::new(),
            blocked_ids: Default::default(),
            request_methods: HashMap::new(),
            event_count: 0,
            limit_hit: false,
        };
        for domain in [
            "Page.enable",
            "Runtime.enable",
            "Network.enable",
            "Log.enable",
        ] {
            b.call(domain, json!({}))?;
        }
        b.call("Network.setCacheDisabled", json!({"cacheDisabled":true}))?;
        b.call("Browser.setDownloadBehavior", json!({"behavior":"deny"}))?;
        b.call(
            "Fetch.enable",
            json!({"patterns":[{"urlPattern":"*","requestStage":"Request"}]}),
        )?;
        if mobile {
            b.call(
                "Emulation.setDeviceMetricsOverride",
                json!({"width":412,"height":915,"deviceScaleFactor":2.625,"mobile":true}),
            )?;
            b.call(
                "Emulation.setTouchEmulationEnabled",
                json!({"enabled":true}),
            )?;
        }
        let tree = b.call("Page.getFrameTree", json!({}))?;
        b.obs.browser_version = b.call("Browser.getVersion", json!({}))?;
        // A challenge-policy probe observes the initial challenge, without running
        // the site's proof-of-work script or accumulating a clearance cookie.
        if config.expected(url).map(|e| e.challenge).unwrap_or(false) {
            b.call(
                "Emulation.setScriptExecutionDisabled",
                json!({"value":true}),
            )?;
            b.obs.page_scripts_disabled_for_challenge_probe = true;
        }
        b.main_frame = tree["frameTree"]["frame"]["id"]
            .as_str()
            .unwrap_or("")
            .into();
        Ok(b)
    }
    fn send(&mut self, method: &str, params: Value) -> Result<u64> {
        self.next_id += 1;
        self.socket.send(Message::Text(
            json!({"id":self.next_id,"method":method,"params":params})
                .to_string()
                .into(),
        ))?;
        Ok(self.next_id)
    }
    fn receive(&mut self) -> Result<Option<Value>> {
        match self.socket.read() {
            Ok(Message::Text(s)) => Ok(Some(serde_json::from_str(&s)?)),
            Ok(Message::Ping(p)) => {
                self.socket.send(Message::Pong(p))?;
                Ok(None)
            }
            Ok(Message::Close(_)) => bail!("Browser closed debugging connection"),
            Ok(_) => Ok(None),
            Err(tungstenite::Error::Io(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(e.into()),
        }
    }
    pub fn call(&mut self, method: &str, params: Value) -> Result<Value> {
        let id = self.send(method, params)?;
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(8) {
            if let Some(v) = self.receive()? {
                if v["id"].as_u64() == Some(id) {
                    if v.get("error").is_some() {
                        bail!("CDP {method}: {}", v["error"]);
                    }
                    return Ok(v["result"].clone());
                }
                self.event(v)?;
            }
        }
        bail!("CDP command timed out: {method}")
    }
    fn finding(&mut self, message: String) {
        if !self.obs.findings.contains(&message) {
            self.obs.findings.push(message);
        }
    }
    fn event(&mut self, v: Value) -> Result<()> {
        let method = v["method"].as_str().unwrap_or("");
        let p = &v["params"];
        if method.is_empty() {
            return Ok(());
        }
        self.event_count += 1;
        if self.event_count > 50000 && !self.limit_hit {
            self.limit_hit = true;
            self.obs.instrumentation_complete = false;
            self.finding("Instrumentation event budget exceeded".into());
            self.send("Page.stopLoading", json!({}))?;
        }
        match method {
            "Fetch.requestPaused" => {
                let raw = p["request"]["url"].as_str().unwrap_or("");
                let request_method = p["request"]["method"].as_str().unwrap_or("");
                self.obs.requests += 1;
                let reason = if self.obs.requests > self.config.max_requests_per_page {
                    Some("request budget")
                } else if self.limit_hit {
                    Some("page budget")
                } else if !matches!(request_method, "GET" | "HEAD") {
                    Some("non-read-only method")
                } else if !self
                    .config
                    .resource_allowed(raw, p["resourceType"].as_str().unwrap_or(""))
                    && !(p["resourceType"] == "Document"
                        && p["frameId"]
                            .as_str()
                            .map(|f| f != self.main_frame)
                            .unwrap_or(false)
                        && self.config.embedded_frame_allowed(raw))
                {
                    Some("origin outside allowlist")
                } else if self.config.excluded(raw) && self.config.expected(raw).is_none() {
                    Some("excluded dataset/application route")
                } else if policy::downloadable(raw) {
                    Some("download document")
                } else {
                    None
                };
                if let Some(reason) = reason {
                    self.obs.instrumentation_complete = false;
                    if self.obs.skipped_requests.len() < 2000 {
                        self.obs
                            .skipped_requests
                            .push(json!({"url":raw,"reason":reason}));
                    }
                    if let Some(id) = p["networkId"].as_str() {
                        self.blocked_ids.insert(id.into());
                    }
                    self.send(
                        "Fetch.failRequest",
                        json!({"requestId":p["requestId"],"errorReason":"BlockedByClient"}),
                    )?;
                } else {
                    self.send("Fetch.continueRequest", json!({"requestId":p["requestId"]}))?;
                }
            }
            "Page.loadEventFired" => self.loaded_at = Some(Instant::now()),
            "Network.requestWillBeSent" => {
                let id = p["requestId"].as_str().unwrap_or("").to_string();
                self.requests.insert(
                    id.clone(),
                    p["request"]["url"].as_str().unwrap_or("").into(),
                );
                self.request_methods
                    .insert(id, p["request"]["method"].as_str().unwrap_or("").into());
            }
            "Network.responseReceived" => {
                let r = &p["response"];
                let url = r["url"].as_str().unwrap_or("");
                let status = r["status"].as_f64().unwrap_or(0.0) as u16;
                let kind = p["type"].as_str().unwrap_or("");
                let mime = r["mimeType"].as_str().unwrap_or("");
                let main = kind == "Document" && p["frameId"].as_str() == Some(&self.main_frame);
                if main {
                    self.obs.main_status = Some(status);
                    self.obs.final_url = url.into();
                }
                let allowed = main
                    && self
                        .config
                        .expected(&self.obs.url)
                        .map(|e| e.status == status)
                        .unwrap_or(false);
                let optional_icon = policy::optional_missing_favicon(url, kind, status);
                if optional_icon {
                    self.obs
                        .warnings
                        .push(format!("Missing browser favicon (HTTP 404): {url}"));
                }
                if status >= 400 && !allowed && !optional_icon {
                    self.finding(format!("HTTP {status} {kind}: {url}"));
                }
                if matches!(kind, "Script" | "Stylesheet") && mime.contains("html") {
                    self.finding(format!("HTML returned for {kind}: {url}"));
                }
                if url::Url::parse(url)
                    .ok()
                    .map(|u| u.path().ends_with(".json"))
                    .unwrap_or(false)
                    && !mime.contains("json")
                {
                    self.finding(format!("Non-JSON MIME {mime} for JSON resource: {url}"));
                }
                if self.obs.responses.len() < 5000 {
                    self.obs.responses.push(json!({"url":url,"status":status,"mime":mime,"type":kind,"main":main,"request_id":p["requestId"]}));
                } else {
                    self.obs.instrumentation_complete = false;
                }
            }
            "Network.loadingFailed" => {
                let id = p["requestId"].as_str().unwrap_or("");
                let url = self.requests.get(id).cloned().unwrap_or_default();
                let intended = self.blocked_ids.contains(id);
                let optional_icon = policy::optional_favicon_transport(
                    &url,
                    p["type"].as_str().unwrap_or(""),
                    p["errorText"].as_str().unwrap_or(""),
                );
                if optional_icon {
                    self.obs.warnings.push(format!("Optional favicon blocked by Chromium ORB; HTTP status not confirmed: {url}"));
                }
                if !intended && !optional_icon {
                    self.finding(format!(
                        "Network failure {}: {url}",
                        p["errorText"].as_str().unwrap_or("unknown")
                    ));
                }
                if self.obs.network_failures.len() < 2000 {
                    self.obs.network_failures.push(
                        json!({"url":url,"error":p["errorText"],"type":p["type"],"intentional_block":intended}),
                    );
                }
            }
            "Network.dataReceived" => {
                self.obs.received_bytes += p["dataLength"].as_u64().unwrap_or(0);
                if self.obs.received_bytes > self.config.max_bytes_per_page && !self.limit_hit {
                    self.limit_hit = true;
                    self.obs.instrumentation_complete = false;
                    self.finding("Decoded network byte budget exceeded (soft bound)".into());
                    self.send("Page.stopLoading", json!({}))?;
                }
            }
            "Runtime.consoleAPICalled" => {
                if self.obs.console.len() < 2000 {
                    self.obs.console.push(p.clone());
                }
                if p["type"] == "error" || p["type"] == "assert" {
                    self.finding(format!("Console {}: {}", p["type"], p["args"]));
                }
            }
            "Runtime.exceptionThrown" => {
                if self.obs.exceptions.len() < 2000 {
                    self.obs.exceptions.push(p.clone());
                }
                self.finding(format!("JavaScript exception: {}", p["exceptionDetails"]));
            }
            "Log.entryAdded" => {
                let entry = &p["entry"];
                if self.obs.console.len() < 2000 {
                    self.obs.console.push(entry.clone());
                }
                // Network errors are classified using response status above, so an expected
                // protected-directory 401 is not misclassified as an application error.
                if entry["level"] == "error" && entry["source"] != "network" {
                    self.finding(format!("Browser error: {}", entry["text"]));
                }
            }
            _ => (),
        }
        Ok(())
    }
    pub fn audit(&mut self, dir: &Path) -> Result<()> {
        self.loaded_at = None;
        let nav = self.call("Page.navigate", json!({"url":self.obs.url}))?;
        if let Some(error) = nav["errorText"].as_str() {
            self.obs.navigation_error = Some(error.to_string());
        }
        while self.started.elapsed() < Duration::from_secs(self.config.page_seconds) {
            if let Some(v) = self.receive()? {
                self.event(v)?;
            }
            if self.limit_hit {
                break;
            }
            if self
                .loaded_at
                .map(|t| t.elapsed() >= Duration::from_secs(self.config.settle_seconds))
                .unwrap_or(false)
            {
                break;
            }
        }
        if self.loaded_at.is_none() {
            self.obs.instrumentation_complete = false;
            self.finding("Page did not finish loading within the observation window".into());
            self.call("Page.stopLoading", json!({}))?;
        }
        let document = self.call(
            "Runtime.evaluate",
            json!({"expression":include_str!("inspect.js"),"returnByValue":true}),
        )?;
        if document.get("exceptionDetails").is_some() {
            bail!(
                "Document inspector failed: {}",
                document["exceptionDetails"]
            );
        }
        self.obs.document = document["result"]["value"].clone();
        if let Some(raw) = self.obs.document["url"].as_str() {
            if self.config.in_scope(raw) {
                self.obs.final_url = raw.to_string();
            }
        }
        // Reconcile transport errors only after the actual main HTTP response
        // has been observed. Keep the raw network record as evidence.
        let expected_status = self.config.expected(&self.obs.url).map(|e| e.status);
        for failure in self.obs.network_failures.clone() {
            let raw = failure["url"].as_str().unwrap_or("");
            let error = failure["error"].as_str().unwrap_or("");
            if failure["type"] == "Document"
                && policy::expected_auth_error(
                    error,
                    raw,
                    &self.obs.url,
                    &self.obs.final_url,
                    expected_status,
                    self.obs.main_status,
                )
            {
                let exact = format!("Network failure {error}: {raw}");
                self.obs.findings.retain(|f| f != &exact);
                self.obs.warnings.push("Expected HTTP 401 authentication refusal confirmed; Chromium declined credentials".into());
            }
        }
        if let Some(error) = self.obs.navigation_error.clone() {
            if !policy::expected_auth_error(
                &error,
                &self.obs.url,
                &self.obs.url,
                &self.obs.final_url,
                expected_status,
                self.obs.main_status,
            ) {
                self.obs.instrumentation_complete = false;
                self.finding(format!("Navigation: {error}"));
            }
        }
        if let Some(empty) = self.obs.document["empty_images"].as_u64() {
            if empty > 0 {
                self.obs
                    .warnings
                    .push(format!("{empty} image element(s) have no source"));
            }
        }
        let challenge = self.obs.document["challenge"].as_bool().unwrap_or(false);
        if let Some(expected) = self.config.expected(&self.obs.url).cloned() {
            if policy::resolved_initial_429(&expected, self.obs.main_status, challenge) {
                for response in self
                    .obs
                    .responses
                    .clone()
                    .iter()
                    .filter(|r| r["main"] == true && r["status"] == 429)
                {
                    let raw = response["url"].as_str().unwrap_or("");
                    let exact = format!("HTTP 429 Document: {raw}");
                    self.obs.findings.retain(|f| f != &exact);
                    self.obs.warnings.push(format!(
                        "Configured initial document 429 resolved to expected HTTP {}: {raw}",
                        expected.status
                    ));
                }
            }
            if self.obs.main_status != Some(expected.status) {
                self.finding(format!(
                    "Expected main HTTP {}, got {:?}",
                    expected.status, self.obs.main_status
                ));
            }
            if challenge != expected.challenge {
                self.finding("Challenge outcome differs from configured expectation".into());
            }
        } else {
            if !self
                .obs
                .main_status
                .map(|s| (200..300).contains(&s))
                .unwrap_or(false)
            {
                self.finding(format!(
                    "Main document not successful: {:?}",
                    self.obs.main_status
                ));
            }
            if challenge {
                self.finding("Unexpected Anubis challenge on a public page".into());
            }
        }
        for response in self.obs.responses.clone() {
            let raw = response["url"].as_str().unwrap_or("");
            if response["status"] == 200
                && response["mime"] == "application/octet-stream"
                && matches!(response["type"].as_str(), Some("Fetch" | "XHR"))
                && url::Url::parse(raw)
                    .ok()
                    .map(|u| u.path().ends_with(".json"))
                    .unwrap_or(false)
            {
                if let Ok(payload) = self.call(
                    "Network.getResponseBody",
                    json!({"requestId":response["request_id"]}),
                ) {
                    let text = payload["body"].as_str().unwrap_or("");
                    let decoded = if payload["base64Encoded"] == true {
                        base64::engine::general_purpose::STANDARD
                            .decode(text)
                            .unwrap_or_default()
                    } else {
                        text.as_bytes().to_vec()
                    };
                    if !decoded.is_empty()
                        && decoded.len() <= 4 * 1024 * 1024
                        && serde_json::from_slice::<Value>(&decoded).is_ok()
                    {
                        let exact = format!(
                            "Non-JSON MIME application/octet-stream for JSON resource: {raw}"
                        );
                        self.obs.findings.retain(|f| f != &exact);
                        self.obs.warnings.push(format!(
                            "Valid JSON body with nonstandard octet-stream MIME: {raw}"
                        ));
                    }
                }
            }
        }
        let broken = self.obs.document["broken_images"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        for image in broken {
            self.finding(format!("Unloaded or broken image: {image}"));
        }
        let current_url = policy::canonical(&self.obs.url);
        for a in self
            .config
            .assertions
            .clone()
            .iter()
            .filter(|a| policy::canonical(&a.url) == current_url)
        {
            if self.obs.document["images"].as_u64().unwrap_or(0) < a.min_images as u64 {
                self.finding(format!("Expected at least {} images", a.min_images));
            }
            let populated = self.obs.document["charts"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter(|c| {
                            c["points"].as_u64().unwrap_or(0) > 0
                                && c["labels"].as_u64().unwrap_or(0) > 0
                        })
                        .count()
                })
                .unwrap_or(0);
            if populated < a.min_charts {
                self.finding(format!(
                    "Expected {} populated Chart.js charts, found {populated}",
                    a.min_charts
                ));
            }
            for required in &a.required_resources {
                if !self.obs.responses.iter().any(|r| {
                    r["url"]
                        .as_str()
                        .and_then(|s| url::Url::parse(s).ok())
                        .map(|u| u.path() == required)
                        .unwrap_or(false)
                        && r["status"]
                            .as_u64()
                            .map(|s| (200..300).contains(&s))
                            .unwrap_or(false)
                }) {
                    self.finding(format!(
                        "Required resource missing or unsuccessful: {required}"
                    ));
                }
            }
        }
        let shot = self.call(
            "Page.captureScreenshot",
            json!({"format":"png","captureBeyondViewport":false}),
        )?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(shot["data"].as_str().context("Screenshot missing")?)?;
        fs::write(dir.join("screenshot.png"), bytes)?;
        self.obs.screenshot = Some("screenshot.png".into());
        self.obs.elapsed_seconds = self.started.elapsed().as_secs_f64();
        Ok(())
    }
}
