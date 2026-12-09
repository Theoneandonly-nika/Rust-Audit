// file: src/main.rs
// 20261127 (NE): Fresh-session audit runner and reproducible coverage reports.
mod browser;
mod policy;
use anyhow::{Context, Result};
use clap::Parser;
use fs2::FileExt;
use policy::{canonical, page_link, Config};
use serde_json::{json, Value};
use std::{
    collections::{HashSet, VecDeque},
    fs::{self, OpenOptions},
    path::PathBuf,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Parser)]
#[command(
    version,
    about = "Fresh-session Chromium website auditor. No live WAF configuration changes."
)]
struct Args {
    #[arg(long, default_value = "config/smoke.json")]
    config: PathBuf,
    #[arg(long)]
    browser: Option<PathBuf>,
    #[arg(long, default_value = "reports")]
    output: PathBuf,
    /// Show the disposable browser for debugging. Never uses your personal profile.
    #[arg(long)]
    headed: bool,
    /// Mobile viewport/touch emulation, not a substitute for real Android/Brave.
    #[arg(long)]
    mobile: bool,
}
fn escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
fn write_report(dir: &std::path::Path, report: &Value) -> Result<()> {
    fs::write(dir.join("report.json"), serde_json::to_vec_pretty(report)?)?;
    let mut html=String::from("<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width'><title>ISIP browser audit</title><style>body{font:16px system-ui;max-width:1100px;margin:2rem auto;padding:1rem}td,th{padding:.6rem;border:1px solid #ccc;vertical-align:top}table{border-collapse:collapse;width:100%}pre{white-space:pre-wrap;overflow-wrap:anywhere}.bad{color:#a00}</style><h1>ISIP browser audit</h1><p>This is bounded first-visit coverage, not proof that every website route works.</p>");
    html.push_str(&format!(
        "<pre>{}</pre><table><tr><th>URL</th><th>Result</th><th>Evidence</th></tr>",
        escape(&serde_json::to_string_pretty(&report["summary"])?)
    ));
    for (i, p) in report["pages"].as_array().unwrap().iter().enumerate() {
        let count = p["findings"].as_array().map(|a| a.len()).unwrap_or(0);
        let label = if count > 0 {
            "FAIL"
        } else if p["instrumentation_complete"] != true {
            "INCOMPLETE"
        } else {
            "PASS"
        };
        let shot = if p["screenshot"].is_string() {
            format!(
                " · <a href='page-{:04}/screenshot.png'>Screenshot</a>",
                i + 1
            )
        } else {
            " · Screenshot unavailable".into()
        };
        html.push_str(&format!("<tr><td>{}</td><td>{label}<pre>{}</pre><details><summary>Warnings</summary><pre>{}</pre></details></td><td><a href='page-{:04}/page.json'>JSON</a>{shot}</td></tr>",escape(p["url"].as_str().unwrap_or("")),escape(&serde_json::to_string_pretty(&p["findings"])?),escape(&serde_json::to_string_pretty(&p["warnings"])?),i+1));
    }
    html.push_str("</table><p>Full exclusions, queued-but-unvisited URLs, configuration and limitations are in report.json.</p>");
    fs::write(dir.join("report.html"), html)?;
    Ok(())
}
fn run() -> Result<i32> {
    let args = Args::parse();
    let config: Config =
        serde_json::from_slice(&fs::read(&args.config).context("Read configuration")?)?;
    config.validate()?;
    let binary = browser::find_browser(args.browser.as_deref())?;
    fs::create_dir_all(&args.output)?;
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(args.output.join("audit.lock"))?;
    lock.try_lock_exclusive()
        .context("An audit is already running in this output directory")?;
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let dir = args
        .output
        .join(format!("run-{stamp}-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let mut report = json!({"schema":"isip-browser-audit-v1","auditor_version":env!("CARGO_PKG_VERSION"),"started_unix":stamp,"browser":binary,"mobile_emulation":args.mobile,"config":config,"pages":[],"skipped_links":[],"summary":{},"limitations":[
      "Only discovered HTML links within the configured origins, depth, page and time limits are visited.",
      "Every page uses a new temporary browser profile; no returning-user or real Android/Brave coverage.",
      "No logins, form submissions, clicks, authenticated routes, downloads, exhaustive sitemap scan or hidden navigation.",
      "Observation uses load plus a fixed settle window; delayed/lazy content may require dedicated tests.",
      "Chart assertions support Chart.js instances only; chart values are not validated against server logs.",
      "Only viewport screenshots are taken. Visual correctness still requires review.",
      "The test does not solve WAF challenges. Expected challenge pages are checked as challenges.",
      "No robots.txt parsing is performed. Scope must be approved; this auditor is for your own sites.",
      "Network bytes are a soft decoded-byte bound, not a strict download-size ceiling.",
      "Service worker, iframe, worker and popup targets are not separately instrumented; this is top-level page target coverage.",
      "Blocked out-of-scope or non-read-only requests make a page incomplete, never a clean pass."]});
    let mut queue = VecDeque::new();
    let mut seen = HashSet::new();
    for raw in &config.seeds {
        let u = canonical(raw).unwrap();
        if seen.insert(u.clone()) {
            queue.push_back((u, 0));
        }
    }
    let started = Instant::now();
    let mut visited = 0;
    let mut failed = 0;
    let mut incomplete = 0;
    let mut stop_reason = "queue exhausted";
    while let Some((url, depth)) = queue.pop_front() {
        if visited >= config.max_pages {
            queue.push_front((url, depth));
            stop_reason = "page limit";
            break;
        }
        if started.elapsed() >= Duration::from_secs(config.max_seconds) {
            queue.push_front((url, depth));
            stop_reason = "time limit";
            break;
        }
        visited += 1;
        let page_dir = dir.join(format!("page-{visited:04}"));
        fs::create_dir(&page_dir)?;
        println!("[VISIT {visited}/{} depth={depth}] {url}", config.max_pages);
        let obs = match browser::Browser::launch(
            &binary,
            &config,
            &url,
            depth,
            &page_dir,
            args.headed,
            args.mobile,
        ) {
            Ok(mut b) => {
                if let Err(e) = b.audit(&page_dir) {
                    b.obs
                        .findings
                        .push(format!("Audit/instrumentation failure: {e:#}"));
                    b.obs.instrumentation_complete = false;
                }
                std::mem::take(&mut b.obs)
            }
            Err(e) => browser::Observation {
                url: url.clone(),
                depth,
                instrumentation_complete: false,
                findings: vec![format!("Browser startup failure: {e:#}")],
                ..Default::default()
            },
        };
        let challenged = obs.document["challenge"] == true;
        if obs.document["link_count"].as_u64().unwrap_or(0) > 20000 {
            report["frontier_truncated"] = json!(true);
        }
        if let Some(links) = obs.document["links"].as_array() {
            for raw in links.iter().filter_map(|s| s.as_str()) {
                let normalized = canonical(raw);
                let reason = if normalized.is_none() {
                    Some("query/non-HTTP/credential link")
                } else if !config.in_scope(raw) {
                    Some("outside allowed origins")
                } else if config.excluded(raw) {
                    Some("excluded prefix")
                } else if !page_link(raw) {
                    Some("not an HTML page")
                } else if challenged || obs.main_status.map(|s| s >= 400).unwrap_or(true) {
                    Some("non-public/challenge document")
                } else if depth >= config.max_depth {
                    Some("depth limit")
                } else {
                    None
                };
                if let Some(reason) = reason {
                    if report["skipped_links"].as_array().unwrap().len() < 20000 {
                        report["skipped_links"]
                            .as_array_mut()
                            .unwrap()
                            .push(json!({"from":url,"url":raw,"reason":reason}));
                    } else {
                        report["skipped_link_log_truncated"] = json!(true);
                    }
                } else if let Some(u) = normalized {
                    // Cap the frontier independently to prevent enormous directory indexes.
                    if seen.len() < 20000 && seen.insert(u.clone()) {
                        queue.push_back((u, depth + 1));
                    } else if seen.len() >= 20000 {
                        report["frontier_truncated"] = json!(true);
                    }
                }
            }
        }
        if !obs.findings.is_empty() {
            failed += 1;
        }
        if !obs.instrumentation_complete {
            incomplete += 1;
        }
        println!(
            "[{}] {} findings; complete={}",
            if obs.findings.is_empty() {
                "CHECKED"
            } else {
                "FAIL"
            },
            obs.findings.len(),
            obs.instrumentation_complete
        );
        let page = serde_json::to_value(obs)?;
        fs::write(
            page_dir.join("page.json"),
            serde_json::to_vec_pretty(&page)?,
        )?;
        report["pages"].as_array_mut().unwrap().push(page);
        report["summary"] = json!({"visited":visited,"failed":failed,"incomplete":incomplete,"queued":queue.len(),"running":true});
        write_report(&dir, &report)?;
        if !queue.is_empty() {
            thread::sleep(Duration::from_millis(config.delay_ms));
        }
    }
    let depth_skips = report["skipped_links"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v["reason"] == "depth limit")
        .count();
    report["unvisited_frontier"] = json!(queue
        .iter()
        .map(|(u, d)| json!({"url":u,"depth":d}))
        .collect::<Vec<_>>());
    report["summary"] = json!({"visited":visited,"failed":failed,"incomplete":incomplete,"stop_reason":stop_reason,"unvisited_queued":queue.len(),"depth_limited_links":depth_skips,"elapsed_seconds":started.elapsed().as_secs(),"running":false,"scope_exhausted":queue.is_empty() && depth_skips==0 && report["frontier_truncated"]!=true && report["skipped_link_log_truncated"]!=true && failed==0 && incomplete==0});
    // Count exact clean passes; failure and incomplete sets can overlap.
    let passed = report["pages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| {
            p["instrumentation_complete"] == true
                && p["findings"]
                    .as_array()
                    .map(|a| a.is_empty())
                    .unwrap_or(false)
        })
        .count();
    report["summary"]["passed"] = json!(passed);
    let warnings: usize = report["pages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["warnings"].as_array().map(|a| a.len()).unwrap_or(0))
        .sum();
    report["summary"]["warnings"] = json!(warnings);
    write_report(&dir, &report)?;
    println!("[REPORT] {}", dir.join("report.html").display());
    println!("{}", serde_json::to_string_pretty(&report["summary"])?);
    Ok(if failed > 0 {
        1
    } else if incomplete > 0
        || !queue.is_empty()
        || (config.max_depth > 0 && depth_skips > 0)
        || report["frontier_truncated"] == true
        || report["skipped_link_log_truncated"] == true
    {
        2
    } else {
        0
    })
}
fn main() {
    match run() {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("[ERROR] {e:#}");
            std::process::exit(3);
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn report_escapes_untrusted_text() {
        assert_eq!(escape("<script>\"&"), "&lt;script&gt;&quot;&amp;");
    }
    #[test]
    fn shipped_configs_validate() {
        for s in [
            include_str!("../config/smoke.example.json"),
            include_str!("../config/crawl.example.json"),
        ] {
            serde_json::from_str::<Config>(s)
                .unwrap()
                .validate()
                .unwrap();
        }
    }
}
