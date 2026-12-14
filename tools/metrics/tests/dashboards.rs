//! Checks the Grafana dashboards in `dashboards/`, and lists them:
//!
//! ```text
//! cargo test -p metrics --test dashboards -- --nocapture
//! ```
//!
//! Every dashboard has a description, a uid of its own, UTC, and the one
//! datasource uid the readme documents. The description is a dashboard link
//! with the `doc` icon and `#` as its URL, which Grafana shows at the top of
//! the dashboard and which goes nowhere when clicked; its title is the text.
//! The same convention as peer-observer's dashboards.
//!
//! The ones in `playlist/` are for a playlist: a single panel and the
//! playlist tag. The ones in `overview/` are pages to stand in front of:
//! many panels, filtered by a `network` variable, each free to link to the
//! playlist dashboard that goes into its question -- and kept out of the
//! playlist, which is one panel to a screen.

use std::fs;
use std::path::{Path, PathBuf};

use common::serde_json::Value;

const DASHBOARDS_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/dashboards");
const PLAYLIST_TAG: &str = "p2p-observer-playlist";
const DATASOURCE_UID: &str = "prometheus-p2p-observer";

/// Every `.json` below `dir`, sorted by path.
fn dashboard_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).unwrap_or_else(|e| panic!("reading {}: {e}", dir.display())) {
        let path = entry.expect("a directory entry").path();
        if path.is_dir() {
            files.extend(dashboard_files(&path));
        } else if path.extension().is_some_and(|ext| ext == "json") {
            files.push(path);
        }
    }
    files.sort();
    files
}

/// The description: the title of the first link with the `doc` icon that
/// points to `#`. `None` without one, or with an empty title.
fn description(dashboard: &Value) -> Option<&str> {
    dashboard
        .get("links")?
        .as_array()?
        .iter()
        .find(|link| {
            link.get("type").and_then(Value::as_str) == Some("link")
                && link.get("icon").and_then(Value::as_str) == Some("doc")
                && link.get("url").and_then(Value::as_str) == Some("#")
        })?
        .get("title")?
        .as_str()
        .map(str::trim)
        .filter(|title| !title.is_empty())
}

/// Every `datasource.uid` anywhere in the dashboard, Grafana's own aside.
fn datasource_uids(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            if let Some(ds) = map.get("datasource").and_then(Value::as_object)
                && ds.get("type").and_then(Value::as_str) != Some("grafana")
                && let Some(uid) = ds.get("uid").and_then(Value::as_str)
            {
                out.push(uid.to_owned());
            }
            for v in map.values() {
                datasource_uids(v, out);
            }
        }
        Value::Array(items) => items.iter().for_each(|v| datasource_uids(v, out)),
        _ => {}
    }
}

/// Which rules a dashboard is held to, from the directory it is in.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Kind {
    Playlist,
    Overview,
}

fn kind_of(name: &str) -> Option<Kind> {
    match name.split('/').next() {
        Some("playlist") => Some(Kind::Playlist),
        Some("overview") => Some(Kind::Overview),
        _ => None,
    }
}

/// Every PromQL expression in the dashboard.
fn expressions(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            if let Some(expr) = map.get("expr").and_then(Value::as_str) {
                out.push(expr.to_owned());
            }
            map.values().for_each(|v| expressions(v, out));
        }
        Value::Array(items) => items.iter().for_each(|v| expressions(v, out)),
        _ => {}
    }
}

/// The uid every panel link to another dashboard, `/d/<uid>`, points at.
fn linked_uids(dashboard: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for panel in dashboard
        .get("panels")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        for link in panel
            .get("links")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(uid) = link
                .get("url")
                .and_then(Value::as_str)
                .and_then(|url| url.strip_prefix("/d/"))
            {
                out.push(uid.to_owned());
            }
        }
    }
    out
}

/// What is wrong with a dashboard; empty when nothing.
fn problems(dashboard: &Value, kind: Kind) -> Vec<String> {
    let mut problems = Vec::new();
    if description(dashboard).is_none() {
        problems.push("no description link".to_owned());
    }
    let panels = dashboard
        .get("panels")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    let tags = dashboard.get("tags").and_then(Value::as_array);
    let in_playlist =
        tags.is_some_and(|tags| tags.iter().any(|t| t.as_str() == Some(PLAYLIST_TAG)));
    match kind {
        Kind::Playlist => {
            if panels != 1 {
                problems.push(format!("{panels} panels, a playlist dashboard has one"));
            }
            if !in_playlist {
                problems.push(format!("missing the {PLAYLIST_TAG} tag"));
            }
        }
        Kind::Overview => {
            if panels < 2 {
                problems.push(format!("{panels} panels, an overview has several"));
            }
            if in_playlist {
                problems.push(format!(
                    "has the {PLAYLIST_TAG} tag, which puts it in the playlist"
                ));
            }
            let has_variable = dashboard
                .pointer("/templating/list")
                .and_then(Value::as_array)
                .is_some_and(|vars| {
                    vars.iter()
                        .any(|v| v.get("name").and_then(Value::as_str) == Some("network"))
                });
            if !has_variable {
                problems.push("no network variable".to_owned());
            }
            // A panel that forgets the filter shows every network whatever
            // is selected, and nothing on the page says which panel that is.
            let mut exprs = Vec::new();
            expressions(dashboard, &mut exprs);
            for expr in exprs {
                let selectors = expr.matches("p2pobserver_").count();
                let filtered = expr.matches(r#"network=~"$network""#).count();
                if selectors != filtered {
                    problems.push(format!("not every series is filtered by $network: {expr}"));
                }
            }
        }
    }
    if dashboard.get("timezone").and_then(Value::as_str) != Some("utc") {
        problems.push("timezone is not utc".to_owned());
    }
    if dashboard
        .get("uid")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty)
    {
        problems.push("no uid".to_owned());
    }
    let mut uids = Vec::new();
    datasource_uids(dashboard, &mut uids);
    if uids.is_empty() {
        problems.push("no datasource".to_owned());
    }
    for uid in uids {
        if uid != DATASOURCE_UID {
            problems.push(format!("datasource uid {uid}, expected {DATASOURCE_UID}"));
        }
    }
    problems
}

#[test]
fn test_dashboards_follow_the_rules_of_their_directory() {
    let dir = Path::new(DASHBOARDS_DIR);
    let files = dashboard_files(dir);
    assert!(!files.is_empty(), "no dashboards in {}", dir.display());

    let mut failing = Vec::new();
    let mut uids = std::collections::HashSet::new();
    let mut links = Vec::new();
    for file in &files {
        let name = file.strip_prefix(dir).unwrap().display().to_string();
        let content = fs::read_to_string(file).unwrap_or_else(|e| panic!("reading {name}: {e}"));
        let dashboard: Value =
            common::serde_json::from_str(&content).unwrap_or_else(|e| panic!("{name}: {e}"));
        let kind = kind_of(&name)
            .unwrap_or_else(|| panic!("{name}: not in playlist/ or overview/, so no rules"));
        links.extend(
            linked_uids(&dashboard)
                .into_iter()
                .map(|uid| (name.clone(), uid)),
        );
        let mut problems = problems(&dashboard, kind);
        if let Some(uid) = dashboard.get("uid").and_then(Value::as_str)
            && !uids.insert(uid.to_owned())
        {
            problems.push(format!("uid {uid} is used twice"));
        }
        let title = dashboard
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("<no title>");
        println!("{name}: {title}");
        println!(
            "    {}",
            description(&dashboard).unwrap_or("<NO DESCRIPTION>")
        );
        for problem in &problems {
            println!("    PROBLEM: {problem}");
        }
        println!();
        if !problems.is_empty() {
            failing.push(name);
        }
    }
    // A link to a dashboard that is not shipped is a 404 in Grafana, and
    // nothing but a click finds it.
    for (name, uid) in links {
        if !uids.contains(&uid) {
            println!("{name}: PROBLEM: a panel links to /d/{uid}, which is no dashboard here");
            failing.push(name);
        }
    }
    println!(
        "{} dashboards, {} with problems",
        files.len(),
        failing.len()
    );
    assert!(
        failing.is_empty(),
        "dashboards with problems (see tools/metrics/README.md): {failing:#?}"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::serde_json::json;

    fn good() -> Value {
        json!({
            "uid": "p2p-x",
            "timezone": "utc",
            "tags": ["pings", PLAYLIST_TAG],
            "links": [{ "type": "link", "icon": "doc", "url": "#", "title": "  A description.  " }],
            "panels": [{ "datasource": { "type": "prometheus", "uid": DATASOURCE_UID },
                         "targets": [{ "datasource": { "type": "prometheus", "uid": DATASOURCE_UID } }] }],
            "annotations": { "list": [{ "datasource": { "type": "grafana", "uid": "-- Grafana --" } }] }
        })
    }

    #[test]
    fn test_description_is_the_doc_link() {
        assert_eq!(description(&good()), Some("A description."));
        let other_links = json!({ "links": [
            { "type": "dashboards", "icon": "external link", "url": "", "title": "other" },
            { "type": "link", "icon": "doc", "url": "#", "title": " " },
        ] });
        assert_eq!(description(&other_links), None);
        assert_eq!(description(&json!({})), None);
    }

    #[test]
    fn test_a_good_dashboard_has_no_problems() {
        assert!(problems(&good(), Kind::Playlist).is_empty());
    }

    #[test]
    fn test_each_rule() {
        let mut d = good();
        d["panels"].as_array_mut().unwrap().push(json!({}));
        assert!(
            problems(&d, Kind::Playlist)
                .iter()
                .any(|p| p.contains("2 panels"))
        );

        let mut d = good();
        d["tags"] = json!(["pings"]);
        assert!(
            problems(&d, Kind::Playlist)
                .iter()
                .any(|p| p.contains("tag"))
        );

        let mut d = good();
        d["timezone"] = json!("browser");
        assert!(
            problems(&d, Kind::Playlist)
                .iter()
                .any(|p| p.contains("utc"))
        );

        let mut d = good();
        d["panels"][0]["targets"][0]["datasource"]["uid"] = json!("P1809F7CD0C75ACF3");
        assert!(
            problems(&d, Kind::Playlist)
                .iter()
                .any(|p| p.contains("P1809F7CD0C75ACF3"))
        );

        let mut d = good();
        d["links"] = json!([]);
        assert!(
            problems(&d, Kind::Playlist)
                .iter()
                .any(|p| p.contains("description"))
        );

        let mut d = good();
        d["uid"] = json!("");
        assert!(
            problems(&d, Kind::Playlist)
                .iter()
                .any(|p| p.contains("uid"))
        );
    }

    fn overview() -> Value {
        let ds = json!({ "type": "prometheus", "uid": DATASOURCE_UID });
        let panel = |expr: &str, link: &str| {
            json!({ "datasource": ds, "links": [{ "url": link }],
                    "targets": [{ "datasource": ds, "expr": expr }] })
        };
        json!({
            "uid": "p2p-home",
            "timezone": "utc",
            "tags": ["p2p-observer"],
            "links": [{ "type": "link", "icon": "doc", "url": "#", "title": "A description." }],
            "templating": { "list": [{ "name": "network" }] },
            "panels": [
                panel(r#"p2pobserver_a{network=~"$network"}"#, "/d/a"),
                panel(
                    r#"sum(p2pobserver_b{network=~"$network", x="y"}) / sum(p2pobserver_c{network=~"$network"})"#,
                    "https://example.org/d/elsewhere",
                ),
            ],
        })
    }

    #[test]
    fn test_a_good_overview_has_no_problems() {
        assert_eq!(problems(&overview(), Kind::Overview), [] as [String; 0]);
        assert_eq!(linked_uids(&overview()), ["a"]);
    }

    #[test]
    fn test_each_overview_rule() {
        let has = |d: &Value, what: &str| {
            let found = problems(d, Kind::Overview);
            assert!(found.iter().any(|p| p.contains(what)), "{what}: {found:?}");
        };

        let mut d = overview();
        d["panels"].as_array_mut().unwrap().pop();
        has(&d, "1 panels");

        let mut d = overview();
        d["tags"] = json!(["p2p-observer", PLAYLIST_TAG]);
        has(&d, "puts it in the playlist");

        let mut d = overview();
        d["templating"]["list"] = json!([]);
        has(&d, "no network variable");

        // One selector of two left unfiltered is enough.
        let mut d = overview();
        d["panels"][1]["targets"][0]["expr"] =
            json!(r#"sum(p2pobserver_b{network=~"$network"}) / sum(p2pobserver_c)"#);
        has(&d, "p2pobserver_c");

        // And the rules every dashboard is held to still apply.
        let mut d = overview();
        d["timezone"] = json!("browser");
        has(&d, "utc");
    }

    #[test]
    fn test_the_directory_decides_the_rules() {
        assert_eq!(kind_of("playlist/pings-rtt.json"), Some(Kind::Playlist));
        assert_eq!(kind_of("overview/home.json"), Some(Kind::Overview));
        assert_eq!(kind_of("home.json"), None);
        assert_eq!(kind_of("other/home.json"), None);
    }
}
