//! Domain registration age through RDAP (the JSON successor of whois).
//!
//! The RDAP server of each TLD comes from the IANA bootstrap file, cached for a day.
//! A fake shop usually runs on a domain registered a few days or weeks earlier, often a
//! recycled one bought back after it expired: its registration date is then recent too.
//! Registrant data is not used: GDPR redaction is the norm in Europe.
//!
//! The TLDs without RDAP whose registry WHOIS gives a creation date (`.io`, `.me`, `.co`…)
//! are asked through [`crate::whois`] instead; the signals are the same.

use std::collections::HashMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use reqwest::{Client, StatusCode, Url, header};
use serde::Deserialize;
use tokio::sync::Mutex;
use tracing::debug;

use crate::analysis::{Analyzer, BoxFuture, Signal};
use crate::http;
use crate::whois;

pub const BOOTSTRAP_URL: &str = "https://data.iana.org/rdap/dns.json";
const BOOTSTRAP_TTL: Duration = Duration::from_secs(24 * 3600);
/// Registration dates do not change, unless the domain is dropped and registered again.
const CACHE_TTL: Duration = Duration::from_secs(7 * 24 * 3600);
const CACHE_MAX: usize = 20_000;
/// A 429 asking to wait at most this long is waited for, once; longer, the server is
/// skipped until then.
const MAX_WAIT: Duration = Duration::from_secs(30);
const DEFAULT_BACKOFF: Duration = Duration::from_secs(300);
const MAX_BACKOFF: Duration = Duration::from_secs(3600);
/// WHOIS servers throttle per IP address: at least this long between two queries to one
/// server.
const WHOIS_SPACING: Duration = Duration::from_secs(2);

/// Weights by registration age, first match wins. To tune with the feedback of #12.
const AGE_WEIGHTS: &[(u64, i32)] = &[
    (30, 40),  // less than a month: the typical fake shop
    (180, 20), // less than six months
    (365, 5),  // less than a year
];
/// A domain held for at least five years leans legitimate (a takeover by purchase keeps
/// the date, hence the small weight).
const OLD_DAYS: u64 = 5 * 365;
const OLD_WEIGHT: i32 = -10;
/// Re-registered within this many days (event `reregistration`).
const REREGISTERED_DAYS: u64 = 180;
const REREGISTERED_WEIGHT: i32 = 25;

const SOURCE: &str = "rdap";

/// IANA bootstrap: which RDAP servers serve which TLDs (RFC 9224).
#[derive(Debug, Default)]
struct Bootstrap {
    servers: HashMap<String, Url>,
}

#[derive(Deserialize)]
struct BootstrapFile {
    services: Vec<(Vec<String>, Vec<String>)>,
}

impl Bootstrap {
    fn parse(body: &[u8]) -> Result<Self, String> {
        let file: BootstrapFile = serde_json::from_slice(body).map_err(|e| e.to_string())?;
        let mut servers = HashMap::new();
        for (tlds, urls) in file.services {
            // HTTPS only; the base URL must end with '/' for Url::join
            let Some(url) = urls
                .iter()
                .filter_map(|u| {
                    let u = if u.ends_with('/') {
                        u.clone()
                    } else {
                        format!("{u}/")
                    };
                    http::checked_url(&u)
                })
                .next()
            else {
                continue;
            };
            for tld in tlds {
                servers.insert(tld.to_ascii_lowercase(), url.clone());
            }
        }
        Ok(Self { servers })
    }

    /// Server for `domain`: the longest entry matching its trailing labels.
    fn server(&self, domain: &str) -> Option<&Url> {
        let mut rest = domain;
        loop {
            if let Some(u) = self.servers.get(rest) {
                return Some(u);
            }
            rest = rest.split_once('.')?.1;
        }
    }
}

/// What RDAP says about a domain.
#[derive(Debug, Clone, PartialEq)]
enum Lookup {
    Found {
        /// Days since the Unix epoch.
        registered: Option<u64>,
        reregistered: Option<u64>,
    },
    NotFound,
}

/// Where the answer comes from.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Via {
    Rdap,
    Whois,
}

impl Via {
    fn label(self) -> &'static str {
        match self {
            Via::Rdap => "RDAP",
            Via::Whois => "WHOIS",
        }
    }
}

#[derive(Deserialize)]
struct DomainResponse {
    #[serde(default)]
    events: Vec<Event>,
}

#[derive(Deserialize)]
struct Event {
    #[serde(rename = "eventAction")]
    action: String,
    #[serde(rename = "eventDate")]
    date: String,
}

fn parse_domain(body: &[u8]) -> Result<Lookup, String> {
    let r: DomainResponse = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    let latest = |action: &str| {
        r.events
            .iter()
            .filter(|e| e.action.eq_ignore_ascii_case(action))
            .filter_map(|e| epoch_days(&e.date))
            .max()
    };
    Ok(Lookup::Found {
        registered: latest("registration"),
        reregistered: latest("reregistration"),
    })
}

/// Days since 1970-01-01 of an RFC 3339 date (`2024-03-05T10:00:00Z`); the time of day
/// does not matter here.
pub fn epoch_days(date: &str) -> Option<u64> {
    let d = date.get(..10)?;
    let mut parts = d.split('-');
    let y: i64 = parts.next()?.parse().ok()?;
    let m: i64 = parts.next()?.parse().ok()?;
    let day: i64 = parts.next()?.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&day) {
        return None;
    }
    // days_from_civil (Howard Hinnant)
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    u64::try_from(era * 146_097 + doe - 719_468).ok()
}

pub fn today() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() / 86_400)
        .unwrap_or(0)
}

fn signal(name: &str, weight: i32, detail: String) -> Signal {
    Signal {
        source: SOURCE.into(),
        name: name.into(),
        weight,
        detail,
    }
}

pub fn date(days: u64) -> String {
    // inverse of epoch_days (civil_from_days)
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Signals for a lookup made on day `today`.
/// Registration day (days since 1970) given by the `domain_age_days` signal of this
/// analyzer among `signals`, for the analyzers that run after it.
pub fn registered_day(signals: &[Signal]) -> Option<u64> {
    let s = signals
        .iter()
        .find(|s| s.source == SOURCE && s.name == "domain_age_days")?;
    // "registered N days ago (YYYY-MM-DD)"
    let (_, date) = s.detail.rsplit_once('(')?;
    epoch_days(date.strip_suffix(')')?)
}

fn signals(lookup: &Lookup, via: Via, today: u64) -> Vec<Signal> {
    let (registered, reregistered) = match lookup {
        Lookup::NotFound => {
            return vec![signal(
                "domain_not_found",
                0,
                format!("not found in the registry {}", via.label()),
            )];
        }
        Lookup::Found {
            registered,
            reregistered,
        } => (*registered, *reregistered),
    };
    let mut out = Vec::new();
    match registered {
        None => out.push(signal(
            "domain_age_unknown",
            0,
            format!("no registration date in {}", via.label()),
        )),
        Some(r) => {
            let age = today.saturating_sub(r);
            let weight = AGE_WEIGHTS
                .iter()
                .find(|(days, _)| age < *days)
                .map(|(_, w)| *w)
                .unwrap_or(if age >= OLD_DAYS { OLD_WEIGHT } else { 0 });
            out.push(signal(
                "domain_age_days",
                weight,
                match via {
                    Via::Rdap => format!("registered {age} days ago ({})", date(r)),
                    Via::Whois => format!("registered {age} days ago, per WHOIS ({})", date(r)),
                },
            ));
        }
    }
    if let Some(rr) = reregistered {
        let age = today.saturating_sub(rr);
        if age < REREGISTERED_DAYS {
            out.push(signal(
                "domain_reregistered",
                REREGISTERED_WEIGHT,
                format!("registered again {age} days ago ({})", date(rr)),
            ));
        }
    }
    out
}

/// How long to leave a server alone, from its `Retry-After` header (the HTTP-date form is
/// rare for RDAP: default). `0` gives the default too: `.shop`'s registry answers every
/// 429 with it, and taking it literally meant asking again at once, with no pause.
fn retry_after(value: Option<&str>) -> Duration {
    value
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&s| s > 0)
        .map(Duration::from_secs)
        .unwrap_or(DEFAULT_BACKOFF)
        .min(MAX_BACKOFF)
}

#[derive(Default)]
struct State {
    bootstrap: Option<(Instant, Bootstrap)>,
    cache: HashMap<String, (Instant, Lookup, Via)>,
    /// RDAP or WHOIS host → no request before this instant (after a 429 or a WHOIS
    /// refusal).
    backoff: HashMap<String, Instant>,
    /// WHOIS host → time of its last query.
    whois_last: HashMap<&'static str, Instant>,
}

pub struct Rdap {
    client: Client,
    bootstrap_url: Url,
    state: Mutex<State>,
}

/// Why no signal could be computed. Reported as a weight-0 signal.
enum Failure {
    NoServer(String),
    RateLimited(String),
    Error(String),
}

impl Rdap {
    pub fn new(client: Client, bootstrap_url: Url) -> Self {
        Self {
            client,
            bootstrap_url,
            state: Mutex::default(),
        }
    }

    async fn server(&self, state: &mut State, domain: &str) -> Result<Url, Failure> {
        let fresh = state
            .bootstrap
            .as_ref()
            .is_some_and(|(at, _)| at.elapsed() < BOOTSTRAP_TTL);
        if !fresh {
            match self.fetch_bootstrap().await {
                Ok(b) => state.bootstrap = Some((Instant::now(), b)),
                // keep a stale copy rather than nothing
                Err(e) if state.bootstrap.is_none() => return Err(Failure::Error(e)),
                Err(e) => debug!("RDAP bootstrap refresh failed, keeping the old one: {e}"),
            }
        }
        let b = &state.bootstrap.as_ref().expect("set above").1;
        b.server(domain).cloned().ok_or_else(|| {
            let tld = domain.rsplit('.').next().unwrap_or(domain);
            Failure::NoServer(tld.into())
        })
    }

    async fn fetch_bootstrap(&self) -> Result<Bootstrap, String> {
        let resp = self
            .client
            .get(self.bootstrap_url.clone())
            .send()
            .await
            .map_err(|e| format!("bootstrap: {e}"))?
            .error_for_status()
            .map_err(|e| format!("bootstrap: {e}"))?;
        let body = resp.bytes().await.map_err(|e| format!("bootstrap: {e}"))?;
        Bootstrap::parse(&body)
    }

    async fn lookup(&self, domain: &str) -> Result<(Lookup, Via), Failure> {
        let mut state = self.state.lock().await;
        if let Some((at, l, via)) = state.cache.get(domain)
            && at.elapsed() < CACHE_TTL
        {
            return Ok((l.clone(), *via));
        }
        let base = match self.server(&mut state, domain).await {
            Ok(base) => base,
            Err(Failure::NoServer(tld)) => match whois::server(domain) {
                Some(host) => return Self::whois(&mut state, host, domain).await,
                None => return Err(Failure::NoServer(tld)),
            },
            Err(e) => return Err(e),
        };
        let host = base.host_str().unwrap_or_default().to_owned();
        check_backoff(&mut state, &host)?;
        let url = base
            .join(&format!("domain/{domain}"))
            .map_err(|e| Failure::Error(e.to_string()))?;

        let mut waited = false;
        let resp = loop {
            let resp = self
                .client
                .get(url.clone())
                .header(header::ACCEPT, "application/rdap+json, application/json")
                .send()
                .await
                .map_err(|e| Failure::Error(format!("{host}: {e}")))?;
            if resp.status() != StatusCode::TOO_MANY_REQUESTS {
                break resp;
            }
            let wait = retry_after(
                resp.headers()
                    .get(header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok()),
            );
            if waited || wait > MAX_WAIT {
                state.backoff.insert(host.clone(), Instant::now() + wait);
                return Err(Failure::RateLimited(host));
            }
            debug!(%host, ?wait, "RDAP rate limit, waiting");
            tokio::time::sleep(wait).await;
            waited = true;
        };

        let lookup = match resp.status() {
            StatusCode::NOT_FOUND => Lookup::NotFound,
            s if s.is_success() => {
                let body = resp
                    .bytes()
                    .await
                    .map_err(|e| Failure::Error(format!("{host}: {e}")))?;
                parse_domain(&body).map_err(|e| Failure::Error(format!("{host}: {e}")))?
            }
            s => return Err(Failure::Error(format!("{host}: HTTP {s}"))),
        };
        Ok(remember(&mut state, domain, lookup, Via::Rdap))
    }

    /// Registry WHOIS of `host`, for a TLD without RDAP. A refusal or a failure keeps the
    /// server aside for a while: these servers block the IP addresses that insist.
    async fn whois(
        state: &mut State,
        host: &'static str,
        domain: &str,
    ) -> Result<(Lookup, Via), Failure> {
        check_backoff(state, host)?;
        if let Some(last) = state.whois_last.get(host) {
            let wait = WHOIS_SPACING.saturating_sub(last.elapsed());
            if !wait.is_zero() {
                tokio::time::sleep(wait).await;
            }
        }
        let answer = whois::query(host, domain).await;
        state.whois_last.insert(host, Instant::now());
        let lookup = match answer {
            Ok(whois::Answer::Created(day)) => Lookup::Found {
                registered: Some(day),
                reregistered: None,
            },
            Ok(whois::Answer::NotFound) => Lookup::NotFound,
            Err(e) => {
                state
                    .backoff
                    .insert(host.to_owned(), Instant::now() + DEFAULT_BACKOFF);
                return Err(Failure::Error(format!("{host}: {e}")));
            }
        };
        Ok(remember(state, domain, lookup, Via::Whois))
    }
}

/// Fails with [`Failure::RateLimited`] while `host` is kept aside.
fn check_backoff(state: &mut State, host: &str) -> Result<(), Failure> {
    if let Some(until) = state.backoff.get(host) {
        if Instant::now() < *until {
            return Err(Failure::RateLimited(host.to_owned()));
        }
        state.backoff.remove(host);
    }
    Ok(())
}

fn remember(state: &mut State, domain: &str, lookup: Lookup, via: Via) -> (Lookup, Via) {
    if state.cache.len() >= CACHE_MAX {
        state.cache.retain(|_, (at, _, _)| at.elapsed() < CACHE_TTL);
        if state.cache.len() >= CACHE_MAX {
            state.cache.clear();
        }
    }
    state
        .cache
        .insert(domain.to_owned(), (Instant::now(), lookup.clone(), via));
    (lookup, via)
}

/// True when the registrable domain sits under a private suffix of the PSL
/// (`shop.myshopify.com`): the registry only knows the platform's own domain.
fn under_private_suffix(domain: &str) -> bool {
    psl::suffix(domain.as_bytes()).and_then(|s| s.typ()) == Some(psl::Type::Private)
}

impl Analyzer for Rdap {
    fn name(&self) -> &'static str {
        SOURCE
    }

    fn analyze<'a>(&'a self, domain: &'a str, _: &'a [Signal]) -> BoxFuture<'a, Vec<Signal>> {
        Box::pin(async move {
            if under_private_suffix(domain) {
                return Vec::new();
            }
            match self.lookup(domain).await {
                Ok((l, via)) => signals(&l, via, today()),
                Err(Failure::NoServer(tld)) => vec![signal(
                    "rdap_unavailable",
                    0,
                    format!("no RDAP service for .{tld}"),
                )],
                Err(Failure::RateLimited(host)) => vec![signal(
                    "rdap_rate_limited",
                    0,
                    format!("{host} rate-limits requests, try later"),
                )],
                Err(Failure::Error(e)) => {
                    debug!(%domain, "registry lookup failed: {e}");
                    vec![signal(
                        "rdap_error",
                        0,
                        format!("registry lookup failed: {e}"),
                    )]
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOOTSTRAP: &str = r#"{
      "version": "1.0",
      "services": [
        [["com", "net"], ["https://rdap.verisign.com/com/v1/"]],
        [["fr"], ["http://rdap.nic.fr", "https://rdap.nic.fr"]],
        [["evil"], ["https://127.0.0.1/"]],
        [["co.example"], ["https://rdap.example/"]]
      ]
    }"#;

    #[test]
    fn bootstrap_picks_https_public_servers() {
        let b = Bootstrap::parse(BOOTSTRAP.as_bytes()).unwrap();
        assert_eq!(
            b.server("shop.com").unwrap().as_str(),
            "https://rdap.verisign.com/com/v1/"
        );
        // http entry skipped, trailing slash added
        assert_eq!(
            b.server("boutique.fr").unwrap().as_str(),
            "https://rdap.nic.fr/"
        );
        assert!(b.server("x.evil").is_none());
        assert!(b.server("x.de").is_none());
        // longest match
        assert_eq!(
            b.server("a.co.example").unwrap().as_str(),
            "https://rdap.example/"
        );
        assert_eq!(
            b.server("shop.com")
                .unwrap()
                .join("domain/shop.com")
                .unwrap()
                .as_str(),
            "https://rdap.verisign.com/com/v1/domain/shop.com"
        );
    }

    #[test]
    fn retry_after_never_means_at_once() {
        assert_eq!(retry_after(Some("12")), Duration::from_secs(12));
        // .shop's registry: 429 with "Retry-After: 0"
        assert_eq!(retry_after(Some("0")), DEFAULT_BACKOFF);
        assert_eq!(retry_after(None), DEFAULT_BACKOFF);
        assert_eq!(
            retry_after(Some("Wed, 21 Oct 2026 07:28:00 GMT")),
            DEFAULT_BACKOFF
        );
        assert_eq!(retry_after(Some("86400")), MAX_BACKOFF);
    }

    #[test]
    fn dates() {
        assert_eq!(epoch_days("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(epoch_days("2000-03-01T12:00:00.000+01:00"), Some(11_017));
        assert_eq!(epoch_days("2026-11-13"), Some(20_770));
        assert_eq!(epoch_days("2026-13-01"), None);
        assert_eq!(epoch_days("garbage"), None);
        for d in [0, 11_016, 11_017, 20_770, 59] {
            assert_eq!(epoch_days(&date(d)), Some(d), "{}", date(d));
        }
        assert_eq!(date(20_770), "2026-11-13");
    }

    #[test]
    fn parses_events() {
        let body = br#"{
          "objectClassName": "domain",
          "ldhName": "example.com",
          "events": [
            {"eventAction": "registration", "eventDate": "2026-10-20T08:00:00Z"},
            {"eventAction": "last changed", "eventDate": "2026-11-01T08:00:00Z"},
            {"eventAction": "expiration", "eventDate": "2027-10-20T08:00:00Z"},
            {"eventAction": "last update of RDAP database", "eventDate": "2026-11-13T08:00:00Z"}
          ]
        }"#;
        assert_eq!(
            parse_domain(body).unwrap(),
            Lookup::Found {
                registered: epoch_days("2026-10-20"),
                reregistered: None
            }
        );
        assert_eq!(
            parse_domain(b"{}").unwrap(),
            Lookup::Found {
                registered: None,
                reregistered: None
            }
        );
        assert!(parse_domain(b"<html>").is_err());
    }

    fn weights(l: &Lookup, today: u64) -> Vec<(String, i32)> {
        signals(l, Via::Rdap, today)
            .into_iter()
            .map(|s| (s.name, s.weight))
            .collect()
    }

    #[test]
    fn age_weights() {
        let t = 20_000;
        let at = |age: u64| Lookup::Found {
            registered: Some(t - age),
            reregistered: None,
        };
        let w = |age| weights(&at(age), t)[0].1;
        assert_eq!(w(3), 40);
        assert_eq!(w(29), 40);
        assert_eq!(w(30), 20);
        assert_eq!(w(179), 20);
        assert_eq!(w(200), 5);
        assert_eq!(w(800), 0);
        assert_eq!(w(OLD_DAYS), -10);
        assert_eq!(
            weights(
                &Lookup::Found {
                    registered: Some(t - 4000),
                    reregistered: Some(t - 10)
                },
                t
            ),
            vec![
                ("domain_age_days".into(), -10),
                ("domain_reregistered".into(), 25)
            ]
        );
        assert_eq!(
            weights(&Lookup::NotFound, t),
            vec![("domain_not_found".into(), 0)]
        );
    }

    /// The analyzers after this one read the registration day back from its signal.
    #[test]
    fn registration_day_for_later_analyzers() {
        let t = 20_000;
        let l = Lookup::Found {
            registered: Some(t - 45),
            reregistered: None,
        };
        assert_eq!(registered_day(&signals(&l, Via::Rdap, t)), Some(t - 45));
        assert_eq!(
            registered_day(&signals(&Lookup::NotFound, Via::Rdap, t)),
            None
        );
        let other = Signal {
            source: "tls".into(),
            name: "domain_age_days".into(),
            weight: 0,
            detail: "registered 3 days ago (2026-01-01)".into(),
        };
        assert_eq!(registered_day(&[other]), None);
    }

    #[test]
    fn whois_answers_name_their_source() {
        let t = 20_000;
        let l = Lookup::Found {
            registered: Some(t - 12),
            reregistered: None,
        };
        let s = signals(&l, Via::Whois, t);
        assert_eq!((s[0].name.as_str(), s[0].weight), ("domain_age_days", 40));
        assert!(s[0].detail.contains("per WHOIS"), "{}", s[0].detail);
        // history reads the date back whatever the source
        assert_eq!(registered_day(&s), Some(t - 12));
        assert_eq!(
            signals(&Lookup::NotFound, Via::Whois, t)[0].detail,
            "not found in the registry WHOIS"
        );
    }

    #[test]
    fn private_suffixes_are_skipped() {
        assert!(under_private_suffix("fake-toys.myshopify.com"));
        assert!(!under_private_suffix("jouetaventure.com"));
        assert!(!under_private_suffix("example.co.uk"));
    }
}
