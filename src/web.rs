//! Browser UI, for this machine only.
//!
//! There are no accounts or TLS yet, so it binds to loopback and nothing else. Other local
//! users and web pages open in the same browser are kept out by a random per-run token
//! (swapped for a SameSite cookie) and a Host check, which defeats DNS rebinding. A shared
//! server would replace `guard` with real logins; the handlers don't depend on it.

use crate::engine::{Engine, Filter};
use crate::export::{Encoder, Format};
use crate::{query, timeparse};
use anyhow::{Context, Result};
use axum::body::Body;
use axum::extract::{Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures::StreamExt;
use serde::Deserialize;
use serde_json::{Value, json};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

const PAGE: &str = include_str!("../web/index.html");
const MAX_ROWS: usize = 5000;

pub struct App {
    engine: Engine,
    token: String,
    port: u16,
}
type S = State<Arc<App>>;

pub async fn serve(engine: Engine, port: u16) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
        .await
        .with_context(|| format!("cannot listen on port {port}; try another with --port"))?;
    let port = listener.local_addr()?.port();
    let mut t = [0u8; 24];
    getrandom::fill(&mut t).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
    let token: String = t.iter().map(|b| format!("{b:02x}")).collect();
    println!("open  http://127.0.0.1:{port}/?token={token}");
    println!("(only reachable from this machine; Ctrl+C stops it)");
    let app = router(Arc::new(App { engine, token, port }));
    // no graceful drain: Ctrl+C should end long queries too
    tokio::select! {
        r = async { axum::serve(listener, app).await } => r?,
        _ = tokio::signal::ctrl_c() => {}
    }
    Ok(())
}

fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/", get(page))
        .route("/api/info", get(info))
        .route("/api/search", post(search))
        .route("/api/histogram", post(histogram))
        .route("/api/fields", post(fields))
        .route("/api/top", post(top))
        .route("/api/sql", post(sql))
        .route("/api/export", get(export))
        .layer(middleware::from_fn_with_state(app.clone(), guard))
        .with_state(app)
}

fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |d, (x, y)| d | (x ^ y)) == 0
}

async fn guard(State(app): S, req: Request, next: Next) -> Response {
    let get = |h: &HeaderMap, k| h.get(k).and_then(|v| v.to_str().ok()).map(str::to_string);
    let host = get(req.headers(), header::HOST).unwrap_or_default();
    if host != format!("127.0.0.1:{}", app.port) && host != format!("localhost:{}", app.port) {
        return (StatusCode::FORBIDDEN, "wrong host").into_response();
    }
    let cookie_name = format!("emergency_siem_{}", app.port); // cookies are shared across ports
    let offered = req.uri().query().and_then(|q| q.split('&').find_map(|p| p.strip_prefix("token=")));
    if req.uri().path() == "/" && offered.is_some_and(|t| same(t, &app.token)) {
        let cookie = format!("{cookie_name}={}; HttpOnly; SameSite=Strict; Path=/", app.token);
        return ([(header::SET_COOKIE, cookie)], Redirect::to("/")).into_response();
    }
    let ok = get(req.headers(), header::COOKIE).unwrap_or_default().split(';').any(|c| {
        c.trim().split_once('=').is_some_and(|(k, v)| k == cookie_name && same(v, &app.token))
    });
    if !ok {
        return (StatusCode::UNAUTHORIZED, "Open the full link printed in the terminal (it includes a token).").into_response();
    }
    let mut r = next.run(req).await;
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; \
         base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
            .parse()
            .unwrap(),
    );
    h.insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    h.insert(header::REFERRER_POLICY, "no-referrer".parse().unwrap());
    h.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    r
}

struct ApiError(anyhow::Error);
impl<E: Into<anyhow::Error>> From<E> for ApiError {
    fn from(e: E) -> Self {
        Self(e.into())
    }
}
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (StatusCode::BAD_REQUEST, Json(json!({ "error": format!("{:#}", self.0) }))).into_response()
    }
}
type Api = Result<Json<Value>, ApiError>;

#[derive(Deserialize)]
struct Req {
    #[serde(default)]
    q: String,
    from: Option<String>,
    to: Option<String>,
    #[serde(default)]
    fields: Vec<String>,
    limit: Option<usize>,
    #[serde(default)]
    offset: usize,
    #[serde(default)]
    oldest: bool,
}

impl Req {
    fn filter(&self) -> Result<Filter> {
        Filter::new(&self.q, self.from.as_deref(), self.to.as_deref())
    }
    fn limit(&self, default: usize) -> usize {
        self.limit.unwrap_or(default).clamp(1, MAX_ROWS)
    }
}

async fn page() -> Response {
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], PAGE).into_response()
}

async fn info(State(a): S) -> Api {
    a.engine.refresh()?;
    let s = a.engine.snapshot();
    let sources: Vec<Value> = s
        .commits
        .iter()
        .flat_map(|c| {
            c.sources.iter().map(|x| {
                json!({"path": x.path, "events": x.events, "size": x.size, "sha256": x.sha256, "ingested": c.time,
                       "timezone": c.timezone, "error": x.error})
            })
        })
        .collect();
    Ok(Json(json!({
        "case": a.engine.case.dir.to_string_lossy(),
        "events": s.events, "undated": s.undated,
        "min_time": s.min_time.map(timeparse::display), "max_time": s.max_time.map(timeparse::display),
        "columns": s.columns, "parsers": s.parsers, "sources": sources, "help": query::HELP,
    })))
}

async fn search(State(a): S, Json(r): Json<Req>) -> Api {
    a.engine.refresh()?;
    let f = r.filter()?;
    let rows = a.engine.search(&f, &r.fields, r.limit(100), r.offset, r.oldest).await?;
    Ok(Json(json!({ "rows": rows, "sql": a.engine.search_sql(&f, &r.fields, Some(100), 0, r.oldest)? })))
}

async fn histogram(State(a): S, Json(r): Json<Req>) -> Api {
    let h = a.engine.histogram(&r.filter()?, r.limit(120)).await?;
    Ok(Json(serde_json::to_value(h)?))
}

async fn fields(State(a): S, Json(r): Json<Req>) -> Api {
    Ok(Json(json!(a.engine.fields(&r.filter()?).await?)))
}

async fn top(State(a): S, Json(r): Json<Req>) -> Api {
    Ok(Json(serde_json::to_value(a.engine.top(&r.filter()?, &r.fields, r.limit(10)).await?)?))
}

#[derive(Deserialize)]
struct SqlReq {
    sql: String,
}

async fn sql(State(a): S, Json(r): Json<SqlReq>) -> Api {
    a.engine.refresh()?;
    Ok(Json(serde_json::to_value(a.engine.sql(&r.sql, 1000).await?)?))
}

#[derive(Deserialize)]
struct ExportReq {
    #[serde(default)]
    q: String,
    from: Option<String>,
    to: Option<String>,
    sql: Option<String>,
    format: Format,
}

/// Everything that matches, streamed, so size isn't limited by memory.
async fn export(State(a): S, Query(r): Query<ExportReq>) -> Result<Response, ApiError> {
    let e = &a.engine;
    let sql = match r.sql {
        Some(s) => s,
        None => {
            let f = Filter::new(&r.q, r.from.as_deref(), r.to.as_deref())?;
            let fields = match r.format {
                Format::Raw => vec!["_raw".to_string()],
                Format::Csv => {
                    let mut v: Vec<String> = crate::case::BUILTIN.map(String::from).to_vec();
                    v.extend(e.fields(&f).await?.into_iter().map(|x| x.0));
                    v
                }
                _ => vec![],
            };
            e.search_sql(&f, &fields, None, 0, true)?
        }
    };
    let (schema, stream) = e.open_stream(&sql).await?;
    // browser downloads tend to be opened in a spreadsheet, so CSV cells are defused here
    let enc = Encoder::new(r.format, true, &schema);
    let head = futures::stream::iter([enc.header()]);
    // an error part-way aborts the download instead of leaving a file that looks complete
    let body = head.chain(stream.map(move |b| enc.batch(&b?))).map(|r| r.map_err(std::io::Error::other));
    let ext = match r.format {
        Format::Csv => "csv",
        Format::Json => "ndjson",
        _ => "log",
    };
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"events.{ext}\"")),
        ],
        Body::from_stream(body),
    )
        .into_response())
}
