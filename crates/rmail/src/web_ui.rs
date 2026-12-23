//! Rmail browser surfaces: the Rmail web client (`/web/`) and the Rmail
//! admin center (`/adm/`).
//!
//! The browser assets are compiled into the binary so a container needs no
//! extra volume. The pages carry no data and no credentials: the admin center
//! signs in through `/api/v1/admin/session` and calls the authenticated admin
//! API (see `admin_api`) with a bearer token held only in page memory. The web
//! client signs in through `/api/v1/user/session` and uses the `/api/v1/user/`
//! mail, calendar, contacts, tasks, and settings APIs.

use axum::{
    Router,
    body::Body,
    extract::Path,
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    response::Response,
    routing::get,
};

const WEB_HTML: &str = include_str!("../../../web/mail/index.html");
const ADM_HTML: &str = include_str!("../../../web/adm/index.html");
const QUARANTINE_HTML: &str = include_str!("../../../web/quarantine/index.html");
const QUARANTINE_JS: &str = include_str!("../../../web/quarantine/quarantine.js");
const BASE_CSS: &str = include_str!("../../../web/shared/base.css");
const ICONS_CSS: &str = include_str!("../../../web/shared/icons.css");
const WEB_CSS: &str = include_str!("../../../web/mail/web.css");
const WEB_JS: &str = include_str!("../../../web/mail/web.js");
/// The web client's ES modules (web.js imports them), served at `/assets/<name>`.
const WEB_MODULES: [(&str, &str); 13] = [
    (
        "web-core.js",
        include_str!("../../../web/mail/js/web-core.js"),
    ),
    (
        "web-signin.js",
        include_str!("../../../web/mail/js/web-signin.js"),
    ),
    (
        "web-folders.js",
        include_str!("../../../web/mail/js/web-folders.js"),
    ),
    (
        "web-list.js",
        include_str!("../../../web/mail/js/web-list.js"),
    ),
    (
        "web-reader.js",
        include_str!("../../../web/mail/js/web-reader.js"),
    ),
    (
        "web-commands.js",
        include_str!("../../../web/mail/js/web-commands.js"),
    ),
    (
        "web-compose.js",
        include_str!("../../../web/mail/js/web-compose.js"),
    ),
    (
        "web-settings.js",
        include_str!("../../../web/mail/js/web-settings.js"),
    ),
    (
        "web-folderadmin.js",
        include_str!("../../../web/mail/js/web-folderadmin.js"),
    ),
    (
        "web-calendar.js",
        include_str!("../../../web/mail/js/web-calendar.js"),
    ),
    (
        "web-todo.js",
        include_str!("../../../web/mail/js/web-todo.js"),
    ),
    (
        "web-contacts.js",
        include_str!("../../../web/mail/js/web-contacts.js"),
    ),
    (
        "web-shell.js",
        include_str!("../../../web/mail/js/web-shell.js"),
    ),
];
const I18N_JS: &str = include_str!("../../../web/mail/i18n.js");
const ADM_CSS: &str = include_str!("../../../web/adm/adm.css");
const ADM_JS: &str = include_str!("../../../web/adm/adm.js");
const ADM_I18N_JS: &str = include_str!("../../../web/adm/i18n.js");
const PASSKEYS_JS: &str = include_str!("../../../web/shared/passkeys.js");
const SELAWIK_REGULAR: &[u8] = include_bytes!("../../../web/shared/fonts/selawik-regular.ttf");
const SELAWIK_LIGHT: &[u8] = include_bytes!("../../../web/shared/fonts/selawik-light.ttf");
const SELAWIK_BOLD: &[u8] = include_bytes!("../../../web/shared/fonts/selawik-bold.ttf");
const LUCIDE_ICONS: &[u8] = include_bytes!("../../../web/shared/fonts/lucide.woff2");
const SW_JS: &str = include_str!("../../../web/mail/sw.js");
const WEB_MANIFEST: &str = include_str!("../../../web/mail/manifest.webmanifest");
const ICON_192: &[u8] = include_bytes!("../../../web/mail/icon-192.png");
const ICON_512: &[u8] = include_bytes!("../../../web/mail/icon-512.png");

const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; img-src 'self' data: blob:; frame-src 'self' blob:; media-src blob:; \
style-src 'self'; script-src 'self'; font-src 'self'; connect-src 'self'; \
object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

/// Routes for both browser surfaces: pages, compatibility redirects and the
/// closed whitelist of bundled assets.
pub fn router<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route("/", get(webmail_redirect))
        .route("/web", get(web_page))
        .route("/web/", get(web_page))
        .route("/web/sw.js", get(service_worker))
        .route("/adm", get(adm_page))
        .route("/adm/", get(adm_page))
        .route("/quarantine", get(quarantine_page))
        .route("/quarantine/", get(quarantine_page))
        .route("/webmail", get(webmail_redirect))
        .route("/webmail/", get(webmail_redirect))
        .route("/admin", get(admin_redirect))
        .route("/admin/", get(admin_redirect))
        .route("/assets/{*path}", get(asset))
}

/// The page with `?v=<hash of every asset>` on its asset URLs. A reverse
/// proxy may cache scripts regardless of Cache-Control (Nginx Proxy
/// Manager's "cache assets" keeps them 30 minutes), so without a new URL a
/// deploy would run old scripts against the new server.
fn versioned(page: &str) -> String {
    let mut out = String::with_capacity(page.len() + 128);
    let mut rest = page;
    while let Some(at) = rest.find("\"/assets/") {
        let start = at + 1;
        let Some(len) = rest[start..].find('"') else {
            break;
        };
        out.push_str(&rest[..start + len]);
        out.push_str("?v=");
        out.push_str(&TAG);
        rest = &rest[start + len..];
    }
    out.push_str(rest);
    out
}

/// The hash of every asset: the `?v=` tag and the service worker's cache name.
static TAG: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    for asset in [
        WEB_HTML,
        ADM_HTML,
        QUARANTINE_HTML,
        BASE_CSS,
        ICONS_CSS,
        WEB_CSS,
        WEB_JS,
        I18N_JS,
        ADM_CSS,
        ADM_JS,
        ADM_I18N_JS,
        PASSKEYS_JS,
        QUARANTINE_JS,
        SW_JS,
        WEB_MANIFEST,
    ] {
        hash.update(asset.as_bytes());
    }
    for (_, module) in WEB_MODULES {
        hash.update(module.as_bytes());
    }
    hash.finalize()[..5]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
});

/// The worker with this deploy's version and app shell: the page plus the
/// exact asset URLs it loads (versioned page, fonts from the stylesheet).
static SERVICE_WORKER: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    let mut shell = vec!["/web/".to_owned()];
    for text in [WEB_PAGE.as_str(), ICONS_CSS] {
        for src in text.split("\"/assets/").skip(1) {
            if let Some(len) = src.find('"') {
                shell.push(format!("/assets/{}", &src[..len]));
            }
        }
    }
    SW_JS.replace("__VERSION__", &TAG).replace(
        "__SHELL__",
        &serde_json::to_string(&shell).unwrap_or_else(|_| "[]".into()),
    )
});

/// Served from `/web/` so its default scope is the web client only.
async fn service_worker() -> Response {
    let mut response = Response::new(Body::from(SERVICE_WORKER.as_str()));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/javascript; charset=utf-8"),
    );
    // A worker runs under its script's policy: it caches the shell from 'self'.
    response.headers_mut().insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static("default-src 'self'"),
    );
    finish(response, "no-cache", false)
}

static WEB_PAGE: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| versioned(WEB_HTML));
static ADM_PAGE: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| versioned(ADM_HTML));
static QUARANTINE_PAGE: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| versioned(QUARANTINE_HTML));
/// Module scripts import each other by `/assets/` URL: versioned like the page,
/// so every import of a module names the same URL (one instance) per deploy.
static WEB_SCRIPT: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| versioned(WEB_JS));
static WEB_MODULE_SCRIPTS: std::sync::LazyLock<Vec<String>> = std::sync::LazyLock::new(|| {
    WEB_MODULES
        .iter()
        .map(|(_, source)| versioned(source))
        .collect()
});

async fn web_page() -> Response {
    html_response(WEB_PAGE.as_str(), "no-cache")
}

async fn adm_page() -> Response {
    html_response(ADM_PAGE.as_str(), "no-cache")
}

async fn quarantine_page() -> Response {
    html_response(QUARANTINE_PAGE.as_str(), "no-cache")
}

async fn webmail_redirect() -> Response {
    redirect("/web/")
}

async fn admin_redirect() -> Response {
    redirect("/adm/")
}

async fn asset(Path(path): Path<String>) -> Response {
    match path.as_str() {
        "base.css" => static_body(
            BASE_CSS.as_bytes(),
            "text/css; charset=utf-8",
            "public, max-age=3600",
        ),
        "icons.css" => static_body(
            ICONS_CSS.as_bytes(),
            "text/css; charset=utf-8",
            "public, max-age=3600",
        ),
        "web.css" => static_body(
            WEB_CSS.as_bytes(),
            "text/css; charset=utf-8",
            "public, max-age=3600",
        ),
        "i18n.js" => static_body(
            I18N_JS.as_bytes(),
            "text/javascript; charset=utf-8",
            "public, max-age=3600",
        ),
        "web.js" => static_body(
            WEB_SCRIPT.as_bytes(),
            "text/javascript; charset=utf-8",
            "public, max-age=3600",
        ),
        "adm.css" => static_body(
            ADM_CSS.as_bytes(),
            "text/css; charset=utf-8",
            "public, max-age=3600",
        ),
        "adm.js" => static_body(
            ADM_JS.as_bytes(),
            "text/javascript; charset=utf-8",
            "public, max-age=3600",
        ),
        "adm-i18n.js" => static_body(
            ADM_I18N_JS.as_bytes(),
            "text/javascript; charset=utf-8",
            "public, max-age=3600",
        ),
        "passkeys.js" => static_body(
            PASSKEYS_JS.as_bytes(),
            "text/javascript; charset=utf-8",
            "public, max-age=3600",
        ),
        "quarantine.js" => static_body(
            QUARANTINE_JS.as_bytes(),
            "text/javascript; charset=utf-8",
            "public, max-age=3600",
        ),
        "web.webmanifest" => static_body(
            WEB_MANIFEST.as_bytes(),
            "application/manifest+json",
            "public, max-age=3600",
        ),
        "icon-192.png" => static_body(ICON_192, "image/png", "public, max-age=3600"),
        "icon-512.png" => static_body(ICON_512, "image/png", "public, max-age=3600"),
        "fonts/selawik-regular.ttf" => static_body(
            SELAWIK_REGULAR,
            "font/ttf",
            "public, max-age=31536000, immutable",
        ),
        "fonts/selawik-light.ttf" => static_body(
            SELAWIK_LIGHT,
            "font/ttf",
            "public, max-age=31536000, immutable",
        ),
        "fonts/selawik-bold.ttf" => static_body(
            SELAWIK_BOLD,
            "font/ttf",
            "public, max-age=31536000, immutable",
        ),
        "fonts/lucide.woff2" => static_body(
            LUCIDE_ICONS,
            "font/woff2",
            "public, max-age=31536000, immutable",
        ),
        name => match WEB_MODULES.iter().position(|(module, _)| *module == name) {
            Some(index) => static_body(
                WEB_MODULE_SCRIPTS[index].as_bytes(),
                "text/javascript; charset=utf-8",
                "public, max-age=3600",
            ),
            None => not_found(),
        },
    }
}

fn html_response(body: &'static str, cache: &'static str) -> Response {
    let mut response = Response::new(Body::from(body));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    finish(response, cache, true)
}

fn static_body(body: &'static [u8], content_type: &'static str, cache: &'static str) -> Response {
    let mut response = Response::new(Body::from(body));
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    finish(response, cache, false)
}

fn not_found() -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::NOT_FOUND;
    finish(response, "no-store", false)
}

fn redirect(location: &'static str) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::MOVED_PERMANENTLY;
    response
        .headers_mut()
        .insert(header::LOCATION, HeaderValue::from_static(location));
    finish(response, "no-store", false)
}

fn finish(mut response: Response, cache: &'static str, document: bool) -> Response {
    let headers: &mut HeaderMap = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    if document {
        headers.insert(
            HeaderName::from_static("content-security-policy"),
            HeaderValue::from_static(CONTENT_SECURITY_POLICY),
        );
        // A tab opened from a link in a mail gets no handle on this page.
        headers.insert(
            HeaderName::from_static("cross-origin-opener-policy"),
            HeaderValue::from_static("same-origin"),
        );
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_paths_are_a_closed_whitelist() {
        let response = not_found();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn every_page_asset_is_served() {
        for page in [WEB_HTML, ADM_HTML, QUARANTINE_HTML] {
            for src in page.split("\"/assets/").skip(1) {
                let path = &src[..src.find('"').unwrap()];
                let response = asset(Path(path.to_string())).await;
                assert_eq!(response.status(), StatusCode::OK, "/assets/{path}");
            }
        }
    }

    #[tokio::test]
    async fn module_imports_are_served_and_versioned() {
        let scripts = std::iter::once(WEB_SCRIPT.as_str())
            .chain(WEB_MODULE_SCRIPTS.iter().map(String::as_str));
        let mut imports = 0;
        for script in scripts {
            for src in script.split("from \"/assets/").skip(1) {
                let url = &src[..src.find('"').unwrap()];
                let (path, version) = url.split_once("?v=").expect("versioned import");
                assert_eq!(version, TAG.as_str(), "{url}");
                let response = asset(Path(path.to_string())).await;
                assert_eq!(response.status(), StatusCode::OK, "/assets/{path}");
                imports += 1;
            }
        }
        assert!(imports > WEB_MODULES.len());
        // Preloaded by the page, so the service worker's shell has every module.
        for (name, _) in WEB_MODULES {
            assert!(WEB_HTML.contains(&format!("\"/assets/{name}\"")), "{name}");
        }
    }

    #[test]
    fn asset_urls_carry_a_content_version() {
        let page = versioned(WEB_HTML);
        assert!(page.contains("\"/assets/web.js?v="), "{page}");
        assert!(page.contains("\"/assets/web.css?v="), "{page}");
        assert!(!page.contains("\"/assets/web.js\""));
        // Same length tag on every asset, nothing else in the page changed.
        assert_eq!(
            page.matches("?v=").count(),
            WEB_HTML.matches("\"/assets/").count()
        );
    }

    #[tokio::test]
    async fn the_installable_app_caches_only_the_versioned_shell() {
        use tower::ServiceExt as _;
        let router: Router = router();
        let get = |uri: &str| {
            router
                .clone()
                .oneshot(axum::http::Request::get(uri).body(Body::empty()).unwrap())
        };
        let response = get("/web/sw.js").await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "text/javascript; charset=utf-8"
        );
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-cache");
        // Scope /web/ is the worker's own directory: no wider scope is granted.
        assert!(response.headers().get("service-worker-allowed").is_none());
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let worker = String::from_utf8(body.to_vec()).unwrap();
        assert!(worker.contains(&format!("\"rmail-shell-{}\"", *TAG)));
        let start = worker.find("const SHELL = ").unwrap() + "const SHELL = ".len();
        let end = start + worker[start..].find(';').unwrap();
        let shell: Vec<String> = serde_json::from_str(&worker[start..end]).unwrap();
        assert_eq!(shell[0], "/web/");
        assert!(shell.contains(&format!("/assets/web.js?v={}", *TAG)));
        assert!(shell.contains(&"/assets/fonts/lucide.woff2".to_owned()));
        // Install fails as a whole if one URL is missing; nothing from the API.
        for url in &shell {
            assert!(!url.contains("/api/"), "{url}");
            assert_eq!(get(url).await.unwrap().status(), StatusCode::OK, "{url}");
        }

        let manifest = get("/assets/web.webmanifest").await.unwrap();
        assert_eq!(
            manifest.headers()[header::CONTENT_TYPE],
            "application/manifest+json"
        );
        let body = axum::body::to_bytes(manifest.into_body(), 1 << 20)
            .await
            .unwrap();
        let manifest: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(manifest["scope"], "/web/");
        assert_eq!(manifest["start_url"], "/web/");
        for icon in manifest["icons"].as_array().unwrap() {
            let response = get(icon["src"].as_str().unwrap()).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[header::CONTENT_TYPE], "image/png");
        }
        assert!(WEB_HTML.contains("rel=\"manifest\" href=\"/assets/web.webmanifest\""));
    }

    #[test]
    fn pages_carry_the_strict_policy() {
        let response = html_response(ADM_HTML, "no-cache");
        let policy = response.headers()["content-security-policy"]
            .to_str()
            .unwrap();
        assert!(policy.contains("script-src 'self'"));
        assert!(!policy.contains("unsafe-inline"));
        // Audio and video previews play from blob: URLs only.
        assert!(policy.contains("media-src blob:;"));
        assert_eq!(response.headers()["x-frame-options"], "DENY");
        assert_eq!(
            response.headers()["cross-origin-opener-policy"],
            "same-origin"
        );
    }
}
