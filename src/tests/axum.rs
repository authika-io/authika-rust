//! The routes and the extractor of an axum application.
use super::{flow::Flow, *};
use crate::{
    axum::{MemorySessions, Options, SessionStore, SignedIn, WebSignIn},
    SavedSession, Start,
};
use ::axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request as HttpRequest, StatusCode},
    routing::any,
    Router,
};
use tower::ServiceExt;

struct Site {
    flow: Flow,
    app: Router,
}

/// Keeps the cookies of the application.
#[derive(Clone, Default)]
struct Browser(BTreeMap<String, String>);

struct Answer {
    status: StatusCode,
    location: String,
    cookies: Vec<String>,
    body: String,
}

async fn home(SignedIn(session): SignedIn) -> String {
    let person = session.identity().subject();
    format!("{person} {}", session.access_token().unwrap())
}

impl Site {
    fn new(options: Options) -> Self {
        let flow = Flow::new();
        let auth = WebSignIn::new(flow.app.clone(), options).unwrap();
        let app = Router::new()
            .route("/", any(home))
            .merge(auth.routes())
            .with_state(auth);
        Self { flow, app }
    }

    async fn send(
        &self,
        browser: &mut Browser,
        method: Method,
        path: &str,
        accept: &str,
    ) -> Answer {
        let cookies: Vec<_> = browser.0.iter().map(|(n, v)| format!("{n}={v}")).collect();
        let request = HttpRequest::builder()
            .method(method)
            .uri(path)
            .header(header::ACCEPT, accept)
            .header(header::COOKIE, cookies.join("; "))
            .body(Body::empty())
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let text = |name| {
            let values = response.headers().get_all(name).iter();
            let values = values.map(|value| value.to_str().unwrap().to_owned());
            values.collect::<Vec<_>>()
        };
        let cookies = text(header::SET_COOKIE);
        for line in &cookies {
            assert!(line.contains("; Path=/; HttpOnly; SameSite=Lax"), "{line}");
            assert!(line.ends_with("; Secure") && line.starts_with("__Host-"));
            let (name, rest) = line.split_once('=').unwrap();
            let value = rest.split(';').next().unwrap();
            if value.is_empty() {
                browser.0.remove(name);
            } else {
                browser.0.insert(name.into(), value.into());
            }
        }
        Answer {
            status: response.status(),
            location: text(header::LOCATION).concat(),
            cookies,
            body: String::from_utf8(to_bytes(response.into_body(), 1000).await.unwrap().to_vec())
                .unwrap(),
        }
    }

    async fn status(&self, browser: &mut Browser, method: Method, path: &str) -> u16 {
        self.send(browser, method, path, "*/*")
            .await
            .status
            .as_u16()
    }

    async fn callback(&self, browser: &mut Browser) -> String {
        let answer = self.send(browser, Method::GET, "/login", "*/*").await;
        assert_eq!(answer.status, 303);
        let (url, handle) = (answer.location, String::new());
        let query = self.flow.approve(&Start { url, handle }, &[]);
        format!("/callback?{query}")
    }
}

#[tokio::test]
async fn signs_in_guards_and_signs_out() {
    let site = Site::new(Options::default());
    let mut user = Browser::default();
    assert_eq!(site.status(&mut user, Method::GET, "/").await, 401);
    let answer = site
        .send(&mut user, Method::GET, "/", "text/html,*/*")
        .await;
    assert_eq!((answer.status.as_u16(), &*answer.location), (303, "/login"));
    let answer = site.send(&mut user, Method::POST, "/", "text/html").await;
    assert_eq!(answer.status, 401);

    let callback = site.callback(&mut user).await;
    let mut replay = user.clone();
    let mut stranger = Browser::default();
    assert_eq!(
        site.status(&mut stranger, Method::GET, &callback).await,
        403
    );
    let answer = site.send(&mut user, Method::GET, &callback, "*/*").await;
    assert_eq!((answer.status.as_u16(), &*answer.location), (303, "/"));
    assert_eq!(answer.cookies.len(), 2);
    let answer = site.send(&mut user, Method::GET, "/", "*/*").await;
    assert!(
        answer.body.starts_with("east-alice access"),
        "{}",
        answer.body
    );
    for browser in [&mut user, &mut replay] {
        assert_eq!(site.status(browser, Method::GET, &callback).await, 403);
    }
    assert_eq!(site.status(&mut user, Method::GET, "/").await, 200);

    let mut copy = user.clone();
    assert_eq!(site.status(&mut user, Method::GET, "/logout").await, 405);
    assert_eq!(site.status(&mut user, Method::POST, "/logout").await, 303);
    assert!(user.0.is_empty());
    for browser in [&mut user, &mut copy] {
        assert_eq!(site.status(browser, Method::GET, "/").await, 401);
    }
    assert_eq!(site.flow.http.count("/revoke"), 1);
}

#[tokio::test]
async fn refuses_failed_callbacks_and_foreign_cookies() {
    let site = Site::new(Options::default());
    let mut user = Browser::default();
    let callback = site.callback(&mut user).await;
    assert_eq!(site.status(&mut user, Method::POST, &callback).await, 405);
    site.flow.set(|issuer| issuer.status = 503);
    assert_eq!(site.status(&mut user, Method::GET, &callback).await, 503);
    site.flow.set(|issuer| issuer.status = 0);
    assert_eq!(site.status(&mut user, Method::GET, &callback).await, 403);

    let callback = site.callback(&mut user).await;
    assert_eq!(site.status(&mut user, Method::GET, &callback).await, 303);
    let (name, value) = user.0.first_key_value().unwrap();
    for wrong in ["x".into(), "A".repeat(43), format!("{value}; {name}=x")] {
        let mut browser = Browser([(name.clone(), wrong)].into());
        assert_eq!(site.status(&mut browser, Method::GET, "/").await, 401);
    }
}

#[tokio::test]
async fn limits_sessions_and_can_end_the_issuers() {
    let site = Site::new(Options {
        lifetime: Duration::from_millis(1000),
        sign_out_url: Some("https://app.example.test/bye".into()),
        ..Options::default()
    });
    let mut user = Browser::default();
    let callback = site.callback(&mut user).await;
    site.status(&mut user, Method::GET, &callback).await;
    assert_eq!(site.status(&mut user, Method::GET, "/").await, 200);
    tokio::time::sleep(Duration::from_millis(1010)).await;
    assert_eq!(site.status(&mut user, Method::GET, "/").await, 401);
    let callback = site.callback(&mut user).await;
    site.status(&mut user, Method::GET, &callback).await;
    let answer = site.send(&mut user, Method::POST, "/logout", "*/*").await;
    let expected = "https://login.example.test/realms/demo/logout?id_token_hint=";
    assert!(answer.location.starts_with(expected), "{}", answer.location);
}

#[tokio::test]
async fn cookies_and_options() {
    let site = Site::new(Options::default());
    let answer = site
        .send(&mut Browser::default(), Method::GET, "/login", "*/*")
        .await;
    assert!(answer.cookies[0].starts_with("__Host-authika-pending="));
    assert!(answer.cookies[0].contains("; Max-Age=600;"));

    let local = site.flow.client.sign_in("http://127.0.0.1:9000/callback");
    let auth = WebSignIn::new(local.build().unwrap(), Options::default()).unwrap();
    let request = HttpRequest::get("/login").body(Body::empty()).unwrap();
    let response = auth.routes::<()>().oneshot(request).await.unwrap();
    let cookie = response.headers()[header::SET_COOKIE].to_str().unwrap();
    assert!(cookie.starts_with("authika-pending=") && !cookie.contains("Secure"));

    let text = String::from;
    let refused = |options| WebSignIn::new(site.flow.app.clone(), options).is_err();
    for path in [
        "//evil.example",
        "https://evil.example",
        "/\\evil",
        "",
        "/{id}",
        "/callback",
    ] {
        assert!(
            refused(Options {
                login_path: text(path),
                ..Options::default()
            }),
            "{path}"
        );
    }
    assert!(refused(Options {
        home_path: text("//evil.example"),
        ..Options::default()
    }));
    assert!(refused(Options {
        lifetime: Duration::ZERO,
        ..Options::default()
    }));
    let sign_out_url = Some(text("http://app.example.test"));
    assert!(refused(Options {
        sign_out_url,
        ..Options::default()
    }));
}

#[test]
fn memory_sessions_expire() {
    let store = MemorySessions::default();
    let saved = SavedSession {
        issuer: "i".into(),
        audience: "a".into(),
        subject: "s".into(),
        id_token: "t".into(),
        access_token: "x".into(),
        refresh_token: "r".into(),
    };
    store.put("a", saved.clone(), Duration::ZERO).unwrap();
    store
        .put("b", saved.clone(), Duration::from_secs(9))
        .unwrap();
    assert_eq!(store.get("a").unwrap(), None);
    assert_eq!(store.get("b").unwrap(), Some(saved));
    store.delete("b").unwrap();
    assert_eq!(store.get("b").unwrap(), None);
}
