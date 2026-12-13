//! Response headers (protocol §3.1): the set every HTTP response carries.
//! `server::route` calls [`apply`] where each response leaves the service, after routing.

use http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, HeaderName, REFERRER_POLICY, STRICT_TRANSPORT_SECURITY,
    X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use http::{HeaderValue, Response};

/// Which CSP a response gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Page {
    /// The app page, `/` and `/index.html`.
    App,
    /// Everything else: other routes, errors, refusals, the 101, `/no_sign_in.html`.
    Other,
}

/// The CSP of every response but the app page.
pub const CSP_DEFAULT: &str =
    "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// The app page's CSP: one same-origin module script, same-origin styles, `fetch` and `wss:`.
pub const CSP_APP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// Sent only with an operator certificate: one day, no subdomains, no preload.
pub const HSTS: &str = "max-age=86400";

const COOP: HeaderName = HeaderName::from_static("cross-origin-opener-policy");
const CORP: HeaderName = HeaderName::from_static("cross-origin-resource-policy");
const PERMISSIONS: HeaderName = HeaderName::from_static("permissions-policy");

/// The headers besides the CSP and HSTS, the same on every response.
const FIXED: [(HeaderName, &str); 7] = [
    (X_CONTENT_TYPE_OPTIONS, "nosniff"),
    (X_FRAME_OPTIONS, "DENY"),
    (REFERRER_POLICY, "no-referrer"),
    (COOP, "same-origin"),
    (CORP, "same-origin"),
    (
        PERMISSIONS,
        "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    ),
    (CACHE_CONTROL, "no-store"),
];

/// Sets the CSP, `FIXED` and HSTS (or its absence) on `resp`, replacing any value a route set for
/// the same name.
pub fn apply<B>(resp: &mut Response<B>, page: Page, hsts: bool) {
    let h = resp.headers_mut();
    let csp = match page {
        Page::App => CSP_APP,
        Page::Other => CSP_DEFAULT,
    };
    h.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(csp));
    for (name, value) in FIXED {
        h.insert(name, HeaderValue::from_static(value));
    }
    if hsts {
        h.insert(STRICT_TRANSPORT_SECURITY, HeaderValue::from_static(HSTS));
    } else {
        h.remove(STRICT_TRANSPORT_SECURITY);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The expected set, spelled out here rather than taken from `FIXED`.
    const EXPECTED: [(&str, &str); 7] = [
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
        (
            "permissions-policy",
            "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
        ),
        ("cache-control", "no-store"),
    ];

    fn applied(page: Page, hsts: bool) -> Response<()> {
        let mut r = Response::new(());
        apply(&mut r, page, hsts);
        r
    }

    fn one(r: &Response<()>, name: &str) -> String {
        let all: Vec<_> = r.headers().get_all(name).iter().collect();
        assert_eq!(all.len(), 1, "{name}: {all:?}");
        all[0].to_str().unwrap().to_owned()
    }

    #[test]
    fn each_page_gets_the_full_set_and_its_csp_exactly() {
        for (page, csp) in [
            (
                Page::App,
                "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; \
                 connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
            ),
            (
                Page::Other,
                "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
            ),
        ] {
            for hsts in [false, true] {
                let r = applied(page, hsts);
                assert_eq!(one(&r, "content-security-policy"), csp, "{page:?}");
                for (name, value) in EXPECTED {
                    assert_eq!(one(&r, name), value, "{page:?} {name}");
                }
                assert_eq!(r.headers().len(), 8 + usize::from(hsts), "{page:?}");
            }
        }
    }

    #[test]
    fn hsts_only_with_hsts() {
        for page in [Page::App, Page::Other] {
            assert_eq!(
                one(&applied(page, true), "strict-transport-security"),
                "max-age=86400"
            );
            assert!(
                !applied(page, false)
                    .headers()
                    .contains_key("strict-transport-security")
            );
        }
    }

    #[test]
    fn replaces_what_a_route_set() {
        let mut r = Response::new(());
        let h = r.headers_mut();
        h.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static("x"));
        h.append(CACHE_CONTROL, HeaderValue::from_static("max-age=60"));
        h.insert(STRICT_TRANSPORT_SECURITY, HeaderValue::from_static("x"));
        apply(&mut r, Page::Other, false);
        assert_eq!(one(&r, "content-security-policy"), CSP_DEFAULT);
        assert_eq!(one(&r, "cache-control"), "no-store");
        assert!(!r.headers().contains_key("strict-transport-security"));
    }
}
