use axum::{
    extract::{ConnectInfo, FromRequestParts},
    http::request::Parts,
};
use std::{
    convert::Infallible,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientIp(pub IpAddr);

impl ClientIp {
    /// Brak informacji o połączeniu (np. router wywołany w testach bez `ConnectInfo`).
    pub const UNKNOWN: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);

    pub fn from_parts(parts: &Parts) -> Self {
        let ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(addr)| addr.ip().to_canonical()) // ::ffff:1.2.3.4 → 1.2.3.4
            .unwrap_or(Self::UNKNOWN);
        ClientIp(ip)
    }
}

impl<S: Send + Sync> FromRequestParts<S> for ClientIp {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        Ok(ClientIp::from_parts(parts))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;

    fn parts_with(addr: Option<SocketAddr>) -> Parts {
        let mut req = Request::builder().uri("/");
        if let Some(addr) = addr {
            req = req.extension(ConnectInfo(addr));
        }
        req.body(()).unwrap().into_parts().0
    }

    #[test]
    fn takes_address_from_connection() {
        let parts = parts_with(Some("192.168.1.7:51234".parse().unwrap()));
        assert_eq!(ClientIp::from_parts(&parts).0.to_string(), "192.168.1.7");
    }

    #[test]
    fn ipv4_mapped_ipv6_is_canonicalized() {
        let parts = parts_with(Some("[::ffff:10.0.0.5]:80".parse().unwrap()));
        assert_eq!(ClientIp::from_parts(&parts).0.to_string(), "10.0.0.5");
    }

    #[test]
    fn forwarded_header_is_ignored() {
        let (parts, _) = Request::builder()
            .header("x-forwarded-for", "1.2.3.4")
            .extension(ConnectInfo("127.0.0.1:9000".parse::<SocketAddr>().unwrap()))
            .body(())
            .unwrap()
            .into_parts();
        assert_eq!(ClientIp::from_parts(&parts).0.to_string(), "127.0.0.1");
    }

    #[test]
    fn missing_connect_info_gives_unknown() {
        assert_eq!(ClientIp::from_parts(&parts_with(None)).0, ClientIp::UNKNOWN);
    }
}
