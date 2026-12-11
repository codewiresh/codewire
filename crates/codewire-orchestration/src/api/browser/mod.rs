//! Managed sandbox browser HTTP/WebSocket gateway and connect-ticket minting
//! (`docs/dev/SANDBOX-BROWSER.md`, #7566).

pub(crate) mod cdp_stream;
pub(crate) mod token;

pub(crate) use cdp_stream::browser_cdp_websocket;
pub(crate) use token::mint_browser_connect_url_for_environment;
