# Logto and Stalwart setup

## Prerequisites

- A public HTTPS hostname for this service.
- Stalwart CardDAV configured to accept JWT bearers from the same issuer.
- A Logto API resource whose indicator equals the MCP server origin.
- A public PKCE client in Logto containing `<origin>/oauth/callback`.
- An MCP client supporting streamable HTTP and OAuth 2.1.

This release is **Logto-compatible**, not arbitrary-OIDC compatible. The
authorization-server base must expose `/auth`, `/token`, `/jwks`, and `/me` in
Logto's layout. Supporting unrelated providers requires standards-based OIDC
discovery that is not implemented yet.

## Steps

1. Create a Logto API resource with an indicator exactly equal to
   `CARDDAV_MCP_RESOURCE_URL`.
2. Create or reuse a public SPA/PKCE client and add
   `<CARDDAV_MCP_RESOURCE_URL>/oauth/callback` to its redirects.
3. Put that client ID in `CARDDAV_MCP_DCR_CLIENT_ID`.
4. Configure Stalwart's OIDC directory to trust the same issuer and accept the
   resource audience.
5. Put only the MCP clients' exact callback URIs in
   `CARDDAV_MCP_OAUTH_REDIRECT_URIS`; never add wildcards.

The service returns its static Logto client through a constrained DCR shim.
It proxies authorization and token requests on its own origin because remote
MCP clients require same-origin OAuth metadata. It does not mint tokens.
