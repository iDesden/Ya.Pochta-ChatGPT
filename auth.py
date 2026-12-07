"""OAuth introspection for one explicitly authorised owner.

The OAuth authorization server is a separate trusted service. Fail closed.
"""
import time
from urllib.parse import urlparse
import httpx
from mcp.server.auth.provider import AccessToken
from audit import audit_authentication

class IntrospectionVerifier:
    def __init__(self, *, url, client_id, client_secret, issuer, resource, subject, scope="mail:read", transport=None):
        for name, value in (("introspection URL", url), ("issuer", issuer), ("resource", resource)):
            parsed = urlparse(value)
            if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
                raise ValueError(f"{name} must be an HTTPS URL")
        if not all((client_id, client_secret, subject, scope)):
            raise ValueError("Missing authorization settings")
        self.url, self.client_id, self.client_secret = url, client_id, client_secret
        self.issuer, self.resource, self.subject, self.scope = issuer, resource, subject, scope
        self.transport = transport

    @audit_authentication
    async def verify_token(self, token: str) -> AccessToken | None:
        if not token or len(token) > 16384:
            return None
        try:
            async with httpx.AsyncClient(timeout=5.0, follow_redirects=False, transport=self.transport) as client:
                response = await client.post(self.url, data={"token": token, "token_type_hint": "access_token"},
                                             auth=(self.client_id, self.client_secret), headers={"Accept": "application/json"})
            if response.status_code != 200:
                return None
            data = response.json()
            if not isinstance(data, dict) or data.get("active") is not True:
                return None
            aud = data.get("aud")
            audiences = [aud] if isinstance(aud, str) else aud if isinstance(aud, list) else []
            scope = data.get("scope")
            scopes = scope.split() if isinstance(scope, str) else []
            expiry = data.get("exp")
            not_before = data.get("nbf")
            if (data.get("iss") != self.issuer or self.resource not in audiences or
                data.get("sub") != self.subject or self.scope not in scopes or
                type(expiry) is not int or expiry <= int(time.time()) or
                (not_before is not None and (type(not_before) is not int or not_before > int(time.time())))):
                return None
            client_id = data.get("client_id")
            if not isinstance(client_id, str) or not client_id:
                return None
            return AccessToken(token=token, client_id=client_id, scopes=scopes, expires_at=expiry,
                               resource=self.resource, subject=self.subject)
        except (httpx.HTTPError, ValueError, TypeError):
            return None
