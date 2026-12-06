import time
import unittest
import httpx
from auth import IntrospectionVerifier

RESOURCE = "https://mcp.example.test/mcp"
ISSUER = "https://identity.example.test"
BASE = {"active": True, "iss": ISSUER, "aud": RESOURCE, "sub": "owner", "scope": "mail:read", "exp": int(time.time()) + 600, "client_id": "chat-client"}

class OAuthTests(unittest.IsolatedAsyncioTestCase):
    def verifier(self, response):
        def handler(request):
            self.assertEqual(request.method, "POST")
            self.assertTrue(request.headers.get("authorization", "").startswith("Basic "))
            return httpx.Response(200, json=response)
        return IntrospectionVerifier(url="https://identity.example.test/introspect", client_id="resource", client_secret="secret", issuer=ISSUER, resource=RESOURCE, subject="owner", transport=httpx.MockTransport(handler))

    async def test_valid(self):
        result = await self.verifier(BASE).verify_token("token")
        self.assertEqual(result.subject, "owner")
        self.assertEqual(result.resource, RESOURCE)

    async def test_rejects_bad_claims(self):
        for patch in ({"active": False}, {"iss": "https://wrong.test"}, {"aud": "https://wrong.test"}, {"sub": "other"}, {"scope": "mail:write"}, {"exp": 1}, {"exp": True}, {"nbf": int(time.time()) + 600}, {"nbf": True}, {"client_id": ""}):
            with self.subTest(patch=patch):
                self.assertIsNone(await self.verifier(BASE | patch).verify_token("token"))

    def test_https_required(self):
        with self.assertRaises(ValueError):
            IntrospectionVerifier(url="http://identity.example.test", client_id="c", client_secret="s", issuer=ISSUER, resource=RESOURCE, subject="owner")

if __name__ == "__main__": unittest.main()
