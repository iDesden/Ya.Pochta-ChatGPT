import json
import unittest
import httpx
from keycloak_scopes import provision_write_scopes


class ScopeTests(unittest.TestCase):
    def setUp(self):
        self.scopes = []
        self.default = []
        self.optional = []
        self.writes = []
        def handler(request):
            path = request.url.path
            method = request.method
            prefix = '/admin/realms/test'
            if not path.startswith(prefix): return httpx.Response(404)
            path = path[len(prefix):]
            if method == 'GET' and path == '/clients':
                return httpx.Response(200, json=[{'clientId':'chat-client', 'id':'client-123'}])
            if method == 'GET' and path == '/clients/client-123/default-client-scopes':
                return httpx.Response(200, json=self.default)
            if method == 'GET' and path == '/clients/client-123/optional-client-scopes':
                return httpx.Response(200, json=self.optional)
            if method == 'GET' and path == '/client-scopes':
                return httpx.Response(200, json=self.scopes)
            if method == 'POST' and path == '/client-scopes':
                obj = json.loads(request.content)
                obj['id'] = 'scope-' + str(len(self.scopes) + 1)
                self.scopes.append(obj); self.writes.append(('create', obj['name']))
                return httpx.Response(201)
            if method == 'PUT' and path.startswith('/clients/client-123/optional-client-scopes/'):
                scope_id = path.rsplit('/',1)[1]
                self.optional.append(next(x for x in self.scopes if x['id'] == scope_id))
                self.writes.append(('attach', scope_id))
                return httpx.Response(204)
            return httpx.Response(404)
        self.client = httpx.Client(base_url='http://keycloak.test', transport=httpx.MockTransport(handler))
        self.addCleanup(self.client.close)

    def configure(self):
        return provision_write_scopes(self.client, realm='test', client_id='chat-client')

    def test_scopes_are_optional_and_setup_is_idempotent(self):
        self.configure()
        self.assertEqual({x['name'] for x in self.optional}, {'mail:modify','mail:send'})
        self.assertEqual(self.default, [])
        self.assertEqual(len(self.writes), 4)
        self.configure()
        self.assertEqual(len(self.writes), 4)

    def test_refuses_existing_default_write_scope(self):
        self.default.append({'name':'mail:send'})
        with self.assertRaises(ValueError): self.configure()
        self.assertEqual(self.writes, [])

    def test_refuses_incompatible_existing_scope_without_changes(self):
        self.scopes.append({'name':'mail:modify', 'protocol':'saml', 'id':'scope-1'})
        with self.assertRaises(ValueError): self.configure()
        self.assertEqual(self.writes, [])


if __name__ == '__main__': unittest.main()
