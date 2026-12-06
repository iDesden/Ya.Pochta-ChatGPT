import tempfile
import unittest
from pathlib import Path
import httpx
from setup_owner import enroll_owner

UID='01234567-89ab-cdef-0123-456789abcdef'
class OwnerSetupTests(unittest.TestCase):
    def test_owner_created_without_storing_password(self):
        with tempfile.TemporaryDirectory() as d:
            admin=Path(d)/'admin.env'; admin.write_text('KC_BOOTSTRAP_ADMIN_USERNAME=admin\nKC_BOOTSTRAP_ADMIN_PASSWORD=ADMIN_SECRET\n')
            target=Path(d)/'server.env'; calls=[]
            def handler(request):
                calls.append((request.method,request.url.path))
                if request.url.path.endswith('/token'):
                    return httpx.Response(200,json={'access_token':'ADMIN_TOKEN'})
                if request.method=='POST' and request.url.path.endswith('/users'):
                    self.assertIn(b'OWNER_PASSWORD',request.content)
                    return httpx.Response(201,headers={'Location':'https://example.test/auth/admin/realms/mail/users/'+UID})
                return httpx.Response(500)
            result=enroll_owner(username='owner',email='owner@example.test',password='OWNER_PASSWORD',identity_env=admin,output_env=target,public_url='https://mcp.example.test',transport=httpx.MockTransport(handler))
            self.assertEqual(result,UID)
            data=target.read_text()
            self.assertIn('OAUTH_ALLOWED_SUBJECT='+UID,data)
            for private in ('OWNER_PASSWORD','ADMIN_SECRET','ADMIN_TOKEN','owner@example.test'): self.assertNotIn(private,data)
            self.assertEqual(calls,[('POST','/auth/realms/master/protocol/openid-connect/token'),('POST','/auth/admin/realms/mail/users')])

    def test_cleans_up_user_if_configuration_creation_fails(self):
        with tempfile.TemporaryDirectory() as d:
            admin=Path(d)/'admin'; admin.write_text('KC_BOOTSTRAP_ADMIN_USERNAME=admin\nKC_BOOTSTRAP_ADMIN_PASSWORD=secret\n')
            calls=[]
            def handler(req):
                calls.append(req.method)
                if req.url.path.endswith('/token'): return httpx.Response(200,json={'access_token':'token'})
                if req.method=='POST': return httpx.Response(201,headers={'Location':'https://example.test/users/'+UID})
                return httpx.Response(204)
            with self.assertRaises(OSError):
                enroll_owner(username='owner',email='owner@example.test',password='long-password',identity_env=admin,output_env=Path(d)/'missing'/'server.env',public_url='https://mcp.example.test',transport=httpx.MockTransport(handler))
            self.assertEqual(calls,['POST','POST','DELETE'])

    def test_rejects_bad_url_before_network(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):
                enroll_owner(username='owner',email='owner@example.test',password='long-password',identity_env='missing',output_env=Path(d)/'new',public_url='https://example.test\nBAD=x')

if __name__ == '__main__': unittest.main()
