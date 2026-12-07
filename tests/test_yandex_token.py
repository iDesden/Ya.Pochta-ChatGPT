import base64
import hashlib
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import parse_qs, urlparse
import httpx
from yandex_token import new_authorization, validate_callback, exchange_code, initialize_store, get_access_token, REFRESH_INTERVAL_SECONDS

class YandexOAuthTests(unittest.TestCase):
    def test_pkce_state_and_url(self):
        url,state,verifier = new_authorization('test-client','https://example.test/callback')
        params=parse_qs(urlparse(url).query)
        challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
        self.assertEqual(params['code_challenge'], [challenge])
        self.assertEqual(params['code_challenge_method'], ['S256'])
        self.assertEqual(params['state'], [state])
        self.assertEqual(validate_callback(state,state,'code'),'code')
        with self.assertRaises(ValueError): validate_callback(state,'wrong','code')

    def test_exchange_uses_pkce_and_does_not_echo_provider_errors(self):
        def handler(req):
            self.assertEqual(req.url.host,'oauth.yandex.ru')
            self.assertIn(b'code_verifier=verifier',req.content)
            self.assertIn(b'grant_type=authorization_code',req.content)
            return httpx.Response(200,json={'access_token':'a','refresh_token':'r','token_type':'bearer','expires_in':100})
        result=exchange_code('client','secret','code','verifier',transport=httpx.MockTransport(handler))
        self.assertEqual(result['access_token'],'a')
        def failed(req): return httpx.Response(400,text='secret-token-in-response')
        with self.assertRaises(ValueError) as err: exchange_code('client','secret','code','verifier',transport=httpx.MockTransport(failed))
        self.assertNotIn('secret-token-in-response',str(err.exception))

    def test_refresh_rotates_and_persists_both_tokens(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'account.sqlite'; secret=Path(d)/'secret'; secret.write_text('client-secret',encoding='utf-8')
            initialize_store(path,{'access_token':'old-access','refresh_token':'old-refresh','expires_at':10})
            def handler(req):
                self.assertIn(b'refresh_token=old-refresh',req.content)
                self.assertTrue(req.headers['authorization'].startswith('Basic '))
                return httpx.Response(200,json={'access_token':'new-access','refresh_token':'new-refresh','token_type':'bearer','expires_in':500})
            transport=httpx.MockTransport(handler)
            self.assertEqual(get_access_token(path,'client',secret,transport=transport,now=100),'new-access')
            self.assertEqual(get_access_token(path,'client',secret,transport=transport,now=101),'new-access')
            with self.assertRaises(FileExistsError): initialize_store(path,{'access_token':'x','refresh_token':'y','expires_at':1})
            def second(req):
                self.assertIn(b'refresh_token=new-refresh',req.content)
                return httpx.Response(200,json={'access_token':'next','refresh_token':'r3','token_type':'bearer','expires_in':500})
            self.assertEqual(get_access_token(path,'client',secret,transport=httpx.MockTransport(second),now=1000),'next')

    def test_concurrent_refresh_is_single_request(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'account.sqlite'; secret=Path(d)/'secret'; secret.write_text('s',encoding='utf-8')
            initialize_store(path,{'access_token':'expired','refresh_token':'refresh','expires_at':1})
            calls=[]; lock=threading.Lock()
            def handler(req):
                with lock: calls.append(1)
                time.sleep(.05)
                return httpx.Response(200,json={'access_token':'fresh','refresh_token':'rotated','token_type':'bearer','expires_in':500})
            transport=httpx.MockTransport(handler)
            with ThreadPoolExecutor(max_workers=5) as pool:
                results=list(pool.map(lambda _: get_access_token(path,'client',secret,transport=transport,now=100),range(5)))
            self.assertEqual(results,['fresh']*5)
            self.assertEqual(len(calls),1)

    def test_long_lived_token_refreshes_on_use_after_interval_once(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'account.sqlite'; secret=Path(d)/'secret'; secret.write_text('s',encoding='utf-8')
            initialize_store(path,{'access_token':'old','refresh_token':'refresh','expires_at':100+2*REFRESH_INTERVAL_SECONDS})
            calls=[]; lock=threading.Lock()
            def handler(req):
                with lock: calls.append(1)
                time.sleep(.05)
                return httpx.Response(200,json={'access_token':'new','refresh_token':'rotated','token_type':'bearer',
                                                 'expires_in':2*REFRESH_INTERVAL_SECONDS})
            transport=httpx.MockTransport(handler)
            self.assertEqual(get_access_token(path,'client',secret,transport=transport,now=100),'old')
            self.assertEqual(get_access_token(path,'client',secret,transport=transport,now=99),'old')
            self.assertEqual(get_access_token(path,'client',secret,transport=transport,now=99+REFRESH_INTERVAL_SECONDS),'old')
            with ThreadPoolExecutor(max_workers=5) as pool:
                results=list(pool.map(lambda _: get_access_token(path,'client',secret,transport=transport,
                                    now=100+REFRESH_INTERVAL_SECONDS),range(5)))
            self.assertEqual(results,['new']*5)
            self.assertEqual(len(calls),1)

    def test_failed_refresh_leaves_old_token(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'account.sqlite'; secret=Path(d)/'secret'; secret.write_text('s',encoding='utf-8')
            initialize_store(path,{'access_token':'old','refresh_token':'old-refresh','expires_at':1})
            with self.assertRaises(ValueError): get_access_token(path,'client',secret,transport=httpx.MockTransport(lambda req:httpx.Response(400)),now=100)
            def handler(req):
                self.assertIn(b'refresh_token=old-refresh',req.content)
                return httpx.Response(200,json={'access_token':'ok','refresh_token':'r','token_type':'bearer','expires_in':500})
            self.assertEqual(get_access_token(path,'client',secret,transport=httpx.MockTransport(handler),now=100),'ok')

if __name__ == '__main__': unittest.main()
