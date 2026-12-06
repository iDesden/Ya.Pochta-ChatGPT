import base64
import hashlib
import re
import secrets
import ssl
from html import unescape
from urllib.parse import parse_qs, urljoin, urlparse
import httpx

base = 'https://localhost:19443'
realm = '/auth/realms/mail'
resource = base + '/mcp'
redirect = 'https://chatgpt.com/connector_platform_oauth_redirect'
verifier = secrets.token_urlsafe(48)
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
state = secrets.token_urlsafe(24)
tls = ssl.create_default_context(cafile='/certs/cert.pem')
with httpx.Client(base_url=base, timeout=15, verify=tls, trust_env=False, follow_redirects=False) as client:
    response = client.get(realm+'/protocol/openid-connect/auth', params={
        'response_type':'code', 'client_id':'chatgpt-mail', 'redirect_uri':redirect,
        'scope':'openid mail:read', 'state':state, 'code_challenge':challenge,
        'code_challenge_method':'S256', 'resource':resource})
    if response.status_code != 200: raise AssertionError('Cannot open login')
    match = re.search(r'<form[^>]+action="([^"]+)"', response.text)
    if not match: raise AssertionError('Login form missing')
    form = urljoin(base, unescape(match.group(1)))
    if not form.startswith(base+realm+'/'): raise AssertionError('Unexpected login URL')
    response = client.post(form, data={'username':'testowner','password':'synthetic-password','credentialId':''})
    for _ in range(10):
        if response.status_code in (302, 303):
            target = urljoin(base, response.headers['location'])
            if target.startswith(redirect+'?'): break
            if not target.startswith(base+realm+'/'): raise AssertionError('Unexpected redirect')
            response = client.get(target)
        elif response.status_code == 200:
            match = re.search(r'<form[^>]+action="([^"]+)"', response.text)
            if not match: raise AssertionError('Consent form missing')
            form = urljoin(base, unescape(match.group(1)))
            if not form.startswith(base+realm+'/'): raise AssertionError('Unexpected consent URL')
            response = client.post(form, data={'accept':'Yes'})
        else: raise AssertionError('Login or consent failed: HTTP '+str(response.status_code))
    else: raise AssertionError('Too many redirects')
    query = parse_qs(urlparse(response.headers['location']).query)
    if query.get('state') != [state] or len(query.get('code', [])) != 1:
        raise AssertionError('Invalid OAuth callback')
    token = client.post(realm+'/protocol/openid-connect/token', data={
        'grant_type':'authorization_code', 'client_id':'chatgpt-mail', 'code':query['code'][0],
        'redirect_uri':redirect, 'code_verifier':verifier, 'resource':resource})
    if token.status_code != 200: raise AssertionError('Token exchange failed: HTTP '+str(token.status_code))
    headers = {'Accept':'application/json, text/event-stream','Authorization':'Bearer '+token.json()['access_token']}
    req = {'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'list_accounts','arguments':{}}}
    result = client.post('/mcp', json=req, headers=headers)
    if result.status_code != 200 or result.json().get('result',{}).get('isError'):
        raise AssertionError('Authorized MCP call failed: HTTP '+str(result.status_code))
    if 'test' not in str(result.json()['result']): raise AssertionError('Expected test account missing')
    print('Fresh isolated deployment: OAuth PKCE, consent, introspection and authenticated MCP OK')
