"""Provision a fresh, private Keycloak realm; never print credentials.

Run only against a dedicated local instance. Existing realms and secret files
are never modified. If setup is interrupted, inspect the partial state before
retrying; never point this utility at a shared or production realm.
"""
import argparse
import os
import re
import secrets
import stat
from pathlib import Path
from urllib.parse import urlparse

import httpx
from keycloak_scopes import provision_write_scopes


def read_identity_env(path):
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077 or
                info.st_nlink != 1 or info.st_size > 16384):
            raise ValueError('Identity environment must be a root-only regular file')
        contents = stream.read(16385)
    if len(contents) > 16384:
        raise ValueError('Identity environment is too large')
    settings = {}
    for line in contents.decode('utf-8').splitlines():
        if '=' in line and not line.startswith('#'):
            key, value = line.split('=', 1)
            if key in settings:
                raise ValueError('Duplicate identity setting')
            settings[key] = value
    return settings


def provision(*, admin_url, public_url, admin_user, admin_password, secret_file,
              secret_group=None, write_scopes=False, transport=None):
    local = urlparse(admin_url)
    public = urlparse(public_url)
    if (local.scheme != 'http' or local.hostname != '127.0.0.1' or
            local.username or local.password or local.query or local.fragment or local.path.rstrip('/') != '/auth'):
        raise ValueError('Admin URL must be a loopback-only HTTP /auth endpoint')
    if (public.scheme != 'https' or not public.hostname or public.username or public.password or
            public.query or public.fragment or public.path not in ('', '/') or
            any(ord(c) < 33 or ord(c) > 126 for c in public_url)):
        raise ValueError('Public URL must be an HTTPS origin')
    if not admin_user or not admin_password or type(write_scopes) is not bool:
        raise ValueError('Missing identity settings')
    if secret_group is not None and (type(secret_group) is not int or secret_group < 1):
        raise ValueError('Invalid secret group')
    path = Path(secret_file)
    if not path.is_absolute() or path.exists() or path.is_symlink():
        raise ValueError('Secret file must be a new absolute path')
    info = path.parent.stat()
    if (path.parent.resolve() != path.parent or not stat.S_ISDIR(info.st_mode) or
            info.st_uid != os.geteuid() or info.st_mode & 0o027):
        raise ValueError('Secret directory is unsafe')
    resource_url = public_url.rstrip('/') + '/mcp'
    with httpx.Client(base_url=admin_url.rstrip('/'), timeout=15, follow_redirects=False,
                      trust_env=False, transport=transport) as client:
        response = client.post('/realms/master/protocol/openid-connect/token', data={
            'grant_type':'password', 'client_id':'admin-cli', 'username':admin_user, 'password':admin_password})
        if response.status_code != 200:
            raise ValueError('Cannot authenticate administrator')
        token = response.json().get('access_token')
        if not isinstance(token, str) or not token:
            raise ValueError('Invalid administrator token')
        client.headers['Authorization'] = 'Bearer ' + token
        response = client.get('/admin/realms/mail')
        if response.status_code != 404:
            raise ValueError('Realm already exists or could not be checked')
        secret = secrets.token_urlsafe(32)
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, 'O_NOFOLLOW', 0), 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            if secret_group is not None:
                os.fchown(stream.fileno(), -1, secret_group)
                os.fchmod(stream.fileno(), 0o640)
            stream.write(secret + '\n')
            stream.flush()
            os.fsync(stream.fileno())

        def request(method, route, **kwargs):
            result = client.request(method, route, **kwargs)
            if result.status_code not in (200, 201, 204):
                raise RuntimeError('Identity configuration failed; inspect partial state before retrying')
            return result.json() if result.content else None

        request('POST', '/admin/realms', json={'realm':'mail', 'enabled':True, 'registrationAllowed':False,
                'resetPasswordAllowed':False, 'loginWithEmailAllowed':False, 'sslRequired':'external',
                'bruteForceProtected':True, 'failureFactor':5, 'waitIncrementSeconds':60,
                'maxFailureWaitSeconds':900, 'accessTokenLifespan':300})
        base = '/admin/realms/mail'
        request('POST', base+'/client-scopes', json={'name':'mail:read', 'protocol':'openid-connect',
                'attributes':{'include.in.token.scope':'true', 'display.on.consent.screen':'true'},
                'description':'Read the connected mailbox'})
        request('POST', base+'/clients', json={'clientId':'mcp-resource', 'publicClient':False, 'secret':secret,
                'standardFlowEnabled':False, 'directAccessGrantsEnabled':False, 'serviceAccountsEnabled':False})
        request('POST', base+'/clients', json={'clientId':'chatgpt-mail', 'publicClient':True,
                'standardFlowEnabled':True, 'directAccessGrantsEnabled':False, 'implicitFlowEnabled':False,
                'consentRequired':True, 'redirectUris':['https://chatgpt.com/connector_platform_oauth_redirect'],
                'attributes':{'pkce.code.challenge.method':'S256'}, 'protocolMappers':[
                    {'name':'mcp-audience', 'protocol':'openid-connect', 'protocolMapper':'oidc-audience-mapper',
                     'config':{'included.custom.audience':resource_url, 'access.token.claim':'true', 'id.token.claim':'false'}},
                    {'name':'resource-client', 'protocol':'openid-connect', 'protocolMapper':'oidc-audience-mapper',
                     'config':{'included.client.audience':'mcp-resource', 'access.token.claim':'true', 'id.token.claim':'false'}}]})
        scopes = request('GET', base+'/client-scopes')
        clients = request('GET', base+'/clients', params={'clientId':'chatgpt-mail'})
        matches = [x for x in clients if x.get('clientId') == 'chatgpt-mail']
        reads = [x for x in scopes if x.get('name') == 'mail:read']
        if len(matches) != 1 or len(reads) != 1 or not all(re.fullmatch(r'[A-Za-z0-9-]+', x.get('id', '')) for x in (matches[0], reads[0])):
            raise ValueError('Created client or scope is ambiguous')
        request('PUT', base+'/clients/'+matches[0]['id']+'/default-client-scopes/'+reads[0]['id'])
        if write_scopes:
            provision_write_scopes(client, realm='mail', client_id='chatgpt-mail')
    return {'configured':True, 'write_scopes_optional':write_scopes}


def main():
    parser = argparse.ArgumentParser(description='Provision a new dedicated local Keycloak realm')
    parser.add_argument('--admin-url', default='http://127.0.0.1:18080/auth')
    parser.add_argument('--public-url', required=True)
    parser.add_argument('--identity-env', required=True)
    parser.add_argument('--secret-file', required=True)
    parser.add_argument('--secret-group', type=int, default=10001)
    parser.add_argument('--write-scopes', action='store_true')
    args = parser.parse_args()
    try:
        settings = read_identity_env(args.identity_env)
        provision(admin_url=args.admin_url, public_url=args.public_url,
                  admin_user=settings.get('KC_BOOTSTRAP_ADMIN_USERNAME'), admin_password=settings.get('KC_BOOTSTRAP_ADMIN_PASSWORD'),
                  secret_file=args.secret_file, secret_group=args.secret_group, write_scopes=args.write_scopes)
        print('Identity realm configured. Continue with owner enrollment and separate verification.')
    except (ValueError, RuntimeError, OSError, UnicodeError, httpx.HTTPError):
        raise SystemExit('Identity setup failed; inspect any partial realm and secret file before retrying.') from None


if __name__ == '__main__':
    main()
