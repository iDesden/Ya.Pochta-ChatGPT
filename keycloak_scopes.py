"""Experimental Keycloak scope provisioning; not run automatically.

The caller supplies an authenticated administrative client. Existing scopes and
client configuration are never overwritten, and write permissions are attached
only as optional scopes. Review the identity provider and its policies before
using this against a non-test realm.
"""
import re

SCOPES = {
    'mail:modify': 'Modify or move mail after separate owner approval',
    'mail:send': 'Send mail after separate owner approval',
}


def provision_write_scopes(client, *, realm, client_id):
    if not isinstance(realm, str) or not re.fullmatch(r'[A-Za-z0-9._-]{1,128}', realm):
        raise ValueError('Invalid realm')
    if not isinstance(client_id, str) or not re.fullmatch(r'[A-Za-z0-9._-]{1,128}', client_id):
        raise ValueError('Invalid OAuth client ID')
    base = '/admin/realms/' + realm

    def request(method, path, **kwargs):
        result = client.request(method, base + path, **kwargs)
        if result.status_code not in (200, 201, 204):
            raise RuntimeError('Identity configuration failed (HTTP ' + str(result.status_code) + ')')
        return result.json() if result.content else None

    clients = request('GET', '/clients', params={'clientId': client_id})
    matched = [item for item in clients if item.get('clientId') == client_id]
    if len(matched) != 1 or not isinstance(matched[0].get('id'), str):
        raise ValueError('OAuth client is missing or ambiguous')
    internal_id = matched[0]['id']
    if not re.fullmatch(r'[A-Za-z0-9-]{1,128}', internal_id):
        raise ValueError('Invalid internal client ID')
    prefix = '/clients/' + internal_id
    default_scopes = request('GET', prefix + '/default-client-scopes')
    if any(item.get('name') in SCOPES for item in default_scopes):
        raise ValueError('Write scopes must not be default scopes')
    optional_scopes = request('GET', prefix + '/optional-client-scopes')
    attached = {item.get('name') for item in optional_scopes}
    available = request('GET', '/client-scopes')
    by_name = {item.get('name'): item for item in available}
    for name in SCOPES:
        if name in by_name:
            scope = by_name[name]
            if scope.get('protocol') != 'openid-connect' or scope.get('attributes', {}).get('include.in.token.scope') != 'true':
                raise ValueError('Existing scope has incompatible configuration')
    for name, description in SCOPES.items():
        if name not in by_name:
            request('POST', '/client-scopes', json={'name': name, 'protocol': 'openid-connect',
                    'description': description, 'attributes': {'include.in.token.scope': 'true', 'display.on.consent.screen': 'true'}})
    available = request('GET', '/client-scopes')
    by_name = {item.get('name'): item for item in available}
    for name in SCOPES:
        if name not in attached:
            scope_id = by_name.get(name, {}).get('id')
            if not isinstance(scope_id, str) or not re.fullmatch(r'[A-Za-z0-9-]{1,128}', scope_id):
                raise ValueError('New scope ID is invalid')
            request('PUT', prefix + '/optional-client-scopes/' + scope_id)
    return {'configured': sorted(SCOPES), 'default_write_scopes': False}
