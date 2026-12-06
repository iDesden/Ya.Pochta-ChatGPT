"""Owner enrollment through a private local terminal. Never pass passwords in chat."""
import argparse
import getpass
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlparse
import httpx

INTERNAL='http://127.0.0.1:18080'


def _read_env(path):
    result={}
    for line in Path(path).read_text(encoding='utf-8').splitlines():
        if '=' in line:
            key,value=line.split('=',1)
            result[key]=value
    return result


def enroll_owner(*, username, email, password, identity_env, output_env, public_url, transport=None):
    if not re.fullmatch(r'[A-Za-z0-9._-]{3,64}', username): raise ValueError('Invalid username')
    if not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', email): raise ValueError('Invalid email')
    if len(password)<12 or len(password)>128 or any(ord(c)<32 or ord(c)==127 for c in password): raise ValueError('Invalid password')
    if any(ord(c) < 33 or ord(c) > 126 for c in public_url): raise ValueError('Invalid public URL')
    base=urlparse(public_url)
    if base.scheme!='https' or not base.hostname or base.username or base.password or base.query or base.fragment or base.path not in ('','/'):
        raise ValueError('Invalid public URL')
    public_url=public_url.rstrip('/')
    target=Path(output_env)
    if target.exists() or target.is_symlink(): raise ValueError('Output configuration already exists')
    settings=_read_env(identity_env)
    user=settings.get('KC_BOOTSTRAP_ADMIN_USERNAME'); secret=settings.get('KC_BOOTSTRAP_ADMIN_PASSWORD')
    if not user or not secret: raise ValueError('Identity administration is not configured')
    uid=None
    output_created=False
    with httpx.Client(base_url=INTERNAL, timeout=15, follow_redirects=False, trust_env=False, transport=transport) as client:
        response=client.post('/auth/realms/master/protocol/openid-connect/token', data={'grant_type':'password','client_id':'admin-cli','username':user,'password':secret})
        if response.status_code!=200: raise ValueError('Cannot authenticate administrator')
        access=response.json().get('access_token')
        if not isinstance(access,str) or not access: raise ValueError('Invalid administrator token')
        headers={'Authorization':'Bearer '+access}
        try:
            response=client.post('/auth/admin/realms/mail/users',headers=headers,json={'username':username,'email':email,'enabled':True,'emailVerified':False,'firstName':'Mail','lastName':'Owner','credentials':[{'type':'password','value':password,'temporary':False}]})
            if response.status_code!=201: raise ValueError('Could not create owner')
            uid=response.headers.get('location','').rstrip('/').split('/')[-1]
            if not re.fullmatch(r'[a-fA-F0-9-]{36}', uid): raise ValueError('Invalid owner identifier')
            values={'MCP_RESOURCE_URL':public_url+'/mcp','OAUTH_ISSUER':public_url+'/auth/realms/mail',
                    'OAUTH_INTROSPECTION_URL':public_url+'/auth/realms/mail/protocol/openid-connect/token/introspect',
                    'OAUTH_INTROSPECTION_CLIENT_ID':'mcp-resource','OAUTH_ALLOWED_SUBJECT':uid,
                    'MAIL_MCP_DATA_DIR':'/var/lib/yandex-mail-mcp','MAIL_MCP_SECRETS_DIR':'/etc/yandex-mail-mcp'}
            fd=os.open(target, os.O_CREAT|os.O_EXCL|os.O_WRONLY|getattr(os,'O_NOFOLLOW',0), 0o600)
            output_created=True
            with os.fdopen(fd,'w',encoding='utf-8') as stream:
                for key,value in values.items(): stream.write(key+'='+value+'\n')
                stream.flush(); os.fsync(stream.fileno())
        except Exception:
            if output_created:
                target.unlink(missing_ok=True)
            if uid:
                response=client.delete('/auth/admin/realms/mail/users/'+uid,headers=headers)
                if response.status_code!=204: raise RuntimeError('Owner setup failed and cleanup requires an administrator') from None
            raise
    return uid


def main():
    parser=argparse.ArgumentParser(description='Создание владельца плагина в защищённом терминале')
    parser.add_argument('--identity-env',required=True)
    parser.add_argument('--output-env',required=True)
    parser.add_argument('--public-url',required=True)
    args=parser.parse_args()
    if not sys.stdin.isatty() or not sys.stdout.isatty(): raise SystemExit('Запустите команду в собственном интерактивном терминале, не в чате.')
    try:
        username=input('Имя пользователя для входа в плагин: ').strip()
        email=input('Контактный адрес электронной почты: ').strip()
        password=getpass.getpass('Новый пароль для входа в плагин (от 12 символов): ')
        repeated=getpass.getpass('Повторите пароль: ')
        if password!=repeated: raise ValueError('Passwords do not match')
        enroll_owner(username=username,email=email,password=password,identity_env=args.identity_env,output_env=args.output_env,public_url=args.public_url)
        print('Владелец создан. Пароль остаётся только у вас; не отправляйте его в чат.')
    except (ValueError,RuntimeError,OSError,httpx.HTTPError):
        raise SystemExit('Настройка не завершена. Проверьте данные и состояние сервиса; пароль в чат не отправляйте.') from None

if __name__ == '__main__': main()
