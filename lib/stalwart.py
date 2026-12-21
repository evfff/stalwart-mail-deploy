#!/usr/bin/env python3
"""Stalwart v1 management for 01-install.sh and 03-finish.sh.

  init DOMAIN STATE       Initialize Compose + accounts/proxy; write private
                          credentials.json and the unmodified stalwart.zone.
  tls DOMAIN STATE        Register the fixed PEM files, select them, reload TLS.
  reload-tls DOMAIN STATE Only reload TLS after the hook has copied the PEMs.

Run as root with a private STATE directory. The caller serializes stages/hooks
and provides the local Compose project and a 0600 /opt/stalwart/.env. No JMAP
request/response is printed, nor are any credentials put in command arguments.
"""

import argparse
import base64
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time


PROJECT = Path('/opt/stalwart')
DOCKER = ['docker', '--context', 'default']
CONTAINER = 'stalwart'
CAPABILITIES = ['urn:ietf:params:jmap:core', 'urn:stalwart:jmap']
PASSWORD_RE = re.compile(r'[A-Za-z0-9_-]+\Z')
LABEL_RE = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z')
MAX_RESPONSE = 8 * 1024 * 1024
CERTIFICATE = {
    'certificate': {'@type': 'File', 'filePath': '/etc/stalwart/certs/fullchain.pem'},
    'privateKey': {'@type': 'File', 'filePath': '/etc/stalwart/certs/privkey.pem'},
}


class DeployError(Exception):
    """Message is safe to display; never include untrusted response contents."""


class TransportError(DeployError):
    pass


def valid_domain(value):
    labels = value.lower().split('.')
    if len(value) > 248 or len(labels) < 2 or not all(LABEL_RE.fullmatch(x) for x in labels):
        raise argparse.ArgumentTypeError('DOMAIN must be a valid ASCII DNS name')
    return value.lower()


def private_read(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        raise
    except OSError:
        raise DeployError(f'cannot open private {path.name}') from None
    with os.fdopen(fd, 'r', encoding='utf-8') as f:
        s = os.fstat(f.fileno())
        if (not stat.S_ISREG(s.st_mode) or stat.S_IMODE(s.st_mode) != 0o600
                or s.st_uid != os.geteuid() or s.st_nlink != 1):
            raise DeployError(f'{path.name} must be a private, owned 0600 regular file')
        try:
            text = f.read(8193)
        except UnicodeError:
            raise DeployError(f'invalid private {path.name}') from None
        if len(text) > 8192:
            raise DeployError(f'invalid private {path.name}')
        return text


def recovery_password():
    try:
        text = private_read(PROJECT / '.env')
    except FileNotFoundError:
        raise DeployError('missing /opt/stalwart/.env') from None
    values = re.findall(r'^STALWART_RECOVERY_ADMIN=admin:([^\n]*)$', text, re.M)
    if len(values) != 1 or not PASSWORD_RE.fullmatch(values[0]):
        raise DeployError('expected STALWART_RECOVERY_ADMIN=admin:<urlsafe> in .env')
    return values[0]


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_write(path, content):
    fd, tmp = tempfile.mkstemp(prefix=f'.{path.name}.', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(content.encode('utf-8'))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        fsync_dir(path.parent)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def state_dir(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    s = path.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid != os.geteuid() or s.st_mode & 0o077:
        raise DeployError('STATE must be a private directory owned by the caller')


def credentials(state):
    path = state / 'credentials.json'
    names = ('mail_admin_password', 'postmaster_password')
    try:
        data = json.loads(private_read(path))
    except FileNotFoundError:
        data = {name: new_password() for name in names}
        atomic_write(path, json.dumps(data) + '\n')
        return data
    except ValueError:
        raise DeployError('invalid credentials.json') from None
    if not isinstance(data, dict) or not all(isinstance(data.get(name), str) and
                                            PASSWORD_RE.fullmatch(data[name]) for name in names):
        raise DeployError('credentials.json is invalid')
    return data


def new_password():
    """Avoid a leading '-' or '_' in generated credentials."""
    while True:
        value = secrets.token_urlsafe(32)
        if value[0].isalnum():
            return value


def docker_cmd(args, *, step, timeout=15):
    env = os.environ.copy()
    for key in ('DOCKER_HOST', 'DOCKER_CONTEXT', 'STALWART_RECOVERY_ADMIN', 'STALWART_RECOVERY_MODE'):
        env.pop(key, None)
    try:
        result = subprocess.run(DOCKER + args, env=env, capture_output=True, timeout=timeout,
                                check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise DeployError(f'Docker {step} could not be executed') from None
    if result.returncode:
        raise DeployError(f'Docker {step} failed (exit {result.returncode})')
    return result.stdout


def compose_up(recreate=False):
    args = ['compose', '--project-name', 'stalwart', '--project-directory', str(PROJECT),
            '--env-file', str(PROJECT / '.env'), '-f', str(PROJECT / 'docker-compose.yml'),
            'up', '-d', '--pull', 'never']
    if recreate:
        args.append('--force-recreate')
    docker_cmd(args, step='compose up', timeout=120)


def inspect_container(template):
    return docker_cmd(['inspect', '--type', 'container', '-f', template, CONTAINER],
                      step='inspect stalwart').strip()


def gateway():
    try:
        networks = json.loads(inspect_container('{{json .NetworkSettings.Networks}}'))
        addresses = {str(ipaddress.IPv4Address(net['Gateway']))
                     for net in networks.values() if net.get('Gateway')}
    except (ValueError, KeyError, AttributeError, TypeError):
        raise DeployError('invalid Docker network information for stalwart') from None
    if len(addresses) != 1:
        raise DeployError('expected exactly one Docker IPv4 gateway for stalwart')
    return addresses.pop()


def loopback_request(auth, body):
    """HTTP without proxies, redirects, response dumps or credential-bearing argv."""
    conn = http.client.HTTPConnection('127.0.0.1', 8080, timeout=30)
    try:
        conn.request('POST', '/jmap/', body=body,
                     headers={'Authorization': 'Basic ' + auth, 'Content-Type': 'application/json'})
        response = conn.getresponse()
        if response.status != 200:
            raise TransportError(f'local JMAP returned HTTP {response.status}')
        raw = response.read(MAX_RESPONSE + 1)
        if len(raw) > MAX_RESPONSE:
            raise TransportError('local JMAP response exceeds size limit')
        return raw
    except (OSError, http.client.HTTPException):
        raise TransportError('local JMAP listener unavailable') from None
    finally:
        conn.close()


def nsenter_child():
    # The helper runs the same code in only the network namespace. The pipe is
    # private to the parent; stderr in both processes contains no request body.
    try:
        auth = sys.stdin.buffer.readline().decode('ascii').rstrip('\n')
        sys.stdout.buffer.write(loopback_request(auth, sys.stdin.buffer.read()))
        return 0
    except (DeployError, OSError, UnicodeError, ValueError):
        return 1


def one_response(raw, method, params):
    try:
        (name, result, tag), = json.loads(raw)['methodResponses']
    except (ValueError, KeyError, TypeError):
        raise DeployError(f'malformed {method} response') from None
    if tag != 'call' or not isinstance(result, dict):
        raise DeployError(f'malformed {method} response')
    if name != method:
        raise DeployError(f'{method} was rejected')
    for key in ('notCreated', 'notUpdated', 'notDestroyed'):
        if result.get(key):
            raise DeployError(f'{method} failed ({key})')
    for operation, outcome in (('create', 'created'), ('update', 'updated')):
        if operation in params:
            applied = result.get(outcome)
            if not isinstance(applied, dict) or not params[operation].keys() <= applied.keys():
                raise DeployError(f'{method} did not confirm {operation}')
    return result


class Jmap:
    def __init__(self, password):
        self.auth = base64.b64encode(('admin:' + password).encode('ascii')).decode('ascii')
        self.nsenter = shutil.which('nsenter')
        self.pid = None

    def restart(self):
        self.pid = None

    def request(self, method, params):
        body = json.dumps({'using': CAPABILITIES, 'methodCalls': [[method, params, 'call']]})
        if self.nsenter:
            if not self.pid:
                try:
                    pid = inspect_container('{{.State.Pid}}')
                except DeployError:
                    raise TransportError('cannot find stalwart container PID') from None
                if not pid.isdigit() or int(pid) < 2:
                    raise TransportError('stalwart container is not running')
                self.pid = pid.decode('ascii')
            command = [self.nsenter, '-t', self.pid, '-n', '--', sys.executable, '-I',
                       str(Path(__file__).resolve()), '--local-network-helper']
            try:
                result = subprocess.run(command, input=(self.auth + '\n' + body).encode('ascii'),
                                        capture_output=True, timeout=35, check=False)
            except (OSError, subprocess.TimeoutExpired):
                raise TransportError('cannot execute local JMAP namespace request') from None
            if result.returncode:
                self.restart()
                raise TransportError('local JMAP namespace request failed')
            raw = result.stdout
        else:
            raw = loopback_request(self.auth, body.encode('ascii'))
        return one_response(raw, method, params)

    def get(self, obj, ids=None, properties=None):
        params = {'ids': ids}
        if properties is not None:
            params['properties'] = properties
        items = self.request(f'x:{obj}/get', params).get('list')
        if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
            raise DeployError(f'x:{obj}/get returned no object list')
        return items

    def update(self, obj, item_id, patch):
        return self.request(f'x:{obj}/set', {'update': {item_id: patch}})

    def create(self, obj, record):
        result = self.request(f'x:{obj}/set', {'create': {'record': record}})['created']['record']
        return object_id(result)

    def action(self, action):
        self.create('Action', {'@type': action})


def object_id(obj):
    item_id = obj.get('id') if isinstance(obj, dict) else None
    if not isinstance(item_id, str) or not item_id:
        raise DeployError('Stalwart returned no object ID')
    return item_id


def unique(records, predicate, label):
    found = [r for r in records if predicate(r)]
    if len(found) > 1:
        raise DeployError(f'multiple matching Stalwart {label} objects')
    return found[0] if found else None


def singleton(api, obj, properties=None):
    records = api.get(obj, ['singleton'], properties)
    if len(records) != 1:
        raise DeployError(f'missing Stalwart {obj} singleton')
    return records[0]


def await_result(check, description, timeout=90):
    deadline = time.monotonic() + timeout
    while True:
        try:
            result = check()
            if result is not None:
                return result
        except TransportError:
            pass
        if time.monotonic() >= deadline:
            raise DeployError(f'timed out waiting for {description}')
        time.sleep(1)


def verify_installation(api, domain):
    records = api.get('Domain', properties=['name'])
    config = singleton(api, 'SystemSettings', ['defaultHostname', 'defaultDomainId'])
    record = unique(records, lambda item: item.get('name') == domain, 'domain')
    if not record or config.get('defaultHostname') != f'mail.{domain}' or (
            config.get('defaultDomainId') != object_id(record)):
        raise DeployError('requested DOMAIN does not match the Stalwart installation')
    return object_id(record)


def initialize_registry(api, domain, state):
    pending = state / '.stalwart-bootstrap-pending'
    try:
        needs_recreate = private_read(pending) == domain + '\n'
        if not needs_recreate:
            raise DeployError('bootstrap checkpoint does not match DOMAIN')
    except FileNotFoundError:
        needs_recreate = False
    compose_up(recreate=needs_recreate)
    api.restart()
    bootstrap = await_result(lambda: api.get('Bootstrap', ['singleton']), 'Stalwart startup')
    if bootstrap:
        if len(bootstrap) != 1 or bootstrap[0].get('defaultHostname') != f'mail.{domain}':
            raise DeployError('bootstrap hostname does not match mail.DOMAIN')
        # Stalwart guesses the base domain from the public suffix, which can
        # differ from an intentionally delegated subdomain supplied by Bash.
        atomic_write(pending, domain + '\n')
        api.update('Bootstrap', 'singleton', {'defaultDomain': domain, 'requestTlsCertificate': False})
        compose_up(recreate=True)
        api.restart()
    domain_id = await_result(lambda: verify_installation(api, domain), 'initialized Stalwart registry')
    if pending.exists():
        pending.unlink()
        fsync_dir(state)
    return domain_id


def password_patch(password, account):
    current = account.get('credentials') or {}
    if not isinstance(current, dict):
        raise DeployError('invalid Stalwart credential list')
    matches = [key for key, val in current.items() if isinstance(val, dict) and val.get('@type') == 'Password']
    if not current:
        return {'credentials': {'0': {'@type': 'Password', 'secret': password}}}
    if len(matches) != 1 or not matches[0].isascii() or not matches[0].isdigit():
        raise DeployError('cannot unambiguously locate account password credential')
    return {f'credentials/{matches[0]}/secret': password}


def abuse_patch(account, domain_id):
    aliases = account.get('aliases') or {}
    if not isinstance(aliases, dict) or not all(key.isascii() and key.isdigit() and isinstance(item, dict)
                                                for key, item in aliases.items()):
        raise DeployError('invalid Stalwart postmaster alias list')
    matching = [key for key, item in aliases.items() if item.get('name') == 'abuse' and
                item.get('domainId') == domain_id]
    if len(matching) > 1:
        raise DeployError('duplicate abuse aliases on postmaster')
    if matching:
        key = matching[0]
        if aliases[key].get('enable') is False:
            return {f'aliases/{key}/enable': True}
        return {}
    index = max((int(key) for key in aliases), default=-1) + 1
    return {f'aliases/{index}': {'name': 'abuse', 'domainId': domain_id, 'enable': True}}


def checkpoint_matches(path, item_id):
    try:
        return private_read(path) == item_id + '\n'
    except FileNotFoundError:
        return False


def configure_accounts(api, domain_id, state, passwords):
    # Only query metadata needed to reconcile. Credential secret fields are
    # returned redacted by usual server settings, and are never printed either way.
    items = api.get('Account', properties=['@type', 'name', 'domainId', 'roles', 'credentials', 'aliases'])
    for name, role, password in (('admin', 'Admin', passwords['mail_admin_password']),
                                 ('postmaster', 'User', passwords['postmaster_password'])):
        checkpoint = state / f'.stalwart-{name}-password'
        item = unique(items, lambda r: r.get('name') == name and r.get('domainId') == domain_id, name)
        if item:
            item_id = object_id(item)
            if item.get('@type') != 'User':
                raise DeployError(f'Stalwart {name} is not a user account')
            patch = abuse_patch(item, domain_id) if name == 'postmaster' else {}
            checked = checkpoint_matches(checkpoint, item_id)
            if not checked:
                patch.update(password_patch(password, item))
            if name == 'admin' and item.get('roles') != {'@type': role}:
                patch['roles'] = {'@type': role}
            if patch:
                api.update('Account', item_id, patch)
            if not checked:
                atomic_write(checkpoint, item_id + '\n')
        elif name == 'admin':
            raise DeployError('initial Stalwart admin account not found')
        else:
            item_id = api.create('Account', {
                '@type': 'User', 'name': name, 'domainId': domain_id,
                'description': 'Postmaster', 'roles': {'@type': role},
                'credentials': {'0': {'@type': 'Password', 'secret': password}},
                'aliases': {'0': {'name': 'abuse', 'domainId': domain_id, 'enable': True}},
            })
            atomic_write(checkpoint, item_id + '\n')


def configure_proxy(api, address):
    for obj, wanted in (('Http', {'clientIpSource': 'xForwardedFor', 'forwardedHops': 1}),
                        ('OidcProvider', {'clientMetadataDocuments': 'sameDomain'})):
        current = singleton(api, obj, list(wanted))
        patch = {key: value for key, value in wanted.items() if current.get(key) != value}
        if patch:
            api.update(obj, 'singleton', patch)
    reason = 'nginx reverse proxy (mail-deploy)'
    items = api.get('AllowedIp', properties=['address', 'reason'])
    if not any(record.get('address') in (address, address + '/32') for record in items):
        managed = unique(items, lambda record: record.get('reason') == reason, 'managed AllowedIp')
        if managed:
            api.update('AllowedIp', object_id(managed), {'address': address})
        else:
            api.create('AllowedIp', {'address': address, 'reason': reason})
    # Always reload: a previous interrupted run may have written without reloading.
    api.action('ReloadSettings')


def fetch_zone(api, domain_id):
    result = api.get('Domain', [domain_id], ['dnsZoneFile'])
    if len(result) != 1:
        raise DeployError('expected one Stalwart domain when reading DNS')
    zone = result[0].get('dnsZoneFile')
    if isinstance(zone, str):
        # Wait for asynchronous DKIM generation, then pass the raw text as-is.
        text = zone.lower()
        if all(value in text for value in ('k=rsa', 'k=ed25519', '_mta-sts', '_ua-auto-config')):
            return zone
    return None


def initialize(api, domain, state):
    state_dir(state)
    domain_id = initialize_registry(api, domain, state)
    configure_accounts(api, domain_id, state, credentials(state))
    configure_proxy(api, gateway())
    zone = await_result(lambda: fetch_zone(api, domain_id), 'the complete Stalwart DNS zone')
    atomic_write(state / 'stalwart.zone', zone)


def tls(api, domain):
    await_result(lambda: verify_installation(api, domain), 'Stalwart after startup')
    settings = singleton(api, 'SystemSettings', ['defaultCertificateId'])
    items = api.get('Certificate', properties=['certificate', 'privateKey'])
    matches = [item for item in items if isinstance(item.get('certificate'), dict) and
               item['certificate'].get('filePath') == CERTIFICATE['certificate']['filePath']]
    current = next((item for item in matches if item.get('id') == settings.get('defaultCertificateId')), None)
    if current is None:
        current = unique(matches, lambda _: True, 'file-backed certificate')
    if current:
        cert_id = object_id(current)
        patch = {key: value for key, value in CERTIFICATE.items() if current.get(key) != value}
        if patch:
            api.update('Certificate', cert_id, patch)
    else:
        cert_id = api.create('Certificate', CERTIFICATE)
    if settings.get('defaultCertificateId') != cert_id:
        api.update('SystemSettings', 'singleton', {'defaultCertificateId': cert_id})
    api.action('ReloadTlsCertificates')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('command', choices=('init', 'tls', 'reload-tls'))
    parser.add_argument('domain', type=valid_domain)
    parser.add_argument('state', type=Path)
    args = parser.parse_args(argv)
    try:
        admin = recovery_password()
        api = Jmap(admin)
        if args.command == 'init':
            initialize(api, args.domain, args.state)
        elif args.command == 'tls':
            tls(api, args.domain)
        else:
            api.action('ReloadTlsCertificates')
    except DeployError as exc:
        print(f'stalwart: {exc}', file=sys.stderr)
        return 1
    except (OSError, UnicodeError):
        print('stalwart: local file or process operation failed', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(nsenter_child() if sys.argv[1:] == ['--local-network-helper'] else main())
