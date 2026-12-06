"""Режим службы AxiOm (axiom-service): CLI — клиент HTTP API службы на 127.0.0.1 (контракт CORE_SERVICE.md)."""
import json
import pathlib
import sqlite3
import sys
import threading
import uuid
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

import sbx
from tests.conftest import REAL_SERVICE_OPEN

FRANCE = 'France (x) [hy2]'
NETHERLANDS = 'Netherlands (Arco) [ws]'
TCP = 'Netherlands (Arco) [tcp]'
TAGS = (FRANCE, TCP, NETHERLANDS)
SECRET = 'ab' * 32


class FakeService:
    """Поддельная служба: состояние, журнал запросов, ответы по контракту /v1/*."""

    def __init__(self):
        self.secret = SECRET
        self.state = 'stopped'
        self.selected = self.now = self.config_name = ''
        self.mode = 'tun'
        self.requests = []
        self.delays = {tag: 0 for tag in (*TAGS, sbx.SERVICE_AUTO_TAG)}
        self.start_error = None

    def handle(self, method, path, body):
        if method == 'GET' and path == '/v1/status':
            return 200, {'state': self.state, 'selected': self.selected, 'now': self.now, 'mode': self.mode,
                         'version': '5.1.0', 'config_name': self.config_name}
        if method == 'POST' and path == '/v1/start':
            if self.start_error:
                return 400, {'error': self.start_error}
            self.state, self.config_name = 'started', body.get('config_name') or self.config_name or 'last'
            self.selected = self.now = sbx.SERVICE_AUTO_TAG
            return 200, {}
        if method == 'POST' and path == '/v1/stop':
            self.state = 'stopped'
            return 200, None
        if method == 'POST' and path == '/v1/select':
            if body.get('tag') not in self.delays:
                return 404, {'error': 'no such outbound'}
            self.selected = self.now = body['tag']
            return 200, {}
        if method == 'GET' and path == '/v1/outbounds':
            if self.state != 'started':
                return 200, []
            return 200, [{'tag': tag, 'type': 'socks', 'delay': delay, 'selected': tag == self.selected}
                         for tag, delay in self.delays.items()]
        if method == 'POST' and path == '/v1/urltest':
            self.delays.update({FRANCE: 120, TCP: 65535, NETHERLANDS: 80})
            return 200, {}
        if method == 'POST' and path == '/v1/killswitch':
            return 200, {}
        return 404, {'error': 'not found'}


@pytest.fixture
def fake():
    service = FakeService()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, method):
            length = int(self.headers.get('Content-Length') or 0)
            raw = self.rfile.read(length) if length else b''
            body = json.loads(raw) if raw.strip() else {}
            auth = self.headers.get('Authorization')
            service.requests.append((method, self.path, body, auth))
            if auth != f'Bearer {service.secret}':
                code, payload = 401, {'error': 'unauthorized'}
            else:
                code, payload = service.handle(method, self.path, body)
            data = b'' if payload is None else json.dumps(payload).encode()
            self.send_response(code)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self.reply('GET')

        def do_POST(self):
            self.reply('POST')

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    service.port = server.server_address[1]
    yield service
    server.shutdown()
    server.server_close()


def calls(fake, *, method=None):
    return [(m, path, body) for m, path, body, _ in fake.requests if path != '/v1/status' and m == (method or m)]


@pytest.fixture
def service_dir(monkeypatch, tmp_path, fake):
    """Каталог службы с service.json и секретом; HTTP разрешён только к поддельной службе."""
    directory = tmp_path / 'service'
    directory.mkdir()
    (directory / 'client.secret').write_text(SECRET + '\n')
    (directory / 'service.json').write_text(json.dumps({
        'v': 1, 'version': '5.1.0', 'grpc_port': 23090, 'http_port': fake.port,
        'secret_file': str(directory / 'client.secret'), 'working_dir': str(directory),
        'log_file': str(directory / 'data/box.log'), 'pid': 1, 'owner': 'tester'}))
    monkeypatch.setenv('SBX_AXIOM_SERVICE_DIR', str(directory))

    def guarded_open(request, timeout):
        assert request.host == f'127.0.0.1:{fake.port}', request.full_url
        return REAL_SERVICE_OPEN(request, timeout)

    monkeypatch.setattr(sbx, 'service_open', guarded_open)
    return directory


@pytest.fixture
def axiom_cli(monkeypatch, tmp_path, service_dir):
    """CLI под именем axiom: без systemd, задач и внешних команд."""
    monkeypatch.setenv('SBX_BRAND', 'axiom')
    monkeypatch.setattr(sbx, 'BASE', 'axiom')
    monkeypatch.setattr(sbx, 'UNIT', 'axiom.service')
    monkeypatch.setattr(sbx, 'UPDATE', 'axiom-update')
    monkeypatch.setattr(sbx, 'UNIT_DIR', tmp_path / 'systemd')
    monkeypatch.setattr(sbx, 'SERVICE_POLL', 0.01)
    monkeypatch.setattr(sbx, 'interactive', lambda: False)
    monkeypatch.setattr(sbx, 'other_brand_active', lambda: None)
    # На Windows прежний движок ищется задачами планировщика (schtasks) — здесь их нет.
    monkeypatch.setattr(sbx, 'task_listed', lambda name: False)

    def no_commands(cmd, check=True, **kw):
        pytest.fail(f'в режиме службы внешние команды не нужны: {cmd}')

    monkeypatch.setattr(sbx, 'run', no_commands)
    monkeypatch.delenv('SBX_AXIOM_HOME', raising=False)


@pytest.fixture
def app(monkeypatch, tmp_path):
    """Данные приложения: активный профиль Main (configs/<id>.json) и shared_preferences.json."""
    directory = tmp_path / 'AxiOm data'
    (directory / 'configs').mkdir(parents=True)
    with closing(sqlite3.connect(directory / 'db.sqlite')) as db, db:
        db.executescript((Path(__file__).parent / 'fixtures/axiom-v5.sql').read_text())
        profile_id = str(uuid.uuid4())
        db.execute('INSERT INTO profile_entries (id,type,active,name,last_update) VALUES (?, ?, ?, ?, ?)',
                   (profile_id, 'local', 1, 'Main', '2026-01-02T03:04:05.000Z'))
    config = {'outbounds': [{'tag': tag, 'type': 'socks', 'server': 'proxy.example', 'server_port': 1080,
                             'version': '5'} for tag in TAGS]}
    (directory / 'configs' / f'{profile_id}.json').write_text(json.dumps(config))
    (directory / sbx.AXIOM_FILE).write_text(json.dumps({
        'flutter.server_selector_country': 'Netherlands', 'flutter.server_selector_protocol': 'vless',
        'flutter.server_selector_transport': 'ws', 'flutter.region': 'ru'}))
    monkeypatch.setenv('SBX_AXIOM_HOME', str(directory))
    return directory


def active_id(app):
    with closing(sqlite3.connect(app / 'db.sqlite')) as db:
        return db.execute('SELECT id FROM profile_entries WHERE active = 1').fetchone()[0]


def prefs(app):
    return json.loads((app / sbx.AXIOM_FILE).read_text())


# ─── обнаружение службы ───────────────────────────────────────────────────────

def test_service_dir_per_os():
    assert sbx.service_dir({}, 'linux') == Path('/var/lib/axiom-service')
    assert sbx.service_dir({}, 'darwin') == Path('/Library/Application Support/AxiOm/service')
    assert sbx.service_dir({'ProgramData': r'D:\PD'}, 'win32') == Path(r'D:\PD') / 'AxiOm' / 'service'
    assert sbx.service_dir({'SBX_AXIOM_SERVICE_DIR': '/x/y'}, 'linux') == Path('/x/y')


def test_no_service(tmp_path):
    assert sbx.locate_service(tmp_path / 'nothing') is None


def test_locate_reads_port_and_relative_secret(tmp_path):
    (tmp_path / 'service.json').write_text(json.dumps({'v': 1, 'version': '5.1.0', 'http_port': 23555,
                                                       'secret_file': 'client.secret', 'owner': 'me'}))
    service = sbx.locate_service(tmp_path)
    assert (service.port, service.secret_path, service.version) == (23555, tmp_path / 'client.secret', '5.1.0')
    assert service.log_file == tmp_path / 'data' / 'box.log'
    with pytest.raises(sbx.ServiceError, match='не запущена'):    # секрета нет — служба не запускалась
        service.secret()
    (tmp_path / 'service.json').write_text('{"v": 3}')
    with pytest.raises(sbx.ServiceError, match='неизвестного формата'):
        sbx.locate_service(tmp_path).status()


def test_secret_without_access(monkeypatch, axiom_cli, service_dir, fake, capsys):
    secret = service_dir / 'client.secret'
    original = pathlib.Path.read_text

    def read_text(self, *args, **kwargs):
        if self == secret:
            raise PermissionError(13, 'Permission denied', str(self))
        return original(self, *args, **kwargs)

    monkeypatch.setattr(pathlib.Path, 'read_text', read_text)
    with pytest.raises(SystemExit):
        sbx.main(['up'])
    err = capsys.readouterr().err
    assert 'нет доступа к службе AxiOm' in err and 'не владельцем службы (tester)' in err
    assert fake.requests == []


def test_unauthorized_rereads_rotated_secret_then_fails(service_dir, fake):
    service = sbx.locate_service()
    assert service.status()['state'] == 'stopped'
    fake.secret = 'cd' * 32                                  # служба перезапустилась с новым секретом
    (service_dir / 'client.secret').write_text(fake.secret)
    manifest = service_dir / 'service.json'                  # и после него — service.json
    manifest.write_text(manifest.read_text())
    assert service.status()['state'] == 'stopped'
    assert [auth for *_, auth in fake.requests] == [f'Bearer {SECRET}', f'Bearer {SECRET}', f'Bearer {fake.secret}']
    fake.secret = 'ef' * 32                                  # секрет в файле не совпадает — 401 насовсем
    with pytest.raises(sbx.ServiceAccessError, match='HTTP 401'):
        service.status()


def test_service_error_message(service_dir, fake):
    fake.start_error = 'path outside owner home'
    with pytest.raises(sbx.ServiceError, match=r'path outside owner home \(HTTP 400, POST /v1/start\)'):
        sbx.locate_service().start('/etc/passwd', 'x')


# ─── команды ──────────────────────────────────────────────────────────────────

def test_up_starts_active_app_profile_and_applies_selection(axiom_cli, app, fake, capsys):
    sbx.main(['up'])
    path = str((app / 'configs' / f'{active_id(app)}.json').absolute())
    assert calls(fake, method='POST') == [
        ('POST', '/v1/start', {'config_path': path, 'config_name': 'Main'}),
        ('POST', '/v1/select', {'tag': NETHERLANDS})]
    out = capsys.readouterr().out
    assert '✓ VPN включён (служба AxiOm)' in out and f'сейчас:      {NETHERLANDS}' in out
    sbx.main(['up'])                                          # уже включён — не перезапускает
    assert [c for c in calls(fake, method='POST') if c[1] == '/v1/start'] == [
        ('POST', '/v1/start', {'config_path': path, 'config_name': 'Main'})]
    assert 'VPN уже включён (служба AxiOm, профиль Main)' in capsys.readouterr().out


def test_up_without_profile_repeats_last_start(axiom_cli, fake, capsys):
    sbx.main(['up'])
    assert calls(fake, method='POST')[0] == ('POST', '/v1/start', {})
    assert 'служба повторит свой последний запуск' in capsys.readouterr().out


def test_up_reports_failed_start(axiom_cli, app, fake, capsys):
    fake.start_error = 'config rejected'
    with pytest.raises(SystemExit):
        sbx.main(['up'])
    assert 'config rejected (HTTP 400' in capsys.readouterr().err


def test_connect_select_writes_app_prefs_then_selects(axiom_cli, app, fake):
    sbx.main(['connect', '--select', 'France'])
    assert prefs(app)['flutter.server_selector_country'] == 'France'
    assert prefs(app)['flutter.server_selector_protocol'] == 'hysteria2'
    assert calls(fake, method='POST')[-1] == ('POST', '/v1/select', {'tag': FRANCE})


def test_down_stops_and_keeps_kill_switch(axiom_cli, app, fake, capsys):
    fake.state = 'started'
    sbx.main(['down'])
    assert calls(fake, method='POST') == [('POST', '/v1/stop', {})]
    out = capsys.readouterr().out
    assert '✓ VPN выключен (служба AxiOm)' in out and 'axiom killswitch off' in out
    fake.state = 'started'
    sbx.main(['disconnect', '--kill-switch-off'])
    assert calls(fake, method='POST')[-2:] == [('POST', '/v1/stop', {}), ('POST', '/v1/killswitch', {'enable': False})]
    sbx.main(['killswitch', 'on'])
    assert calls(fake, method='POST')[-1] == ('POST', '/v1/killswitch', {'enable': True})


def test_use_writes_prefs_and_selects_only_when_running(axiom_cli, app, fake, capsys):
    sbx.main(['use', '1'])                                    # VPN выключен: только настройки приложения
    assert prefs(app)['flutter.server_selector_country'] == 'France'
    assert calls(fake, method='POST') == []
    fake.state = 'started'
    sbx.main(['use', '0'])
    assert prefs(app)['flutter.server_selector_country'] == sbx.AXIOM_AUTO
    assert calls(fake, method='POST') == [('POST', '/v1/select', {'tag': sbx.SERVICE_AUTO_TAG})]
    sbx.main(['use', 'tcp'])
    assert calls(fake, method='POST')[-1] == ('POST', '/v1/select', {'tag': TCP})
    assert prefs(app)['flutter.server_selector_transport'] == 'tcp'
    assert '✓ выбран Netherlands (Arco) [tcp] (применён в службе AxiOm)' in capsys.readouterr().out


def test_status_json(axiom_cli, app, fake, capsys):
    sbx.main(['status', '--json'])
    off = json.loads(capsys.readouterr().out)
    assert off['vpn'] == 'off' and off['engine'] is None and off['server'] is None
    assert off['selection'] == {'c': 'Netherlands', 'p': 'vless', 't': 'ws'}
    fake.state, fake.now, fake.config_name = 'started', NETHERLANDS, 'Main'
    sbx.main(['status', '--json'])
    on = json.loads(capsys.readouterr().out)
    assert (on['vpn'], on['engine'], on['server'], on['version']) == ('on', 'service', NETHERLANDS, sbx.__version__)
    assert on['service']['state'] == 'started' and on['service']['config_name'] == 'Main'
    sbx.main(['status'])
    out = capsys.readouterr().out
    assert 'работает  (служба AxiOm 5.1.0)' in out and 'профиль:     Main' in out


def test_ls_and_test_use_service_delays(axiom_cli, app, fake, capsys):
    with pytest.raises(SystemExit):                           # VPN выключен: проверять нечем (без своего sing-box)
        sbx.main(['test'])
    assert 'axiom up' in capsys.readouterr().err
    fake.state = 'started'
    sbx.main(['test'])
    out = capsys.readouterr().out
    assert ('POST', '/v1/urltest', {}) in calls(fake)
    lines = [line.split() for line in out.splitlines()]
    assert lines[0][-2:] == ['80', 'мс'] and lines[-1][-1] == 'недоступен'
    assert json.loads(sbx.STATE_FILE.read_text())['latency'][FRANCE] == 120
    sbx.main(['ls'])
    assert '· 80 мс' in capsys.readouterr().out


def test_engine_commands_do_not_touch_system(axiom_cli, app, fake, capsys):
    sbx.main(['install'])
    sbx.main(['enable'])
    sbx.main(['disable'])
    out = capsys.readouterr().out
    assert out.count('ставит и снимает установщик приложения AxiOm') == 3
    sbx.main(['uninstall'])
    assert 'юнитов и задач прежнего AxiOm CLI нет' in capsys.readouterr().out
    with pytest.raises(SystemExit):
        sbx.main(['mode', 'proxy'])
    assert 'задаёт приложение AxiOm' in capsys.readouterr().err
    assert calls(fake) == []


@pytest.mark.skipif(sys.platform == 'win32', reason='юниты systemd; на Windows прежний движок — задачи')
def test_uninstall_removes_legacy_units(monkeypatch, axiom_cli, tmp_path, fake, capsys):
    (tmp_path / 'systemd').mkdir()
    (tmp_path / 'systemd' / 'axiom.service').write_text('[Unit]\n')
    removed = []
    monkeypatch.setattr(sbx, 'uninstall_own_engine', lambda st: removed.append(True))
    sbx.main(['status'])
    assert 'остались axiom.service прежнего AxiOm CLI' in capsys.readouterr().out
    sbx.main(['uninstall'])
    assert removed == [True]
    assert 'снимаю прежний движок AxiOm CLI: axiom.service' in capsys.readouterr().out


def test_up_refuses_running_legacy_engine(monkeypatch, axiom_cli, tmp_path, fake, capsys):
    monkeypatch.setattr(sbx, 'legacy_engine_active', lambda: True)
    with pytest.raises(SystemExit):
        sbx.main(['up'])
    assert 'axiom uninstall' in capsys.readouterr().err
    assert calls(fake, method='POST') == []


def test_without_service_sbx_brand_untouched(monkeypatch):
    st = json.loads(json.dumps(sbx.DEFAULT_STATE))
    assert sbx.own_engine(st)
    st['_service'] = sbx.AxiomService(Path('/nonexistent'), {'v': 1})
    assert not sbx.own_engine(st) and not sbx.api_up(st)
    assert sbx.update_rulesets(st) == []


# ─── macOS ────────────────────────────────────────────────────────────────────

def test_macos_without_service(monkeypatch, capsys):
    monkeypatch.setenv('SBX_BRAND', 'axiom')
    monkeypatch.setattr(sbx, 'IS_MAC', True)
    monkeypatch.setattr(sbx, 'run', lambda cmd, **kw: pytest.fail(f'systemd/launchctl не нужны: {cmd}'))
    for command in (['up'], ['down'], ['install'], ['test']):
        with pytest.raises(SystemExit):
            sbx.main(command)
        assert 'установите приложение AxiOm' in capsys.readouterr().err
    sbx.main(['status', '--json'])
    assert json.loads(capsys.readouterr().out)['vpn'] == 'off'
