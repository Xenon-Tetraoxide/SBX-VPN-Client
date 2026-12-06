"""Служба AxiOm с TLS (service.json v2: tls_cert, порт от ОС): CLI отдаёт секрет только серверу с её сертификатом."""
import hashlib
import json
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

import sbx

FIXTURES = Path(__file__).parent / 'fixtures'
SECRET = 'ab' * 32


def tls_server(name, seen):
    """HTTPS-сервер с тестовым сертификатом name (service_tls_<name>); seen — заголовки Authorization."""

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            seen.append(self.headers.get('Authorization'))
            data = json.dumps({'state': 'stopped'}).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(FIXTURES / f'service_tls_{name}.crt', FIXTURES / f'service_tls_{name}.key')
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def service(tmp_path, port, cert_name):
    (tmp_path / 'client.secret').write_text(SECRET + '\n')
    manifest(tmp_path, v=2, http_port=port, tls_cert=(FIXTURES / f'service_tls_{cert_name}.crt').read_text())
    return sbx.locate_service(tmp_path)


REAL_OPEN = sbx.service_open  # до подмены в conftest (no_network)


def test_tls_service_with_its_certificate(tmp_path, monkeypatch):
    monkeypatch.setattr(sbx, 'service_open', REAL_OPEN)
    seen = []
    server = tls_server('a', seen)
    try:
        svc = service(tmp_path, server.server_address[1], 'a')
        assert svc.call('GET', '/v1/status') == {'state': 'stopped'}
        assert seen == [f'Bearer {SECRET}']
    finally:
        server.shutdown()
        server.server_close()


def test_tls_service_impostor_gets_no_secret(tmp_path, monkeypatch):
    """На порту службы чужой сервер (другой сертификат): ошибка, и секрет ему не ушёл."""
    monkeypatch.setattr(sbx, 'service_open', REAL_OPEN)
    seen = []
    server = tls_server('b', seen)
    try:
        svc = service(tmp_path, server.server_address[1], 'a')
        with pytest.raises(sbx.ServiceError):
            svc.call('GET', '/v1/status')
        assert seen == []
    finally:
        server.shutdown()
        server.server_close()


def test_tls_service_needs_port(tmp_path):
    info = {'v': 2, 'tls_cert': (FIXTURES / 'service_tls_a.crt').read_text()}
    with pytest.raises(sbx.ServiceError):
        sbx.AxiomService(tmp_path, info).secret()


def manifest(tmp_path, **info):
    """service.json; у v2 — SHA-256 текущего секрета (как пишет служба), если не задан явно."""
    secret = tmp_path / 'client.secret'
    if info.get('v') == 2 and 'secret_sha256' not in info and secret.exists():
        info['secret_sha256'] = hashlib.sha256(secret.read_text().strip().encode()).hexdigest()
    (tmp_path / 'service.json').write_text(json.dumps({'version': '5.1.0', 'secret_file': str(secret), **info}))


def test_locate_v2_service_uses_tls(tmp_path, monkeypatch):
    """Обычный путь CLI (locate_service) принимает service.json v2 и ходит по https."""
    monkeypatch.setattr(sbx, 'service_open', REAL_OPEN)
    seen = []
    server = tls_server('a', seen)
    try:
        (tmp_path / 'client.secret').write_text(SECRET)
        manifest(tmp_path, v=2, http_port=server.server_address[1],
                 tls_cert=(FIXTURES / 'service_tls_a.crt').read_text())
        svc = sbx.locate_service(tmp_path)
        assert svc.error is None and svc.tls is not None
        assert svc.call('GET', '/v1/status') == {'state': 'stopped'}
    finally:
        server.shutdown()
        server.server_close()


def test_locate_v2_without_certificate_is_error(tmp_path):
    manifest(tmp_path, v=2, http_port=40000)
    with pytest.raises(sbx.ServiceError):
        sbx.locate_service(tmp_path).secret()


def test_new_secret_not_sent_to_old_http_port(tmp_path, monkeypatch):
    """CLI нашёл старую службу (v1, http). Её обновили до TLS (новый порт, новый секрет), а старый порт занял
    чужой процесс и отвечает 401: новый секрет уходит только настоящей службе по TLS."""
    monkeypatch.setattr(sbx, 'service_open', REAL_OPEN)
    impostor_seen, seen = [], []

    class Impostor(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            impostor_seen.append(self.headers.get('Authorization'))
            self.send_response(401)
            self.send_header('Content-Length', '0')
            self.end_headers()

    impostor = ThreadingHTTPServer(('127.0.0.1', 0), Impostor)
    threading.Thread(target=impostor.serve_forever, daemon=True).start()
    server = tls_server('a', seen)
    try:
        old = 'cd' * 32
        (tmp_path / 'client.secret').write_text(old)
        manifest(tmp_path, v=1, http_port=impostor.server_address[1])
        svc = sbx.locate_service(tmp_path)
        svc.secret()  # секрет прочитан ещё у старой службы
        (tmp_path / 'client.secret').write_text(SECRET)
        manifest(tmp_path, v=2, http_port=server.server_address[1],
                 tls_cert=(FIXTURES / 'service_tls_a.crt').read_text())
        assert svc.call('GET', '/v1/status') == {'state': 'stopped'}
        assert impostor_seen == []                 # секрет, прочитанный мимо sync(), не используется
        assert seen == [f'Bearer {SECRET}']
    finally:
        impostor.shutdown()
        impostor.server_close()
        server.shutdown()
        server.server_close()


def test_upgrade_before_first_request_secret_not_sent_to_old_port(tmp_path, monkeypatch):
    """locate_service нашёл старую службу (v1, http), до первого запроса её обновили до TLS: секрет ещё не
    прочитан, и новый не должен уйти на старый порт."""
    monkeypatch.setattr(sbx, 'service_open', REAL_OPEN)
    impostor_seen, seen = [], []

    class Impostor(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            impostor_seen.append(self.headers.get('Authorization'))
            self.send_response(401)
            self.send_header('Content-Length', '0')
            self.end_headers()

    impostor = ThreadingHTTPServer(('127.0.0.1', 0), Impostor)
    threading.Thread(target=impostor.serve_forever, daemon=True).start()
    server = tls_server('a', seen)
    try:
        (tmp_path / 'client.secret').write_text('cd' * 32)
        manifest(tmp_path, v=1, http_port=impostor.server_address[1])
        svc = sbx.locate_service(tmp_path)
        (tmp_path / 'client.secret').write_text(SECRET)
        manifest(tmp_path, v=2, http_port=server.server_address[1],
                 tls_cert=(FIXTURES / 'service_tls_a.crt').read_text())
        assert svc.call('GET', '/v1/status') == {'state': 'stopped'}
        assert impostor_seen == [] and seen == [f'Bearer {SECRET}']
    finally:
        impostor.shutdown()
        impostor.server_close()
        server.shutdown()
        server.server_close()


def test_secret_from_another_start_is_not_sent(tmp_path, monkeypatch):
    """service.json v2 от одного запуска, секрет — от следующего (служба запускается): секрет не уходит,
    а неудачная синхронизация не оставляет его в кэше для следующего вызова."""
    monkeypatch.setattr(sbx, 'service_open', lambda *a: pytest.fail('секрет ушёл не той службе'))
    monkeypatch.setattr(sbx, 'SERVICE_READY_TIMEOUT', 0.5)
    (tmp_path / 'client.secret').write_text(SECRET)
    manifest(tmp_path, v=2, http_port=40000, tls_cert=(FIXTURES / 'service_tls_a.crt').read_text())
    svc = sbx.locate_service(tmp_path)
    (tmp_path / 'client.secret').write_text('cd' * 32)
    for _ in range(2):
        with pytest.raises(sbx.ServiceError, match='не закончила запуск'):
            svc.call('GET', '/v1/status')


def test_v1_manifest_changed_while_reading_secret(tmp_path, monkeypatch):
    """Старая служба без хеша: service.json сменился, пока читали секрет, — читаем заново."""
    monkeypatch.setattr(sbx, 'SERVICE_READY_TIMEOUT', 5)
    (tmp_path / 'client.secret').write_text(SECRET)
    manifest(tmp_path, v=1, http_port=40000)
    svc = sbx.locate_service(tmp_path)
    original, reads = sbx.AxiomService.secret, []

    def secret(self, fresh=False):
        value = original(self, fresh)
        reads.append(value)
        if len(reads) == 1:
            manifest(tmp_path, v=1, http_port=40001)
        return value

    monkeypatch.setattr(sbx.AxiomService, 'secret', secret)
    assert svc.sync() == SECRET and svc.port == 40001 and len(reads) == 2


def test_v2_without_secret_hash_is_error(tmp_path):
    (tmp_path / 'client.secret').write_text(SECRET)
    manifest(tmp_path, v=2, http_port=40000, tls_cert=(FIXTURES / 'service_tls_a.crt').read_text(), secret_sha256='')
    with pytest.raises(sbx.ServiceError, match='secret_sha256'):
        sbx.locate_service(tmp_path).secret()


def test_service_restarted_on_another_port(tmp_path, monkeypatch):
    """Служба перезапустилась: старый порт закрыт, новый порт и сертификат — в service.json."""
    monkeypatch.setattr(sbx, 'service_open', REAL_OPEN)
    old_seen, seen = [], []
    old = tls_server('b', old_seen)
    svc = service(tmp_path, old.server_address[1], 'b')
    assert svc.call('GET', '/v1/status') == {'state': 'stopped'}
    old.shutdown()
    old.server_close()
    server = tls_server('a', seen)
    try:
        (tmp_path / 'client.secret').write_text('cd' * 32)
        manifest(tmp_path, v=2, http_port=server.server_address[1],
                 tls_cert=(FIXTURES / 'service_tls_a.crt').read_text())
        assert svc.call('GET', '/v1/status') == {'state': 'stopped'}
        assert seen == [f'Bearer {"cd" * 32}']
    finally:
        server.shutdown()
        server.server_close()


def test_failed_sync_leaves_no_secret_for_next_call(tmp_path, monkeypatch):
    """Клиент прочитал v1; новая служба удалила его service.json и записала секрет: sync() падает, и
    следующий call() не шлёт этот секрет по старому адресу, а ждёт service.json нового запуска."""
    seen = []
    monkeypatch.setattr(sbx, 'service_open', lambda request, timeout: seen.append(request.full_url) or
                        pytest.fail('секрет ушёл без service.json'))
    monkeypatch.setattr(sbx, 'SERVICE_READY_TIMEOUT', 0.3)
    (tmp_path / 'client.secret').write_text('cd' * 32)
    manifest(tmp_path, v=1, http_port=40000)
    svc = sbx.locate_service(tmp_path)
    svc.secret()                                   # прочитан мимо sync(): call() ему не доверяет
    (tmp_path / 'service.json').unlink()
    (tmp_path / 'client.secret').write_text(SECRET)
    for _ in range(2):
        with pytest.raises(sbx.ServiceError):
            svc.call('GET', '/v1/status')
    assert seen == []
