"""macOS: каталоги AxiOm CLI и приложения, настройки приложения в NSUserDefaults, данные устройства."""
import hashlib
import plistlib
import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path

import sys

import pytest

import sbx


def test_macos_paths_and_identity(monkeypatch, tmp_path):
    support = tmp_path / 'Library/Application Support/AxiOm/cli'
    assert sbx.platform_paths(tmp_path, {}, False, True, True) == (support, support / 'work', None)
    assert sbx.platform_paths(tmp_path, {}, False, False, True)[0] == tmp_path / '.config/sbx'
    monkeypatch.setattr(sbx, 'IS_WIN', False)   # ветки по ОС: Windows проверяется раньше macOS
    monkeypatch.setattr(sbx, 'IS_MAC', True)
    ioreg = '+-o J314sAP  <class IOPlatformExpertDevice>\n    "IOPlatformUUID" = "0A1B2C3D-0000-1111-2222-333344445555"\n'
    monkeypatch.setattr(sbx, 'run', lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, ioreg, ''))
    assert sbx.hwid() == hashlib.sha256(b'0A1B2C3D-0000-1111-2222-333344445555').hexdigest()[:16]
    monkeypatch.setattr(sbx.platform, 'mac_ver', lambda: ('15.1', ('', '', ''), 'arm64'))
    assert sbx.os_version() == 'macOS 15.1'
    assert sbx.device_os() == 'macOS'
    seen = []

    def urlopen(request, **kwargs):
        seen.append(request.get_header('User-agent'))
        raise sbx.urllib.error.URLError('offline')

    monkeypatch.setattr(sbx.urllib.request, 'urlopen', urlopen)
    with pytest.raises(sbx.urllib.error.URLError):
        sbx.axiom_fetch('https://example.test/sub')
    assert seen == ['AxiOm/5.0.0 v2 (macos) like ClashMeta v2ray sing-box']


# Замки настроек на macOS — fcntl, которого нет на Windows: этот путь проверяют Linux и macOS.
@pytest.mark.skipif(sys.platform == 'win32', reason='fcntl нет на Windows')
def test_macos_app_data_and_user_defaults(monkeypatch, tmp_path):
    monkeypatch.setattr(sbx, 'IS_MAC', True)
    monkeypatch.delenv('SBX_AXIOM_HOME', raising=False)
    home = tmp_path / 'home'
    monkeypatch.setattr(sbx, 'HOME', home)
    root = home / 'Library/Application Support/app.axiom.vpn'
    root.mkdir(parents=True)
    with closing(sqlite3.connect(root / 'db.sqlite')) as db, db:
        db.executescript((Path(__file__).parent / 'fixtures/axiom-v5.sql').read_text())
    stored = {'flutter.server_selector_country': 'France', 'flutter.region': 'ru'}
    commands = []

    def run(cmd, check=True, **kw):
        commands.append(cmd)
        if cmd[:2] == ['defaults', 'export']:
            return subprocess.CompletedProcess(cmd, 0, plistlib.dumps(stored).decode(), '')
        if cmd[:2] == ['defaults', 'write']:
            stored[cmd[3]] = cmd[5]
            return subprocess.CompletedProcess(cmd, 0, '', '')
        pytest.fail(cmd)

    monkeypatch.setattr(sbx, 'run', run)
    app = sbx.load_axiom_context()
    assert app['root'] == root and app['prefix'] == 'flutter.'
    assert app['prefs_path'] == home / 'Library/Preferences/app.axiom.vpn.plist'
    assert sbx.axiom_prefs_now(app) == ['France', None, None]
    sbx.axiom_write_selection(app, ('Netherlands', 'vless', 'ws'))
    assert commands[-3:] == [['defaults', 'write', 'app.axiom.vpn', f'flutter.{key}', '-string', value]
                             for key, value in zip(sbx.AXIOM_PREFS, ('Netherlands', 'vless', 'ws'))]
    assert stored['flutter.region'] == 'ru' and app['prefs']['flutter.server_selector_transport'] == 'ws'
