import argparse
import io
import json
import shutil
import sqlite3
import subprocess
import uuid
from contextlib import closing
from email.message import Message
from pathlib import Path

import pytest

import sbx


FRANCE = 'France (x) [hy2]'
GERMANY = 'Germany (x) [custom]'
NETHERLANDS = 'Netherlands (Arco) [ws]'
TCP = 'Netherlands (Arco) [tcp]'
NAIVE = 'Netherlands (Arco) [http]'


def outbound(tag):
    return {'tag': tag, 'type': 'socks', 'server': 'proxy.example', 'server_port': 1080, 'version': '5'}


def config(*tags):
    return {'outbounds': [outbound(tag) for tag in tags]}


def state():
    return json.loads(json.dumps(sbx.DEFAULT_STATE))


@pytest.fixture
def app_directory(monkeypatch, tmp_path):
    directory = tmp_path / 'AxiOm data'
    directory.mkdir()
    db = directory / 'db.sqlite'
    with closing(sqlite3.connect(db)) as connection:
        connection.executescript((Path(__file__).parent / 'fixtures/axiom-v5.sql').read_text())
        connection.execute('PRAGMA journal_mode = WAL')
        connection.commit()
    monkeypatch.setenv('SBX_AXIOM_HOME', str(directory))
    return directory


def response(document, **headers):
    stream = io.BytesIO(json.dumps(document).encode())
    stream.headers = Message()
    for key, value in headers.items():
        stream.headers[key.replace('_', '-')] = value
    return stream


def test_brand(monkeypatch):
    monkeypatch.delenv('SBX_BRAND', raising=False)
    assert all(sbx.axiom_mode(entry) for entry in ('axiom', '/usr/bin/axiom', r'C:\Program Files\AxIoM.ExE', 'axiom.py'))
    assert not sbx.axiom_mode('/usr/bin/sbx.py')
    monkeypatch.setenv('SBX_BRAND', 'axiom')
    assert sbx.axiom_mode('sbx.py')


def test_linux_data_directory_precedence(monkeypatch, tmp_path):
    monkeypatch.setattr(sbx, 'IS_WIN', False)
    monkeypatch.delenv('SBX_AXIOM_HOME', raising=False)
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path))
    paths = [tmp_path / name for name in ('app.axiom', 'app.hiddify.com', 'hiddify')]
    for path in paths:
        path.mkdir()
        (path / 'db.sqlite').touch()
    for path in paths:
        assert sbx.axiom_locations() == {'root': path, 'prefix': 'flutter.',
                                         'prefs_path': path / sbx.AXIOM_FILE, 'sync_dir': path / 'cli-sync'}
        (path / 'db.sqlite').unlink()
    assert sbx.axiom_locations() is None


def test_windows_portable_directory_precedence(monkeypatch, tmp_path):
    monkeypatch.setattr(sbx, 'IS_WIN', True)
    monkeypatch.delenv('SBX_AXIOM_HOME', raising=False)
    monkeypatch.setenv('APPDATA', str(tmp_path / 'Roaming'))
    exe = tmp_path / 'AxiOm' / 'cli'
    monkeypatch.setattr(sbx.sys, 'argv', [str(exe / 'axiom.exe')])
    installed = tmp_path / 'Roaming' / 'AxiOm' / 'AxiOm'
    paths = [parent / name for name in ('axiom_portable_data', 'hiddify_portable_data')
             for parent in (exe, exe.parent)]
    for path in [*paths, installed]:
        path.mkdir(parents=True)
        (path / 'db.sqlite').touch()
    installed_prefs = installed / sbx.AXIOM_FILE
    installed_prefs.touch()
    for path in paths:
        assert sbx.axiom_locations() == {'root': path, 'prefix': 'portable.',
                                         'prefs_path': installed_prefs, 'sync_dir': path / 'cli-sync'}
        (path / sbx.AXIOM_FILE).touch()
        assert sbx.axiom_locations()['prefs_path'] == path / sbx.AXIOM_FILE
        (path / 'db.sqlite').unlink()
    assert sbx.axiom_locations()['root'] == installed
    assert sbx.axiom_locations()['prefix'] == 'flutter.'


@pytest.mark.parametrize('windows', [False, True])
def test_remote_db_roundtrip(monkeypatch, app_directory, windows):
    monkeypatch.setattr(sbx, 'IS_WIN', windows)
    calls = []

    def urlopen(request, **kwargs):
        calls.append(request.full_url)
        assert request.get_header('User-agent') == (
            f'AxiOm/5.0.0 v2 ({"windows" if windows else "linux"}) like ClashMeta v2ray sing-box')
        assert not any(header.lower().startswith('x-') for header in request.headers)
        return response(config(*((NETHERLANDS, FRANCE) if len(calls) == 1 else (TCP,))),
                        subscription_userinfo=f'upload=10; download={len(calls) * 100}; total=1000; expire=1800000000',
                        profile_update_interval='6', profile_title='Title', support_url='https://example.test/help')

    monkeypatch.setattr(sbx.urllib.request, 'urlopen', urlopen)
    profile_path = app_directory / 'db.sqlite'
    original_id = str(uuid.uuid4())
    with closing(sqlite3.connect(profile_path)) as db, db:
        db.execute('INSERT INTO profile_entries (id,type,active,name,last_update) VALUES (?, ?, ?, ?, ?)',
                   (original_id, 'local', 1, 'Old', '2026-01-02T03:04:05.000Z'))
    prefs_path = app_directory / sbx.AXIOM_FILE
    prefs_path.write_text(json.dumps({'flutter.region': 'other', 'flutter.preferences_version': 7,
                                      'flutter.server_selector_country': 'France'}))
    app = sbx.load_axiom_context()
    url = 'https://example.test/sub'
    name = sbx.write_axiom_profile(app, name='Свой', url=url)
    assert name == 'app:Свой'
    active, previous = app['profiles']
    assert active['type'] == 'remote' and active['active'] == 1 and previous['active'] == 0
    assert uuid.UUID(active['id']).version == 4
    assert (active['upload'], active['download'], active['total'], active['update_interval']) == (10, 100, 1000, 21600)
    assert active['expire'] == '2027-01-15T08:00:00.000Z'
    assert active['support_url'] == 'https://example.test/help'
    assert json.loads(active['populated_headers'])['profile-title'] == 'Title'
    assert json.loads(active['user_override'])['name'] == 'Свой'
    path = app_directory / 'configs' / f'{active["id"]}.json'
    assert json.loads(path.read_text(encoding='utf-8')) == config(NETHERLANDS, FRANCE)
    st = state()
    st['_axiom'] = app
    servers = sbx.all_servers(st)
    assert {server['source'] for server in servers} == {'app:Свой'}
    assert sbx.selected_server(st, servers) == FRANCE
    assert sbx.effective_route(st) == 'global'
    sbx.axiom_write_selection(app, ('Netherlands', 'vless', 'ws'))
    assert sbx.selected_server(st, servers) == NETHERLANDS
    sbx.axiom_write_selection(app, None)
    prefs = json.loads(prefs_path.read_text())
    assert prefs['flutter.preferences_version'] == 7
    assert prefs['flutter.region'] == 'other'
    assert prefs['flutter.server_selector_country'] == '__auto__'
    assert sbx.update_app_profiles(app, app['profiles'], quiet=True)
    assert app['profiles'][0]['name'] == 'Свой' and app['profiles'][0]['download'] == 200
    assert json.loads(path.read_text(encoding='utf-8')) == config(TCP)
    assert calls == [url, url]


@pytest.mark.parametrize('userinfo, expected', [
    ('upload=10; download=100; total=0', (10, 100, 1 << 50)),
    ('upload=10; download=100', (10, 100, 1 << 50)),
    ('upload=10; download=100; total=920233720369', (10, 100, 920233720369)),
    ('upload=10; total=0', (None, None, None)),
])
def test_profile_traffic_metadata(userinfo, expected):
    metadata = sbx.axiom_profile_metadata('https://example.test/sub', {'subscription-userinfo': userinfo}, {})
    assert tuple(metadata[key] for key in ('upload', 'download', 'total')) == expected


def test_read_only_gate_and_lock(monkeypatch, app_directory):
    app = sbx.load_axiom_context()
    db_path = app_directory / 'db.sqlite'
    source = app_directory / 'source.json'
    source.write_text(json.dumps(config(FRANCE)))
    with closing(sqlite3.connect(db_path)) as other, other:
        other.execute('PRAGMA user_version = 6')
    readonly = sbx.load_axiom_context()
    with pytest.raises(ValueError, match='только для чтения'):
        sbx.write_axiom_profile(readonly, local=source)
    with pytest.raises(ValueError, match='только чтение'):
        sbx.write_axiom_profile(app, local=source)
    with closing(sqlite3.connect(db_path)) as other, other:
        other.execute('PRAGMA user_version = 5')
        other.execute('BEGIN EXCLUSIVE')
        with pytest.raises(sqlite3.OperationalError, match='locked'):
            sbx.write_axiom_profile(app, local=source)
    assert not (app_directory / 'configs').exists()


def test_profile_parsing_and_picker(monkeypatch, capsys):
    tags = [NETHERLANDS, NAIVE, GERMANY, FRANCE, TCP, 'Netherlands (b) [ws]', 'Netherlands (b) [grpc]']
    servers = [{'tag': tag, 'source': 'fixture', 'outbound': outbound(tag)} for tag in tags]
    options = sbx.axiom_options(servers)
    assert sbx.axiom_classify(GERMANY) is None
    assert sbx.axiom_classify('§hide§France (x) [HY]') == ('§hide§France', 'hysteria2', 'hy2')
    assert sbx.axiom_classify(' France (x) [HY] ') == ('France', 'hysteria2', 'hy2')
    assert sbx.axiom_classify('Canada (x) [shadowtls]') == ('Canada', 'shadowtls', 'stls')
    assert sbx.axiom_flag('France') == '🇫🇷' and sbx.axiom_flag('Moon') == '🏳️'
    assert [tag for _, tag in sbx.axiom_sorted(options)] == [FRANCE, TCP, NETHERLANDS, NAIVE]
    assert sbx.axiom_fastest(options, {NETHERLANDS: 20, FRANCE: 65000, TCP: 0, NAIVE: 25}) == NETHERLANDS
    assert sbx.axiom_fastest(options, {FRANCE: -1}) is None
    choices = iter(['2', '1', '2'])
    monkeypatch.setattr('builtins.input', lambda prompt: next(choices))
    assert sbx.pick_axiom(options) == NETHERLANDS
    output = capsys.readouterr().out
    assert '🇫🇷 France' in output and 'VLESS' in output and 'XHTTPS' in output and 'WebSocket' in output
    st = state()
    st['_axiom'] = {'root': None}
    st['latency'] = {FRANCE: 55, NETHERLANDS: 22, GERMANY: 3}
    cfg = sbx.build_config(st, servers)
    assert cfg['outbounds'][1]['outbounds'][0] == NETHERLANDS
    assert GERMANY in cfg['outbounds'][1]['outbounds']   # свои серверы не прячутся
    monkeypatch.setattr(sbx, 'all_servers', lambda _: servers)
    monkeypatch.setattr(sbx, 'is_active', lambda _: False)
    sbx.cmd_ls(st, argparse.Namespace(filter=None))
    output = capsys.readouterr().out
    assert 'QUIC' in output and 'HTTP/2 TLS' in output
    assert output.index('Свои серверы') < output.index('Germany')
    assert sbx.resolve(st, '1') == FRANCE


@pytest.mark.parametrize('token, protocol, transport, label', [
    ('ws', 'vless', 'ws', 'WebSocket'),
    ('tcp', 'vless', 'tcp', 'XHTTPS'),
    ('xhttp', 'vless', 'tcp', 'XHTTPS'),
    ('dns', 'vless', 'dns', 'XHTTPS (DNS)'),
    ('cdn', 'vless', 'cdn', 'WebSocket (CDN)'),
    ('reality', 'vless', 'reality', 'Reality'),
    ('hy2', 'hysteria2', 'hy2', 'QUIC'),
    ('hysteria2', 'hysteria2', 'hy2', 'QUIC'),
    ('hysteria', 'hysteria2', 'hy2', 'QUIC'),
    ('hy', 'hysteria2', 'hy2', 'QUIC'),
    ('naive', 'naive', 'naive', 'HTTP/2 TLS'),
    ('http', 'naive', 'naive', 'HTTP/2 TLS'),
    ('stls', 'shadowtls', 'stls', 'ShadowTLS (TCP)'),
    ('shadowtls', 'shadowtls', 'stls', 'ShadowTLS (TCP)'),
])
def test_axiom_v1_tokens(token, protocol, transport, label):
    assert sbx.axiom_classify(f'Italy [{token}]') == ('Italy', protocol, transport)
    assert sbx.axiom_classify(f'Italy (account.name) [{token.upper()}]') == ('Italy', protocol, transport)
    assert sbx.axiom_transport_label(protocol, transport) == label


@pytest.mark.parametrize('tag', [
    'KG. .Trojan.gRPC.VPN', 'KG.Kyrgyzstan. .gRPC.VPN', 'KG.Kyrgyzstan.Trojan. .VPN',
    'KG.Kyrgyzstan.Trojan.gRPC. ', 'KG.Kyrgyzstan.Trojan.gRPC.VPN.', 'kg.Kyrgyzstan.Trojan.gRPC.VPN',
    'hop-1', 'Italy [wireguard]',
])
def test_axiom_rejects_malformed_and_unclassified_tags(tag):
    assert sbx.axiom_classify(tag) is None


def test_axiom_v2_countries_and_selection():
    assert sbx.axiom_classify(' NL. Netherlands . VLESS . Reality . VPN .IPv6.2 ') == (
        'Netherlands', 'vless', 'reality')
    assert sbx.axiom_classify('NL.Netherlands.VLESS.Reality.Backup') == (
        'Netherlands Backup', 'vless', 'reality')
    assert sbx.axiom_classify('FR.France.VLESS.ws.Proxy') == ('France Proxy', 'vless', 'ws')
    assert sbx.axiom_classify('FR.France.VLESS.ws.Proxy [ws]') == ('France Proxy [ws]', 'vless', 'ws')
    assert sbx.axiom_classify('XX.Somewhere.VLESS.ws.VPN') == ('Somewhere', 'vless', 'ws')
    assert sbx.axiom_classify('XX.USA Hidden.VLESS.ws.VPN') == ('USA Hidden', 'vless', 'ws')
    tag = 'KG.Kyrgyzstan.Trojan.gRPC.VPN.2'
    key = sbx.axiom_classify(tag)
    assert key == ('Kyrgyzstan', 'trojan', 'grpc')
    assert sbx.country_code('Kyrgyzstan') == 'KG' and sbx.axiom_flag('Kyrgyzstan') == '🇰🇬'
    assert sbx.axiom_flag('Netherlands Backup') == '🇳🇱' and sbx.axiom_flag('France Proxy') == '🇫🇷'
    assert sbx.country_code('Somewhere') is None and sbx.axiom_flag('Somewhere') == '🏳️'
    assert sbx.country_code('USA Hidden') is None
    assert sbx.country_code('🇳🇱 Old Name') == 'NL' and sbx.country_code('Голландия') == 'NL'
    assert sbx.country_code('USA dev') == sbx.country_code('United States') == 'US'
    app = {'prefix': 'flutter.', 'prefs': {'flutter.server_selector_country': '🇰🇬 Old Name'}}
    assert sbx.axiom_chosen(app, [(key, tag)]) == tag


def test_axiom_country_fallback_keeps_vpn_class():
    other_tags = ['FR.France.VLESS.ws.Backup', 'FR.France.VLESS.ws.Proxy']
    other = [(sbx.axiom_classify(tag), tag) for tag in other_tags]
    assert sbx.axiom_country(other, 'France') is None
    assert sbx.axiom_country(other, 'France Proxy') == 'France Proxy'
    assert sbx.axiom_country(other, 'France Old Backup') == 'France Backup'
    vpn_tag = 'FR.French Exit.VLESS.ws.VPN'
    vpn = [(sbx.axiom_classify(vpn_tag), vpn_tag)]
    assert sbx.axiom_country([*other, *vpn], 'France') == 'French Exit'
    assert sbx.axiom_country(vpn, 'France Backup') is None
    assert sbx.axiom_country(vpn, 'France Old Proxy') is None


def test_follow_server_does_not_replace_current_v2_metadata():
    tag = 'NL.Netherlands.Trojan.gRPC.VPN'
    old = 'XX.Netherlands.TROJAN.GRPC.VPN'
    current = {'tag': tag, 'source': 'fixture', 'outbound': outbound(tag)}
    sbx.axiom_options([current])
    assert sbx.follow_server(sbx.server_ref(current), old, [current]) == (tag, 'renamed')
    assert sbx.axiom_flag('Netherlands') == '🇳🇱'
    assert sbx.server_country({**current, 'tag': old}) is None
    assert sbx.axiom_flag('Netherlands') == '🇳🇱'
    assert sbx.axiom_protocol_label('trojan') == 'Trojan'
    assert sbx.axiom_transport_label('trojan', 'grpc') == 'gRPC'


def test_follow_v2_server_by_iso_without_registry():
    tag = 'KG.East Exit.VLESS.ws.VPN'
    current = {'tag': tag, 'source': 'fixture', 'outbound': outbound(tag)}
    assert sbx.follow_server(None, 'KG.West Exit.VLESS.ws.VPN', [current]) == (tag, 'changed')


def test_axiom_v2_menu_labels(monkeypatch, capsys):
    tags = ['KG.Kyrgyzstan.Trojan.gRPC.VPN.2', 'KG.Kyrgyzstan.Trojan.none.VPN', 'KG.Kyrgyzstan.ShadowTLS.none.VPN']
    servers = [{'tag': tag, 'source': 'fixture', 'outbound': outbound(tag)} for tag in tags]
    menu = sbx.axiom_menu(servers)
    st = state()
    st['_axiom'] = {'root': None}
    monkeypatch.setattr(sbx, 'is_active', lambda _: False)
    sbx.ls_axiom(st, servers, menu, None)
    output = capsys.readouterr().out
    assert '🇰🇬 Kyrgyzstan' in output
    assert '1  ShadowTLS' in output and '2  gRPC' in output and '3  Trojan' in output
    choices = iter(['1', '2', '2'])
    monkeypatch.setattr('builtins.input', lambda prompt: next(choices))
    assert sbx.pick_axiom(*menu) == tags[1]
    output = capsys.readouterr().out
    assert output.partition('Транспорт:\n')[2].splitlines() == ['  1  gRPC', '  2  Trojan']


def test_axiom_order_and_fastest():
    tags = ['RU.Russia.VLESS.ws.VPN', 'DE.\ue000.VLESS.ws.VPN', 'DE.\U00010000.VLESS.ws.VPN',
            'IT.Italy.Trojan.gRPC.VPN', 'IT.Italy.AnyTLS.none.VPN', 'IT.Italy.ShadowTLS.none.VPN',
            'Italy [http]', 'Italy [hy]', 'IT.Italy.VLESS.zTransport.VPN', 'IT.Italy.VLESS.gRPC.VPN',
            'Italy [cdn]', 'Italy [dns]', 'Italy [ws]', 'Italy [tcp]', 'Italy [reality]']
    options = [(sbx.axiom_classify(tag), tag) for tag in tags]
    assert [tag for _, tag in sbx.axiom_sorted(options)] == [
        *reversed(tags[10:]), tags[9], tags[8], *reversed(tags[3:8]), tags[2], tags[1], tags[0]]
    russia, italy, other = tags[0], tags[-1], tags[1]
    assert sbx.axiom_fastest(options, {russia: 1, italy: 64999, other: 0}) == italy
    assert sbx.axiom_fastest(options, {russia: 1, italy: 65000, other: -1}) == russia
    assert sbx.axiom_fastest(options, {russia: 65000, italy: 0}) is None


def test_axiom_auto_group_keeps_russia_as_manual_or_last_resort():
    russia, italy, custom = 'RU.Russia.VLESS.ws.VPN', 'Italy [ws]', 'Other [custom]'
    servers = [{'tag': tag, 'source': 'fixture', 'outbound': outbound(tag)} for tag in (russia, italy, custom)]
    st = state()
    st['latency'] = {russia: 1, italy: 100}
    assert sbx.build_config(st, servers)['outbounds'][1]['outbounds'] == [russia, italy, custom]
    st['_axiom'] = {'root': None}
    st['selected'] = russia
    proxy, auto, *_ = sbx.build_config(st, servers)['outbounds']
    assert proxy['outbounds'] == ['auto', russia, italy, custom] and proxy['default'] == russia
    assert auto['outbounds'] == [italy, custom]
    st['settings']['auto_exclude'] = 'Italy'
    assert sbx.build_config(st, servers)['outbounds'][1]['outbounds'] == [custom]
    st['settings']['auto_exclude'] = 'Italy|Other'
    assert sbx.build_config(st, servers)['outbounds'][1]['outbounds'] == [russia]
    st['settings']['auto_exclude'] = '.*'
    assert sbx.build_config(st, servers)['outbounds'][1]['outbounds'] == [italy, custom]


def test_profile_largest_group_and_detour(monkeypatch, app_directory):
    source = app_directory / 'profile.json'
    document = config(FRANCE, NETHERLANDS, TCP, 'chain')
    document['outbounds'][1]['detour'] = 'chain'
    document['outbounds'].extend([{'type': 'selector', 'tag': 'short', 'outbounds': [TCP]},
                                  {'type': 'selector', 'tag': 'long', 'outbounds': [NETHERLANDS, FRANCE]}])
    source.write_text(json.dumps(document))
    app = sbx.load_axiom_context()
    sbx.write_axiom_profile(app, name='Тест', local=source)
    st = state()
    st['_axiom'] = app
    servers = sbx.all_servers(st)
    assert next(server['outbound'] for server in servers if server['tag'] == NETHERLANDS)['detour'] == 'chain'
    assert list(sbx.profile_group(json.dumps(document))) == [NETHERLANDS, FRANCE]
    assert json.loads(sbx.profile_file(app, app['profiles'][0]['id']).read_text())['outbounds'][1]['detour'] == 'chain'


def test_app_profile_rejects_broken_detour(app_directory):
    source = app_directory / 'profile.json'
    document = config(NETHERLANDS)
    document['outbounds'][0]['detour'] = 'chain'
    source.write_text(json.dumps(document))
    app = sbx.load_axiom_context()
    sbx.write_axiom_profile(app, local=source)
    st = state()
    st['_axiom'] = app
    with pytest.raises(ValueError, match='не найден узел цепочки.*: chain'):
        sbx.all_servers(st)


@pytest.mark.parametrize('transport', ['http', 'ws', 'quic', 'grpc', 'httpupgrade'])
def test_sing_box_json_accepts_supported_transports(transport):
    entry = {'type': 'vless', 'transport': {'type': transport}}
    assert sbx.parse_subscription(json.dumps([{'tag': 'fixture', **entry}])) == (
        [('fixture', entry)], [], 'sing-box json')


@pytest.mark.parametrize('transport', [None, {}])
def test_sing_box_json_accepts_transport_without_type(transport):
    entry = {'type': 'vless', 'transport': transport}
    assert sbx.parse_subscription(json.dumps([entry])) == ([(None, entry)], [], 'sing-box json')


@pytest.mark.parametrize('transport, diagnostic', [
    ('xhttp', 'поле transport должно быть объектом'),
    ({'type': ''}, 'тип транспорта должен быть непустой строкой'),
    ({'type': None}, 'тип транспорта должен быть непустой строкой'),
    ({'type': ['ws']}, 'тип транспорта должен быть непустой строкой'),
    ({'type': 'other'}, 'транспорт other в sing-box не поддерживается'),
])
def test_sing_box_json_rejects_invalid_transport_without_tag(transport, diagnostic):
    entry = {'type': 'vless', 'transport': transport}
    assert sbx.parse_subscription(json.dumps([entry])) == ([], [f'vless: {diagnostic}'], 'sing-box json')


def test_app_profile_keeps_chain_that_sbx_filters(app_directory):
    source = app_directory / 'profile.json'
    document = config(NETHERLANDS, FRANCE, TCP)
    first, survivor, middle = document['outbounds']
    first['detour'] = TCP
    middle['detour'] = 'chain'
    document['outbounds'].append({
        'tag': 'chain', 'type': 'vless', 'server': 'chain.example', 'server_port': 443,
        'uuid': '00000000-0000-4000-8000-000000000001', 'transport': {'type': 'xhttp', 'path': '/vpn'},
    })
    body = json.dumps(document)
    source.write_text(body)
    items, errors, fmt = sbx.parse_subscription(body)
    assert [tag for tag, _ in items] == [survivor['tag']]
    assert fmt == 'sing-box json'
    assert errors == [
        'chain: транспорт xhttp в sing-box не поддерживается',
        f'{TCP}: detour ссылается на пропущенный узел chain',
        f'{NETHERLANDS}: detour ссылается на пропущенный узел {TCP}',
    ]
    app = sbx.load_axiom_context()
    sbx.write_axiom_profile(app, local=source)
    profile = app['profiles'][0]
    assert json.loads(sbx.profile_file(app, profile['id']).read_text(encoding='utf-8')) == document
    st = state()
    st['_axiom'] = app
    assert [server['tag'] for server in sbx.all_servers(st)] == [FRANCE]


def test_mixed_transport_profile_passes_sing_box_check(monkeypatch, app_directory):
    core = shutil.which(sbx.SING_BOX)
    if core is None:
        pytest.skip('sing-box не найден')
    monkeypatch.setattr(sbx, 'SING_BOX', core)
    source = Path(__file__).parent / 'fixtures/axiom-smoke.json'
    items, errors, fmt = sbx.parse_subscription(source.read_text(encoding='utf-8'))
    assert fmt == 'sing-box json'
    assert errors == ['SE.Sweden.VLESS.TCP.VPN: транспорт xhttp в sing-box не поддерживается']
    assert [entry['transport']['type'] for _, entry in items if 'transport' in entry] == ['ws', 'httpupgrade']
    app = sbx.load_axiom_context()
    sbx.write_axiom_profile(app, local=source)
    profile = app['profiles'][0]
    assert json.loads(sbx.profile_file(app, profile['id']).read_text(encoding='utf-8')) == json.loads(
        source.read_text(encoding='utf-8'))
    cached, _ = sbx.app_cache(app, profile)
    assert [(server['name'], server['outbound']) for server in cached] == items
    st = state()
    st['_axiom'] = app
    servers = sbx.all_servers(st)
    assert [server['tag'] for server in servers] == [tag for tag, _ in items]
    path = app_directory / 'sbx-config.json'
    path.write_text(json.dumps(sbx.build_config(st, servers, tun=False)), encoding='utf-8')
    ok, message = sbx.check_config(path)
    assert ok, message


def test_legacy_dispatch(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(sbx, 'CONF_DIR', tmp_path)
    monkeypatch.setattr(sbx, 'STATE_FILE', tmp_path / 'state.json')
    monkeypatch.setattr(sbx, 'SUBS_DIR', tmp_path / 'subs')
    monkeypatch.setattr(sbx.sys, 'argv', ['axiom.exe'])
    monkeypatch.setattr(sbx, 'load_axiom_context', lambda: {'root': None, 'profiles': []})
    monkeypatch.setattr(sbx, 'interactive', lambda: False)
    monkeypatch.setattr(sbx, 'run', lambda cmd, check=True, **kw: subprocess.CompletedProcess(cmd, 0, 'inactive\n', ''))
    calls = []
    monkeypatch.setattr(sbx, 'cmd_sub', lambda st, args: calls.append((args.action, args.name, args.url)))
    monkeypatch.setattr(sbx, 'cmd_use', lambda st, args: calls.append(('use', args.server)))
    monkeypatch.setattr(sbx, 'cmd_up', lambda st, args: calls.append(('up', args.force)))
    monkeypatch.setattr(sbx, 'cmd_down', lambda st, args: calls.append(('down',)))
    monkeypatch.setattr(sbx, 'cmd_self_update', lambda st, args: calls.append(('self-update', args.check)))
    monkeypatch.setattr(sbx, 'cmd_update', lambda st, args: calls.append(('sub update', args.quiet)))
    sbx.main(['import', 'https://example.test/one'])
    sbx.main(['connect', '0'])
    sbx.main(['disconnect'])
    sbx.main(['update', '--check'])
    sbx.main(['sub', 'update', '-q'])
    sbx.main(['version'])
    sbx.main(['guide', 'windows'])
    assert calls == [('add', 'example.test', 'https://example.test/one'), ('use', '0'), ('up', False),
                     ('down',), ('self-update', True), ('sub update', True)]
    assert 'axiom ' + sbx.__version__ in capsys.readouterr().out
    monkeypatch.setattr(sbx.sys, 'argv', ['sbx.py'])
    sbx.main(['update', '-q'])
    assert calls[-1] == ('sub update', True)


def test_local_import_uses_sbx_cache(monkeypatch, tmp_path):
    source = tmp_path / 'config with spaces.json'
    source.write_text(json.dumps(config(FRANCE)))
    monkeypatch.setattr(sbx, 'CONF_DIR', tmp_path)
    monkeypatch.setattr(sbx, 'STATE_FILE', tmp_path / 'state.json')
    monkeypatch.setattr(sbx, 'SUBS_DIR', tmp_path / 'subs')
    monkeypatch.setattr(sbx, 'apply', lambda st: None)
    st = state()
    sbx.cmd_import(st, argparse.Namespace(source=str(source)))
    assert sbx.load_state()['subs'] == [{'name': 'axiom', 'local_path': str(source)}]
    assert [server['tag'] for server in sbx.all_servers(st)] == [FRANCE]


def test_sbx_subscription_still_sends_hwid(monkeypatch):
    monkeypatch.setattr(sbx, 'hwid', lambda: 'fixture-hwid')

    def urlopen(request, **kwargs):
        assert request.get_header('X-hwid') == 'fixture-hwid'
        assert request.get_header('User-agent') == sbx.DEFAULT_STATE['settings']['ua']
        return response(config(FRANCE))

    monkeypatch.setattr(sbx.urllib.request, 'urlopen', urlopen)
    servers, _, _, _ = sbx.fetch_sub(state(), {'url': 'https://example.test/sub'})
    assert servers[0]['name'] == FRANCE
