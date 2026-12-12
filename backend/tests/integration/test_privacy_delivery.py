from __future__ import annotations

import hashlib
import json
from uuid import uuid4

import pytest

from test_sync_mask_and_sandbox import fake_onnx_pipeline  # noqa: F401


ROOT = '/api/v1/privacy'
PARENT = 'http://localhost:18200'


@pytest.fixture
def service(client, test_settings):
    login = client.post('/api/admin/auth/login', json={
        'username': test_settings.default_admin_username,
        'password': test_settings.default_admin_password,
    }).json()['data']
    admin = {'Authorization': 'Bearer ' + login['access_token']}
    key = client.post('/api/admin/api-keys', headers=admin, json={'key_name': 'eval'}).json()['data']
    created = client.post('/api/admin/applications', headers=admin, json={
        'name': '评测', 'preset': 'evaluation', 'api_key_id': key['id'],
    })
    assert created.status_code == 200, created.text
    return {'X-API-Key': key['plain_key']}, admin


def start(client, key):
    op = dict(operation_id=uuid4().hex, actor='u1', target='d1', purpose='append')
    reply = client.post(ROOT + '/start', headers=key, json=dict(op, parent_origin=PARENT))
    assert reply.status_code == 200, reply.text
    return op, {'Authorization': 'Bearer ' + reply.json()['data']['token'], 'X-Parent-Origin': PARENT}


def test_file_preview_claim_ack(client, service, fake_onnx_pipeline, isolated_dirs):
    key, admin = service
    op, widget = start(client, key)
    source = '问题,实际回答,备注\n张三去哪,张三去办理,私密备注\n'.encode()
    preview = client.post(ROOT + '/prepare?format=csv', content=source, headers=widget)
    assert preview.status_code == 200, preview.text
    data = preview.json()['data']
    assert data['checked'] == data['changed'] == 1 and data['replacements'] == 2
    assert '张三' not in preview.text and '私密备注' not in preview.text
    assert 'rows' not in data and len(data['preview']) == 1
    assert not list(isolated_dirs['tmp_uploads_dir'].iterdir())
    assert not list(isolated_dirs['artifacts_dir'].iterdir())
    request = dict(op, result_id=data['result_id'], skip_invalid=False)
    for field in ['actor', 'target', 'purpose']:
        wrong = dict(request, **{field: 'create'})
        assert client.post(ROOT + '/claim', headers=key, json=wrong).status_code == 403
    for _ in range(2):
        result = client.post(ROOT + '/claim', headers=key, json=request).json()['data']
        body = json.dumps(data['preview'], ensure_ascii=False, sort_keys=True, separators=(',', ':'))
        assert result['rows'] == data['preview']
        assert result['sha256'] == hashlib.sha256(body.encode()).hexdigest()
    ack = dict(operation_id=op['operation_id'], result_id=data['result_id'])
    for _ in range(2):
        assert client.post(ROOT + '/ack', headers=key, json=ack).json()['data']['ok']
    assert client.post(ROOT + '/claim', headers=key, json=request).status_code == 410
    summary = client.get('/api/admin/applications', headers=admin).json()['data']
    assert summary['checked'] == summary['changed'] == summary['imported'] == 1
