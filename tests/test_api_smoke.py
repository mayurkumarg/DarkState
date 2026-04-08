import json
import urllib.request
import urllib.error

BASE = 'http://localhost:8000'


def call(method, path, data=None):
    url = BASE + path
    if data is not None:
        data_bytes = json.dumps(data).encode('utf-8')
        req = urllib.request.Request(url, data=data_bytes, headers={'Content-Type':'application/json'}, method=method)
    else:
        req = urllib.request.Request(url, method=method)

    try:
        with urllib.request.urlopen(req, timeout=10) as res:
            return json.loads(res.read().decode())
    except urllib.error.HTTPError as e:
        body = e.read().decode()
        raise AssertionError(f'HTTP {e.code}: {body}')
    except Exception as e:
        raise


def test_end_to_end_smoke():
    # clear DB
    res = call('DELETE', '/graph/clear')
    assert 'status' in res and res['status'] == 'cleared'

    # create ScenarioA
    scenarioA = {
        'scenario_name': 'TestScenarioA',
        'nodes': [
            {'type': 'User', 'name': 'Alice'},
            {'type': 'Role', 'name': 'DevRole'},
        ],
        'relationships': [
            {'from': 'Alice', 'to': 'DevRole'},
        ]
    }
    res = call('POST', '/scenario/build', scenarioA)
    assert res.get('status') == 'scenario built'

    # create ScenarioB with overlapping role name
    scenarioB = {
        'scenario_name': 'TestScenarioB',
        'nodes': [
            {'type': 'User', 'name': 'Bob'},
            {'type': 'Role', 'name': 'DevRole'},
        ],
        'relationships': [
            {'from': 'Bob', 'to': 'DevRole'},
        ]
    }
    res = call('POST', '/scenario/build', scenarioB)
    assert res.get('status') == 'scenario built'

    # verify scenarios
    res = call('GET', '/scenarios')
    assert any(item[0] == 'TestScenarioA' for item in res.get('value', []))
    assert any(item[0] == 'TestScenarioB' for item in res.get('value', []))

    # fetch scenario A and B
    a = call('GET', '/scenario/TestScenarioA')
    b = call('GET', '/scenario/TestScenarioB')

    # ensure nodes are isolated per scenario
    assert any(n[0] == 'Alice' for n in a['nodes'])
    assert any(n[0] == 'Bob' for n in b['nodes'])

    # delete scenario A and ensure B remains
    res = call('DELETE', '/scenario/TestScenarioA')
    assert res.get('status') == 'scenario deleted'

    res = call('GET', '/scenarios')
    names = [r[0] for r in res.get('value', [])]
    assert 'TestScenarioA' not in names
    assert 'TestScenarioB' in names

    # final clear
    res = call('DELETE', '/graph/clear')
    assert res.get('status') == 'cleared'
