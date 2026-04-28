import json, urllib.request, urllib.error, time

BASE = 'http://localhost:8000'

def call(method, path, data=None):
    url = BASE + path
    try:
        if data is not None:
            data_bytes = json.dumps(data).encode('utf-8')
            req = urllib.request.Request(url, data=data_bytes, headers={'Content-Type':'application/json'}, method=method)
        else:
            req = urllib.request.Request(url, method=method)
        with urllib.request.urlopen(req, timeout=10) as res:
            print(path, res.read().decode())
    except urllib.error.HTTPError as e:
        print(path, 'HTTPError', e.code)
        try:
            print(e.read().decode())
        except:
            pass
    except Exception as e:
        print(path, 'ERROR', str(e))


print('1) Clear DB')
call('DELETE', '/graph/clear')

time.sleep(0.2)
print('\n2) Create ScenarioA')
scenarioA={
    'scenario_name':'ScenarioA',
    'nodes':[
        {'type':'User','name':'Alice'},
        {'type':'Role','name':'DevRole'},
        {'type':'Role','name':'AdminRole'},
    ],
    'relationships':[
        {'from':'Alice','to':'DevRole'},
        {'from':'DevRole','to':'AdminRole'},
    ]
}
call('POST','/scenario/build', scenarioA)

print('\n3) Create ScenarioB (overlaps DevRole)')
scenarioB={
    'scenario_name':'ScenarioB',
    'nodes':[
        {'type':'User','name':'Bob'},
        {'type':'Role','name':'AnalyticsRole'},
        {'type':'Role','name':'DevRole'},
    ],
    'relationships':[
        {'from':'Bob','to':'AnalyticsRole'},
        {'from':'AnalyticsRole','to':'DevRole'},
    ]
}
call('POST','/scenario/build', scenarioB)

print('\n4) List scenarios')
call('GET','/scenarios')

print('\n5) Get ScenarioA')
call('GET','/scenario/ScenarioA')

print('\n6) Get ScenarioB')
call('GET','/scenario/ScenarioB')

# print('\n7) Delete ScenarioA')
# call('DELETE','/scenario/ScenarioA')

# print('\n8) List scenarios after deletion')
# call('GET','/scenarios')

# print('\n9) Final clear')
# call('DELETE','/graph/clear')

# print('\n10) Verify scenarios empty')
# call('GET','/scenarios')
