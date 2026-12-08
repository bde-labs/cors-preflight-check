import re
from .safelist import normalize, token, unsafe_names


def parse(data):
    if isinstance(data, bytes):
        if len(data) > 65536:
            raise ValueError()
        data = data.decode('utf-8')
    if not isinstance(data, str) or len(data.encode('utf-8')) > 65536 or not data or data.startswith('\ufeff') or any(ord(c) > 255 or c in '\r\x00' for c in data):
        raise ValueError()
    if not data.endswith('\n') or data.endswith('\n\n'):
        raise ValueError()
    lines = data[:-1].split('\n')
    if any(len(line.encode('utf-8')) > 4096 for line in lines):
        raise ValueError()
    blocks = data[:-1].split('\n\n')
    names = [block.split('\n')[0] for block in blocks]
    if names not in (['request', 'response'], ['request', 'preflight', 'response']):
        raise ValueError()
    result = {}
    allowed = {'request': {'method', 'url', 'origin', 'credentials'}, 'preflight': {'status', 'request-method', 'request-headers'}, 'response': {'status'}}
    for name, block in zip(names, blocks):
        fields, headers = {}, []
        for line in block.split('\n')[1:]:
            if ':' not in line:
                raise ValueError()
            key, value = line.split(':', 1)
            if value.startswith(' '):
                value = value[1:]
            if key == 'header':
                if ':' not in value:
                    raise ValueError()
                header, value = value.split(':', 1)
                if value.startswith(' '):
                    value = value[1:]
                if not token(header) or len(value.encode('utf-8')) > 2048:
                    raise ValueError()
                headers.append((header.lower(), value))
                if len(headers) > 64:
                    raise ValueError()
            else:
                if key not in allowed[name] or key in fields or not value or value.strip(' \t') != value:
                    raise ValueError()
                fields[key] = value
        fields['headers'] = headers
        result[name] = fields
    req = result['request']
    if not {'method', 'url', 'origin', 'credentials'} <= req.keys() or not token(req['method'], 64) or req['credentials'] not in ('omit', 'include'):
        raise ValueError()
    if len(req['url']) > 2048 or not req['url'].startswith(('http://', 'https://')) or any(c in req['url'] for c in ' \t'):
        raise ValueError()
    if len(req['origin']) > 256 or any(c in req['origin'] for c in ' \t,') or not (req['origin'] == 'null' or req['origin'].startswith(('http://', 'https://'))):
        raise ValueError()
    for name in names[1:]:
        block = result[name]
        if not re.fullmatch(r'[0-9]{3}', block.get('status', '')):
            raise ValueError()
    if 'preflight' in result:
        pre = result['preflight']
        if 'request-method' in pre and not token(pre['request-method'], 64):
            raise ValueError()
        if 'request-headers' in pre:
            items = split_list([pre['request-headers']])
            if items is None:
                raise ValueError()
    return result


def values(block, name):
    return [v for n, v in block['headers'] if n == name]


def split_list(fields):
    items = [item.strip(' \t') for field in fields for item in field.split(',')]
    items = [item for item in items if item]
    return items if all(token(item) for item in items) else None


def analyze(exchange, needed):
    req, response = exchange['request'], exchange['response']
    method = normalize(req['method'])
    unsafe = unsafe_names(req['headers'])
    method_bad = method not in ('GET', 'HEAD', 'POST')
    reason = 'method+header' if method_bad and unsafe else 'method' if method_bad else 'header' if unsafe else 'none'
    findings = []
    def add(level, code, where, **extra):
        findings.append(dict(level=level, code=code, where=where, **extra))
    def cors(block, where):
        origins = values(block, 'access-control-allow-origin')
        acao = ', '.join(origins)
        creds = ', '.join(values(block, 'access-control-allow-credentials'))
        if not origins:
            add('error', 'acao-missing', where)
        else:
            if len(origins) > 1 or ',' in acao:
                add('error', 'acao-list', where)
            if acao == 'null':
                add('warn', 'acao-null', where)
            if not (acao == '*' and req['credentials'] == 'omit'):
                if acao != req['origin']:
                    add('error', 'acao-mismatch', where)
                elif req['credentials'] == 'include' and creds != 'true':
                    add('error', 'credentials-not-true', where)
        if len(origins) == 1 and acao == '*' and creds == 'true':
            add('warn', 'wildcard-credentials', where)
        if where == 'response' and len(origins) == 1 and ',' not in acao and acao not in ('*', 'null'):
            vary = split_list(values(block, 'vary'))
            if vary is None or 'origin' not in [v.lower() for v in vary]:
                add('warn', 'vary-origin', where)
    pre = exchange.get('preflight')
    if pre is None and reason != 'none':
        add('error', 'preflight-missing', 'request')
    if pre is not None:
        if 'request-method' not in pre:
            add('error', 'request-method-missing', 'preflight')
        elif normalize(pre['request-method']) != method:
            add('error', 'request-method-differ', 'preflight')
        got = sorted(set(x.lower() for x in (split_list([pre.get('request-headers', '')]) or [])))
        if got != unsafe:
            add('error', 'request-headers-differ', 'preflight', got=','.join(got) or '-', want=','.join(unsafe) or '-')
        before = len(findings)
        cors(pre, 'preflight')
        cors_error = any(f['level'] == 'error' for f in findings[before:])
        if not 200 <= int(pre['status']) <= 299:
            add('error', 'preflight-status', 'preflight', status=pre['status'])
        elif not cors_error:
            methods = split_list(values(pre, 'access-control-allow-methods'))
            headers = split_list(values(pre, 'access-control-allow-headers'))
            if methods is None:
                add('error', 'allow-methods-bad', 'preflight')
            if headers is None:
                add('error', 'allow-headers-bad', 'preflight')
            if methods is not None and headers is not None:
                headers = [h.lower() for h in headers]
                if method_bad and method not in methods and not ('*' in methods and req['credentials'] == 'omit'):
                    add('error', 'method-not-allowed', 'preflight', method=method)
                elif 'authorization' in unsafe and 'authorization' not in headers:
                    add('error', 'authorization-not-named', 'preflight')
                else:
                    missing = [n for n in unsafe if n not in headers and not (n != 'authorization' and '*' in headers and req['credentials'] == 'omit')]
                    for name in missing:
                        add('error', 'header-not-allowed', 'preflight', name=name)
                    if not missing:
                        ages = values(pre, 'access-control-max-age')
                        if len(ages) != 1 or not re.fullmatch(r'[0-9]{1,10}', ages[0]):
                            add('note', 'max-age-default', 'preflight', seconds='5')
                        else:
                            seconds = str(int(ages[0]))
                            for code, cap in (('max-age-chromium', 7200), ('max-age-firefox', 86400)):
                                if int(seconds) > cap:
                                    add('note', code, 'preflight', seconds=seconds, cap=str(cap))
    cors(response, 'response')
    exposed = split_list(values(response, 'access-control-expose-headers'))
    if exposed is None:
        add('warn', 'expose-bad', 'response')
        exposed = []
    exposed = [x.lower() for x in exposed]
    safe = {'cache-control', 'content-language', 'content-length', 'content-type', 'expires', 'last-modified', 'pragma'}
    readable = sorted({n for n, _ in response['headers'] if n not in ('set-cookie', 'set-cookie2') and (n in safe or n in exposed or ('*' in exposed and req['credentials'] == 'omit'))})
    for name in sorted(needed):
        if name not in readable:
            add('error', 'needs-header', 'response', name=name)
    order = {'request': 0, 'preflight': 1, 'response': 2, 'error': 0, 'warn': 1, 'note': 2}
    findings.sort(key=lambda f: (order[f['where']], order[f['level']], f['code'], f.get('name', ''), f.get('method', ''), str(f)))
    return dict(needs_preflight=reason != 'none', reason=reason, unsafe_headers=unsafe, readable=readable, findings=findings)
