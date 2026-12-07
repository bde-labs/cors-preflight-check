import re

TOKEN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")


def token(value, limit=128):
    return 0 < len(value) <= limit and TOKEN.fullmatch(value) is not None


def normalize(method):
    return method.upper() if method.lower() in ('delete', 'get', 'head', 'options', 'post', 'put') else method


def safe(name, value):
    if len(value.encode('utf-8')) > 128:
        return False
    if name in ('accept', 'content-type'):
        if any((ord(c) < 32 and c != '\t') or ord(c) == 127 or c in '"():<>?@[\\]{}' for c in value):
            return False
        if name == 'accept':
            return True
        return re.fullmatch(r"(?:application/x-www-form-urlencoded|multipart/form-data|text/plain)(?:;[ \t]*[!#$%&'*+.^_`|~0-9A-Za-z-]+=[!#$%&'*+.^_`|~0-9A-Za-z-]+)*", value, re.I) is not None
    if name in ('accept-language', 'content-language'):
        return re.fullmatch(r'[0-9A-Za-z *,.;=\-]*', value) is not None
    if name == 'range':
        match = re.fullmatch(r'bytes=([0-9]{1,15})-([0-9]{0,15})', value)
        return bool(match and (not match[2] or int(match[1]) <= int(match[2])))
    return False


def unsafe_names(headers):
    unsafe, potential, total = set(), set(), 0
    for name, value in headers:
        name = name.lower()
        if safe(name, value):
            potential.add(name)
            total += len(value.encode('utf-8'))
        else:
            unsafe.add(name)
    if total > 1024:
        unsafe.update(potential)
    return sorted(unsafe)
