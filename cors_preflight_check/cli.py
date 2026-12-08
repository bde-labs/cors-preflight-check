import json
import sys
from .preflight import analyze, parse
from .safelist import token


def main(argv=None, stdout=None, stderr=None, opener=None):
    argv = sys.argv if argv is None else argv
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    try:
        args = list(argv[1:])
        as_json = bool(args and args[0] == '--json')
        if as_json:
            args.pop(0)
        if len(args) < 2 or args[0] != 'check' or args[1].startswith('-'):
            raise ValueError()
        path = args[1]
        rest = args[2:]
        needed = []
        if len(rest) % 2:
            raise ValueError()
        for i in range(0, len(rest), 2):
            name = rest[i + 1]
            if rest[i] != '--needs-header' or name.startswith('-') or not token(name) or name.lower() in needed:
                raise ValueError()
            needed.append(name.lower())
        if len(needed) > 32:
            raise ValueError()
        if opener is None:
            with open(path, 'rb') as source:
                data = source.read(65537)
        else:
            data = opener(path)
        report = analyze(parse(data), needed)
    except (OSError, UnicodeError, RecursionError, ValueError, TypeError):
        stderr.write('unreadable\n')
        return 2
    if as_json:
        stdout.write(json.dumps(report, ensure_ascii=True, separators=(',', ':')) + '\n')
    else:
        lines = ['needs-preflight: ' + ('yes' if report['needs_preflight'] else 'no'),
                 'reason: ' + report['reason'],
                 'unsafe-headers: ' + (','.join(report['unsafe_headers']) or '-'),
                 'readable: ' + (','.join(report['readable']) or '-')]
        findings = report['findings']
        lines.append('findings:' if findings else 'findings: none')
        for finding in findings:
            line = finding['level'] + ' ' + finding['code'] + ' where:' + finding['where']
            for key in ('name', 'method', 'status', 'seconds', 'cap', 'got', 'want'):
                if key in finding:
                    line += ' ' + key + ':' + finding[key]
            lines.append(line)
        stdout.write('\n'.join(lines) + '\n')
    return int(any(f['level'] == 'error' for f in report['findings']))
