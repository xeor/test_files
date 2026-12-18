#!/usr/bin/env python3
"""Look up and list test files from content.json. Stdlib only; works with just content.json next to it."""
import argparse
import fnmatch
import hashlib
import json
import os
import sys
from collections import Counter
from pathlib import Path

CONTENT = 'content.json'


def load(path):
    try:
        with open(path, encoding='utf-8') as f:
            return json.load(f)
    except FileNotFoundError:
        sys.exit(f'{path} not found: put {CONTENT} next to this script, or use --content or $TEST_FILES_CONTENT')


def human(size):
    for unit in ('B', 'KiB', 'MiB', 'GiB'):
        if size < 1024 or unit == 'GiB':
            return f'{size:.0f} {unit}' if unit == 'B' else f'{size:.1f} {unit}'
        size /= 1024


def parse_size(text):
    units = {'': 1, 'B': 1, 'K': 1024, 'KB': 1000, 'KIB': 1024, 'M': 1024 ** 2, 'MB': 1000 ** 2, 'MIB': 1024 ** 2,
             'G': 1024 ** 3, 'GB': 1000 ** 3, 'GIB': 1024 ** 3}
    number = text.rstrip('BbKkMmGgIi')
    unit = text[len(number):].upper()
    if unit not in units:
        raise argparse.ArgumentTypeError(f'unknown size unit in {text!r}')
    return int(float(number) * units[unit])


class Index:
    def __init__(self, content_path):
        self.content_path = Path(content_path).resolve()
        self.root = self.content_path.parent
        data = load(self.content_path)
        self.meta = {k: v for k, v in data.items() if k != 'files'}
        self.files = data['files']

    def select(self, args):
        globs = getattr(args, 'patterns', None) or []
        result = []
        for path, item in self.files.items():
            if globs and not any(fnmatch.fnmatch(path, g) or fnmatch.fnmatch(path, g.rstrip('/') + '/*')
                                 or path.startswith(g.rstrip('/') + '/') for g in globs):
                continue
            if args.category and not (item['category'] == args.category or item['category'].startswith(args.category + '/')):
                continue
            if args.expect and item['expect'] != args.expect:
                continue
            if args.tag and not set(args.tag) <= set(item['tags']):
                continue
            if args.mime and not fnmatch.fnmatch(item['mime'], args.mime if '*' in args.mime else f'*{args.mime}*'):
                continue
            if args.ext and item['extension'] != args.ext.lower().lstrip('.'):
                continue
            if args.password and 'password' not in item:
                continue
            if args.min_size is not None and item['size'] < args.min_size:
                continue
            if args.max_size is not None and item['size'] > args.max_size:
                continue
            terms = getattr(args, 'terms', None) or []
            if terms:
                haystack = ' '.join([path, item['description'], item['format'], item['mime'], ' '.join(item['tags'])]).lower()
                if not all(t.lower() in haystack for t in terms):
                    continue
            result.append((path, item))
        return result

    def resolve(self, name):
        """Map a path argument (relative, absolute or a glob) to content.json keys."""
        candidate = Path(name)
        if candidate.is_absolute() or candidate.exists():
            try:
                name = str(candidate.resolve().relative_to(self.root))
            except ValueError:
                pass
        if name in self.files:
            return [name]
        return [p for p in self.files if fnmatch.fnmatch(p, name)]


def emit_json(obj):
    json.dump(obj, sys.stdout, indent=1, ensure_ascii=False)
    print()


def print_rows(index, rows, args):
    if args.json:
        emit_json({p: i for p, i in rows})
        return
    end = '\0' if args.print0 else '\n'
    for path, item in rows:
        shown = str(index.root / path) if args.absolute else path
        if args.long:
            extra = f"  [{item['password']}]" if 'password' in item else ''
            print(f"{item['expect']:<7} {human(item['size']):>10}  {item['mime']:<32} {shown}{extra}", end=end)
        else:
            print(shown, end=end)


def cmd_summary(index, args):
    files = index.files
    by_top = Counter(p.split('/')[0] for p in files)
    size_top = Counter()
    for p, i in files.items():
        size_top[p.split('/')[0]] += i['size']
    if args.json:
        emit_json({'files': len(files), 'size': sum(i['size'] for i in files.values()),
                   'expect': Counter(i['expect'] for i in files.values()),
                   'categories': {k: {'files': v, 'size': size_top[k]} for k, v in sorted(by_top.items())}})
        return
    print(f"{len(files)} files, {human(sum(i['size'] for i in files.values()))}  ({index.content_path})")
    print('expect: ' + ', '.join(f'{k} {v}' for k, v in Counter(i['expect'] for i in files.values()).most_common()))
    print(f"default password: {index.meta.get('default_password')}\n")
    for top, count in sorted(by_top.items()):
        desc = index.meta.get('categories', {}).get(top, '')
        print(f'{top:<20} {count:>5} {human(size_top[top]):>10}  {desc}')


def cmd_ls(index, args):
    print_rows(index, index.select(args), args)


def cmd_info(index, args):
    found = {}
    for name in args.paths:
        matches = index.resolve(name)
        if not matches:
            print(f'not in {CONTENT}: {name}', file=sys.stderr)
        for m in matches:
            found[m] = index.files[m]
    if args.json:
        emit_json(found)
    else:
        for path, item in found.items():
            print(path)
            on_disk = index.root / path
            for key in ('description', 'category', 'expect', 'tags', 'password', 'mime', 'format', 'size', 'sha256', 'generator'):
                if key not in item:
                    continue
                value = item[key]
                if key == 'size':
                    value = f'{value} ({human(value)})'
                elif key == 'category':
                    value = f"{value} - {index.meta.get('categories', {}).get(value, '')}"
                elif key == 'expect':
                    value = f"{value} - {index.meta.get('expect', {}).get(value, '')}"
                elif isinstance(value, list):
                    value = ', '.join(value) or '-'
                print(f'  {key:<12} {value}')
            print(f"  {'on disk':<12} {on_disk if on_disk.exists() else 'no'}\n")
    if not found:
        sys.exit(1)


def cmd_search(index, args):
    print_rows(index, index.select(args), args)


def cmd_tree(index, args):
    prefix = (args.prefix or '').strip('/')
    depth = args.depth
    counts, sizes = Counter(), Counter()
    for path, item in index.files.items():
        if prefix and not path.startswith(prefix + '/'):
            continue
        parts = path.split('/')[:-1]
        base = len(prefix.split('/')) if prefix else 0
        for n in range(base + 1, min(len(parts), base + depth) + 1):
            key = '/'.join(parts[:n])
            counts[key] += 1
            sizes[key] += item['size']
    if args.json:
        emit_json({k: {'files': counts[k], 'size': sizes[k]} for k in sorted(counts)})
        return
    base = len(prefix.split('/')) if prefix else 0
    for key in sorted(counts):
        level = key.count('/') + 1 - base
        name = key.split('/')[-1]
        desc = index.meta.get('categories', {}).get(key, '')
        print(f"{'  ' * (level - 1)}{name + '/':<{34 - 2 * (level - 1)}} {counts[key]:>5} {human(sizes[key]):>10}  {desc}")


def cmd_stats(index, args):
    rows = index.select(args)
    field = args.field
    counter = Counter()
    for _, item in rows:
        values = item.get(field, [])
        for value in values if isinstance(values, list) else [values]:
            counter[value or '(none)'] += 1
    if args.json:
        emit_json(dict(counter.most_common()))
        return
    for value, count in counter.most_common():
        print(f'{count:>6}  {value}')


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            digest.update(block)
    return digest.hexdigest()


def cmd_identify(index, args):
    by_hash = {}
    for path, item in index.files.items():
        by_hash.setdefault(item['sha256'], []).append(path)
    result = {}
    for name in args.files:
        try:
            result[name] = by_hash.get(sha256_file(name), [])
        except (FileNotFoundError, IsADirectoryError, PermissionError) as err:
            print(f'{name}: {err.strerror}', file=sys.stderr)
            result[name] = None
    if args.json:
        emit_json(result)
    else:
        for name, matches in result.items():
            if matches is not None:
                print(f"{name}: {', '.join(matches) if matches else 'unknown'}")
    if not all(result.values()):
        sys.exit(1)


def cmd_verify(index, args):
    missing, changed = [], []
    for path, item in index.files.items():
        target = index.root / path
        if not target.is_file():
            missing.append(path)
        elif target.stat().st_size != item['size'] or (not args.quick and sha256_file(target) != item['sha256']):
            changed.append(path)
    known = set(index.files)
    extra = []
    for dirpath, dirnames, filenames in os.walk(index.root):
        rel = Path(dirpath).relative_to(index.root)
        dirnames[:] = [d for d in dirnames if not d.startswith(('_', '.git')) and d not in ('node_modules', 'target', '.base-state')]
        for f in filenames:
            p = str(rel / f) if str(rel) != '.' else f
            if p not in known and str(rel) != '.' and f != '.DS_Store':
                extra.append(p)
    report = {'missing': missing, 'changed': changed, 'not_in_content': sorted(extra)}
    if args.json:
        emit_json(report)
    else:
        for key, paths in report.items():
            for p in paths:
                print(f'{key}: {p}')
        print(f"{len(index.files)} checked: {len(missing)} missing, {len(changed)} changed, {len(extra)} not in {CONTENT}",
              file=sys.stderr)
    if missing or changed:
        sys.exit(1)


def add_filters(p):
    p.add_argument('-c', '--category', help='category prefix, e.g. image or crypto/token')
    p.add_argument('-e', '--expect', choices=['valid', 'broken', 'hostile'])
    p.add_argument('-t', '--tag', action='append', help='require tag (repeatable)')
    p.add_argument('-m', '--mime', help='MIME substring or glob, e.g. image/ or "audio/*"')
    p.add_argument('-x', '--ext', help='file extension')
    p.add_argument('-p', '--password', action='store_true', help='only password-protected files')
    p.add_argument('--min-size', type=parse_size, help='e.g. 1K, 1MB, 1MiB')
    p.add_argument('--max-size', type=parse_size)


def add_output(p):
    p.add_argument('-l', '--long', action='store_true', help='show expect, size and MIME type')
    p.add_argument('-a', '--absolute', action='store_true', help='print absolute paths')
    p.add_argument('-0', '--print0', action='store_true', help='NUL-separated output for xargs -0')


def main():
    default_content = os.environ.get('TEST_FILES_CONTENT') or str(Path(__file__).resolve().parent / CONTENT)
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter, epilog='''
examples:
  %(prog)s                              summary
  %(prog)s tree image -d 3              folders with counts and sizes
  %(prog)s ls -e hostile -t path_traversal -l
  %(prog)s ls -m image/ -a -0 | xargs -0 identify
  %(prog)s search jwt expired
  %(prog)s info crypto/token/jwt_rs256.jwt
  %(prog)s stats mime -c sound
  %(prog)s identify ~/Downloads/suspicious.zip
  %(prog)s verify''')
    parser.add_argument('--content', default=default_content, help=f'path to {CONTENT} (default: next to this script)')
    parser.add_argument('-j', '--json', action='store_true', help='JSON output')
    sub = parser.add_subparsers(dest='command')

    sub.add_parser('summary', help='counts and sizes per top-level folder')

    p = sub.add_parser('ls', help='list files, filtered')
    p.add_argument('patterns', nargs='*', help='folder or glob, e.g. image/type or "*.png"')
    add_filters(p)
    add_output(p)

    p = sub.add_parser('search', help='files whose path, description, format, MIME type or tags contain all terms')
    p.add_argument('terms', nargs='+')
    add_filters(p)
    add_output(p)

    p = sub.add_parser('info', help='everything known about files (path, absolute path or glob)')
    p.add_argument('paths', nargs='+')

    p = sub.add_parser('tree', help='folder tree with counts and sizes')
    p.add_argument('prefix', nargs='?')
    p.add_argument('-d', '--depth', type=int, default=2)

    p = sub.add_parser('stats', help='count files per field value')
    p.add_argument('field', choices=['mime', 'extension', 'expect', 'tags', 'category', 'format'])
    add_filters(p)

    p = sub.add_parser('identify', help='look up arbitrary files by sha256')
    p.add_argument('files', nargs='+')

    p = sub.add_parser('verify', help=f'compare files on disk with {CONTENT}')
    p.add_argument('-q', '--quick', action='store_true', help='compare sizes only')

    args = parser.parse_args()
    index = Index(args.content)
    commands = {'summary': cmd_summary, 'ls': cmd_ls, 'search': cmd_search, 'info': cmd_info, 'tree': cmd_tree,
                'stats': cmd_stats, 'identify': cmd_identify, 'verify': cmd_verify, None: cmd_summary}
    try:
        commands[args.command](index, args)
    except BrokenPipeError:
        sys.stderr.close()


if __name__ == '__main__':
    main()
