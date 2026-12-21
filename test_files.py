#!/usr/bin/env python3
"""Look up and list test files from content.json, or generate large and filesystem edge-case files. Stdlib only; works with
just content.json next to it (generate needs nothing)."""
import argparse
import fnmatch
import gzip
import hashlib
import json
import os
import random
import sys
import zipfile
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


def size_label(size):
    """5368709120 -> 5GiB, 3000000 -> 3MB, 1000 -> 1KB, 1001 -> 1001B: for file names."""
    for unit, factor in (('GiB', 1024 ** 3), ('GB', 1000 ** 3), ('MiB', 1024 ** 2), ('MB', 1000 ** 2), ('KiB', 1024), ('KB', 1000)):
        if size >= factor and size % factor == 0:
            return f'{size // factor}{unit}'
    return f'{size}B'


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


# --- generate: large files and filesystem edge cases on demand, too big or too odd to keep in git
CHUNK = 1 << 20
FILLS = ('zero', 'random', 'offsets')


def chunks(size, fill, seed):
    """Yield the content in CHUNK pieces. offsets: 16-byte records '<hex offset>\\n', so any byte shows where it belongs."""
    rng, zeros, offset = random.Random(seed), bytes(CHUNK), 0
    while offset < size:
        n = min(CHUNK, size - offset)
        if fill == 'zero':
            yield zeros[:n]
        elif fill == 'random':
            yield rng.randbytes(n)
        else:
            first = offset - offset % 16
            text = ''.join(f'{o:015x}\n' for o in range(first, offset + n, 16)).encode()
            yield text[offset - first:offset - first + n]
        offset += n


class Generator:
    def __init__(self, out, force):
        self.out, self.force, self.results = Path(out), force, []
        self.out.mkdir(parents=True, exist_ok=True)

    def target(self, name):
        path = self.out / name
        if (path.exists() or path.is_symlink()) and not self.force:
            sys.exit(f'{path} exists: remove it or use --force')
        return path

    def done(self, path, note=''):
        self.results.append({'status': 'created', 'path': str(path), 'note': note})

    def attempt(self, name, action, note=''):
        """Create one edge case; the filesystem or OS may refuse it, which is reported, not fatal."""
        try:
            self.done(self.out / name, action() or note)
        except (OSError, NotImplementedError) as e:
            self.results.append({'status': 'skipped', 'path': str(self.out / name),
                                 'note': f'{type(e).__name__}: {e}'})


def write_sized(path, size, fill, sparse, seed):
    with open(path, 'wb') as f:
        if sparse:
            f.truncate(size)
        else:
            for chunk in chunks(size, fill, seed):
                f.write(chunk)


def gen_file(g, args):
    path = g.target(f'{size_label(args.size)}_{"sparse" if args.sparse else args.fill}.bin')
    write_sized(path, args.size, args.fill, args.sparse, args.seed)
    g.done(path, human(args.size))


def gen_boundaries(g, args):
    suffix = 'sparse' if args.sparse else args.fill
    for bits in args.bits or (31, 32):
        for delta, label in ((-1, 'minus1'), (0, ''), (1, 'plus1')):
            size = 2 ** bits + delta
            path = g.target(f'2pow{bits}{"_" + label if label else ""}_{suffix}.bin')
            write_sized(path, size, args.fill, args.sparse, 0)
            g.done(path, f'{size} bytes')


def gen_lines(g, args):
    path = g.target(f'lines_{args.count}x{args.length}.txt')
    with open(path, 'w', encoding='ascii', newline='\n') as f:
        for start in range(0, args.count, 10000):
            f.write(''.join(f'line {i + 1:>12}'.ljust(args.length - 1, '.') + '\n' for i in range(start, min(start + 10000, args.count))))
    g.done(path, f'{args.count} lines of {args.length} bytes')


def gen_long_line(g, args):
    path = g.target(f'long_line_{size_label(args.size)}.txt')
    with open(path, 'wb') as f:
        for chunk in chunks(args.size, 'offsets', 0):
            f.write(chunk.replace(b'\n', b' '))
    g.done(path, f'{human(args.size)}, no newline')


def gen_csv(g, args):
    path = g.target(f'rows_{args.rows}.csv')
    rng = random.Random(args.seed)
    with open(path, 'w', encoding='utf-8', newline='') as f:
        f.write('id,name,amount,created,comment\r\n')
        for start in range(0, args.rows, 10000):
            f.write(''.join(
                f'{i},name_{i:x},{rng.randint(-10 ** 6, 10 ** 6) / 100:.2f},2013-06-24T{i // 3600 % 24:02}:{i // 60 % 60:02}:{i % 60:02}Z,'
                f'"comma, ""quote"" and ø"\r\n' for i in range(start + 1, min(start + 10000, args.rows) + 1)))
    g.done(path, f'{args.rows} rows')


def gen_zip64(g, args):
    if args.large:
        path = g.target(f'zip64_entry_{size_label(args.large)}.zip')
        with zipfile.ZipFile(path, 'w', zipfile.ZIP_STORED) as z:
            info = zipfile.ZipInfo('large.bin', date_time=(2013, 6, 24, 12, 0, 0))
            with z.open(info, 'w', force_zip64=True) as entry:
                for chunk in chunks(args.large, 'offsets', 0):
                    entry.write(chunk)
        g.done(path, f'one stored entry of {human(args.large)}')
        return
    path = g.target(f'zip64_{args.entries}_entries.zip')
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_STORED) as z:
        for i in range(args.entries):
            z.writestr(zipfile.ZipInfo(f'{i // 1000:03}/{i:06}.txt', date_time=(2013, 6, 24, 12, 0, 0)), f'{i}\n')
    g.done(path, f'{args.entries} entries (zip64 above 65535)')


def gen_gzip_bomb(g, args):
    path = g.target(f'bomb_{size_label(args.size)}.gz')
    with open(path, 'wb') as raw, gzip.GzipFile(filename='', mode='wb', fileobj=raw, compresslevel=9, mtime=0) as f:
        for chunk in chunks(args.size, 'zero', 0):
            f.write(chunk)
    g.done(path, f'{human(path.stat().st_size)} -> {human(args.size)} of zeros')


def gen_many_files(g, args):
    root = g.target(f'many_files_{args.count}')
    for i in range(args.count):
        folder = root / f'{i // args.per_dir:05}'
        if i % args.per_dir == 0:
            folder.mkdir(parents=True, exist_ok=g.force)
        (folder / f'{i:08}.txt').write_text(f'{i}\n')
    g.done(root, f'{args.count} files, {args.per_dir} per folder')


def gen_deep_path(g, args):
    """Nest folders with dir_fd so the path can exceed PATH_MAX; stops at the first level the OS refuses."""
    root = g.target('deep_path')
    root.mkdir(exist_ok=g.force)
    name, length, depth = 'd' * args.name_length, len(str(root)), 0
    fd = os.open(root, os.O_RDONLY)
    try:
        while length < args.length:
            try:
                os.mkdir(name, dir_fd=fd)
            except FileExistsError:
                pass
            except OSError as e:
                g.results.append({'status': 'skipped', 'path': f'{root}/... depth {depth + 1}', 'note': f'{type(e).__name__}: {e}'})
                break
            child = os.open(name, os.O_RDONLY, dir_fd=fd)
            os.close(fd)
            fd, length, depth = child, length + 1 + len(name), depth + 1
        with os.fdopen(os.open('bottom.txt', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644, dir_fd=fd), 'w') as f:
            f.write(f'depth {depth}, path length {length + len("/bottom.txt")}\n')
            fd = None
    finally:
        if fd is not None:
            os.close(fd)
    g.done(root, f'depth {depth}, path length {length + len("/bottom.txt")}')


FS_EDGE_NAMES = {
    'name_255_bytes_ascii': 'a' * 251 + '.txt',
    'name_255_bytes_utf8': '\u00f8' * 125 + 'x.txt',
    'leading_dash': '-rf',
    'leading_space': ' leading_space.txt',
    'trailing_space': 'trailing_space.txt ',
    'trailing_dot': 'trailing_dot.',
    'dots_only': '...',
    'newline': 'new\nline.txt',
    'tab': 'tab\there.txt',
    'control_char': 'bell\x07.txt',
    'terminal_escape': '\x1b[31mred\x1b[0m.txt',
    'backslash': 'back\\slash.txt',
    'colon': 'colon:name.txt',
    'windows_forbidden': 'wild*card?<lt>|"quote".txt',
    'windows_reserved_con': 'CON',
    'windows_reserved_nul_ext': 'NUL.txt',
    'windows_reserved_com1': 'com1.log',
    'shell_metacharacters': '$(id)`id`;&|.txt',
    'url_encoded_traversal': '%2e%2e%2fetc%2fpasswd',
    'nfc': 'caf\u00e9.txt',
    'nfd_same_as_nfc': 'cafe\u0301.txt',
    'case_upper': 'README.txt',
    'case_lower_same_as_upper': 'readme.txt',
    'emoji': '\U0001f600.txt',
    'rtl_override': 'invoice_\u202etxt.exe',
    'zero_width_space': 'zero\u200bwidth.txt',
    'double_extension': 'report.pdf.exe',
    'hidden': '.hidden',
    'no_extension': 'no_extension',
    'empty': 'empty',
}
FS_EDGE_TIMES = {'mtime_epoch_0.txt': 0, 'mtime_before_1970.txt': -86400, 'mtime_after_y2038.txt': 2 ** 31,
                 'mtime_year_9999.txt': 253402300799}


def gen_fs_edge(g, args):
    """Every entry is created exclusively: on a case- or normalisation-insensitive filesystem the second name of a pair
    collides and is reported as skipped, as is anything else the OS refuses."""
    root = g.out / 'fs_edge'
    if root.exists():
        sys.exit(f'{root} exists, remove it first: chmod -R u+rwx {root} && rm -rf {root}')
    root.mkdir()
    g.out, outer = root, g.out

    def create(name, data=b'test_files\n', mode=0o644):
        fd = os.open(os.path.join(os.fsencode(root), name if isinstance(name, bytes) else os.fsencode(name)),
                     os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        with os.fdopen(fd, 'wb') as f:
            f.write(data)

    for name in FS_EDGE_NAMES.values():
        g.attempt(name, lambda name=name: create(name, b'' if name == 'empty' else b'test_files\n'))
    if sys.platform != 'win32':
        g.attempt(os.fsdecode(b'invalid_utf8_\xff.txt'), lambda: create(b'invalid_utf8_\xff.txt'))
    g.attempt('empty_dir', lambda: (root / 'empty_dir').mkdir())

    links = root / 'links'
    links.mkdir()
    for name, target in (('loop_a', 'loop_b'), ('loop_b', 'loop_a'), ('self', 'self'), ('dangling', 'does_not_exist'),
                         ('absolute_outside', '/etc/passwd'), ('relative_outside', '../../../../../../../../etc/passwd'),
                         ('dir_cycle', '.'), ('to_hidden', '../.hidden')):
        g.attempt(f'links/{name}', lambda name=name, target=target: os.symlink(target, links / name), f'-> {target}')
    g.attempt('hardlink_a', lambda: create('hardlink_a', b'same inode\n'))
    g.attempt('hardlink_b', lambda: os.link(root / 'hardlink_a', root / 'hardlink_b'), 'same inode as hardlink_a')
    if hasattr(os, 'mkfifo'):
        g.attempt('fifo', lambda: os.mkfifo(root / 'fifo'), 'reading it blocks')

    def with_mode(name, mode, folder):
        if folder:
            (root / name).mkdir()
            create(f'{name}/inside.txt')
        else:
            create(name)
        (root / name).chmod(mode)
    for name, mode, folder in (('mode_000', 0o000, False), ('mode_777', 0o777, False), ('setuid_setgid', 0o6755, False),
                               ('dir_sticky_1777', 0o1777, True), ('dir_without_execute', 0o600, True)):
        g.attempt(name, lambda name=name, mode=mode, folder=folder: with_mode(name, mode, folder), f'mode {mode:04o}')

    def with_mtime(name, seconds):
        create(name)
        os.utime(root / name, (seconds, seconds))
        stored = int(os.stat(root / name).st_mtime)
        return f'mtime {seconds}' + ('' if stored == seconds else f', stored as {stored}')
    for name, seconds in FS_EDGE_TIMES.items():
        g.attempt(name, lambda name=name, seconds=seconds: with_mtime(name, seconds))

    def sparse():
        with open(root / 'sparse_64MiB.bin', 'xb') as f:
            f.write(b'start\n')
            f.seek(64 * CHUNK - 4)
            f.write(b'end\n')
    g.attempt('sparse_64MiB.bin', sparse, '64 MiB, hole between start and end')
    g.out = outer
    g.results.append({'status': 'note', 'path': str(root), 'note': f'remove with: chmod -R u+rwx {root} && rm -rf {root}'})


def cmd_generate(args):
    g = Generator(args.output, args.force)
    args.func(g, args)
    if args.json:
        emit_json(g.results)
        return
    for r in g.results:
        print(f'{r["status"]:8} {r["path"]!r:60} {r["note"]}')
    if any(r['status'] == 'skipped' for r in g.results):
        print('skipped: refused by this OS or filesystem (that is the test result)', file=sys.stderr)


def add_generate(sub):
    p = sub.add_parser('generate', help='create large files or filesystem edge cases on demand (not in content.json)',
                       description='Create large files or filesystem edge cases in OUTPUT. Content is deterministic.')
    kinds = p.add_subparsers(dest='kind', required=True)

    def kind(name, func, help_text):
        k = kinds.add_parser(name, help=help_text)
        k.add_argument('-o', '--output', required=True, help='target folder, created if missing')
        k.add_argument('-f', '--force', action='store_true', help='overwrite existing output')
        k.set_defaults(func=func)
        return k

    k = kind('file', gen_file, 'one file of an exact size, e.g. 5GiB')
    k.add_argument('size', type=parse_size)
    k.add_argument('--fill', choices=FILLS, default='offsets', help='offsets: 16-byte "<hex offset>\\n" records (default)')
    k.add_argument('--sparse', action='store_true', help='only a hole: apparent size without disk use')
    k.add_argument('--seed', type=int, default=0)
    k = kind('boundaries', gen_boundaries, 'files of 2^BITS bytes -1, 0 and +1 for each --bits (default 31 and 32: about 18 GiB unless --sparse)')
    k.add_argument('--bits', type=int, action='append', choices=range(8, 41), metavar='{8..40}', help='repeatable; default 31 and 32')
    k.add_argument('--fill', choices=FILLS, default='offsets')
    k.add_argument('--sparse', action='store_true', help='only holes: apparent size without disk use')
    k = kind('lines', gen_lines, 'text file with COUNT lines')
    k.add_argument('count', type=int)
    k.add_argument('--length', type=int, default=32, help='bytes per line including newline')
    k = kind('long-line', gen_long_line, 'one line of SIZE without newline')
    k.add_argument('size', type=parse_size)
    k = kind('csv', gen_csv, 'CSV with ROWS rows, quoted fields, CRLF')
    k.add_argument('rows', type=int)
    k.add_argument('--seed', type=int, default=0)
    k = kind('zip64', gen_zip64, 'zip with more than 65535 entries, or one entry above 4 GiB with --large')
    k.add_argument('--entries', type=int, default=70000)
    k.add_argument('--large', type=parse_size, help='size of one stored entry, e.g. 4.1GiB')
    k = kind('gzip-bomb', gen_gzip_bomb, 'gzip of SIZE zeros (1GiB -> about 1 MiB)')
    k.add_argument('size', type=parse_size)
    k = kind('many-files', gen_many_files, 'COUNT small files')
    k.add_argument('count', type=int)
    k.add_argument('--per-dir', type=int, default=1000)
    k = kind('deep-path', gen_deep_path, 'nested folders until the path exceeds --length (PATH_MAX is 1024 on macOS, 4096 on Linux)')
    k.add_argument('--length', type=int, default=5000)
    k.add_argument('--name-length', type=int, default=100)
    kind('fs-edge', gen_fs_edge, 'awkward names, symlink loops and escapes, hardlink, FIFO, modes, mtimes, sparse file')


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
  %(prog)s verify
  %(prog)s generate file 5GiB -o /tmp/big     large files and filesystem edge cases: generate -h''')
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

    add_generate(sub)

    args = parser.parse_args()
    if args.command == 'generate':
        cmd_generate(args)
        return
    index = Index(args.content)
    commands = {'summary': cmd_summary, 'ls': cmd_ls, 'search': cmd_search, 'info': cmd_info, 'tree': cmd_tree,
                'stats': cmd_stats, 'identify': cmd_identify, 'verify': cmd_verify, None: cmd_summary}
    try:
        commands[args.command](index, args)
    except BrokenPipeError:
        sys.stderr.close()


if __name__ == '__main__':
    main()
