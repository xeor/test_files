#!/usr/bin/env python3
# Git and patch test files from one small repository with fixed authors and dates (stdlib + git):
#   repo/          git bundle whose history holds a fake AWS key and password that a later commit removed
#   diff/          unified and context diff, git diff (rename, mode change, binary, delete), format-patch mbox,
#                  broken hunk header, path traversal patch
#   merge_conflict conflicted files in merge, diff3 and zdiff3 style, and a conflicted package.json
import difflib
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

code = Path(__file__).resolve().parent.parent
out = {name: code / name for name in ('repo', 'diff', 'merge_conflict')}
for d in out.values():
    d.mkdir(exist_ok=True)

work = Path(tempfile.mkdtemp(prefix='test_files_repo_', dir=os.environ.get('TMPDIR')))
ENV = {**os.environ, 'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_AUTHOR_NAME': 'Test Files',
       'GIT_AUTHOR_EMAIL': 'dev@test-files.example', 'GIT_COMMITTER_NAME': 'Test Files', 'GIT_COMMITTER_EMAIL': 'dev@test-files.example',
       'TZ': 'UTC'}
clock = iter(range(0, 100 * 3600, 3600))


def git(*args, check=True):
    stamp = f'@{1372075200 + next(clock)} +0000'  # 2013-06-24T12:00:00Z, one hour per git call
    env = {**ENV, 'GIT_AUTHOR_DATE': stamp, 'GIT_COMMITTER_DATE': stamp}
    result = subprocess.run(['git', *args], cwd=work, env=env, capture_output=True, text=True)
    if check and result.returncode:
        raise RuntimeError(f'git {" ".join(args)}: {result.stderr}')
    return result.stdout


def write(path, text, mode=None):
    target = work / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text) if isinstance(text, str) else target.write_bytes(text)
    if mode:
        target.chmod(mode)


APP_V1 = '''import configparser

config = configparser.ConfigParser()
config.read("config.ini")


def connect():
    database = config["database"]
    return f"postgresql://{database['user']}:{database['password']}@{database['host']}/app"


if __name__ == "__main__":
    print(connect())
'''
APP_V2 = APP_V1.replace('import configparser\n', 'import configparser\nimport os\n').replace(
    "{database['password']}", "{os.environ['DATABASE_PASSWORD']}")
CONFIG_SECRET = '''[database]
host = db.test-files.example
user = app
password = Sommer2013!

[aws]
aws_access_key_id = AKIAIOSFODNN7EXAMPLE
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
'''
CONFIG_CLEAN = '''[database]
host = db.test-files.example
user = app
; password: DATABASE_PASSWORD environment variable

[aws]
; credentials: instance profile
'''
PACKAGE = '{{\n  "name": "test-files-app",\n  "version": "{version}",\n  "dependencies": {{\n{deps}\n  }}\n}}\n'
PNG_1X1 = bytes.fromhex('89504e470d0a1a0a0000000d4948445200000001000000010806000000'
                        '1f15c4890000000d49444154789c63f8cfc0f01f0005000201a1f9f1a20000000049454e44ae426082')

git('init', '--quiet', '--template=', '--initial-branch=main', '.')
write('README.md', '# app\n\nSmall test repository from test_files.\n')
write('app.py', APP_V1)
write('config.ini', CONFIG_SECRET)
write('package.json', PACKAGE.format(version='1.0.0', deps='    "left-pad": "1.3.0"'))
git('add', '.')
git('commit', '--quiet', '-m', 'Initial commit')
write('config.ini', CONFIG_CLEAN)
write('app.py', APP_V2)
write('.gitignore', 'config.local.ini\n')
git('add', '.')
git('commit', '--quiet', '-m', 'Remove credentials from config', '-m', 'Password from the environment, AWS from the instance profile.')
git('tag', '-a', 'v1.0.0', '-m', 'Release 1.0.0')
base = git('rev-parse', 'HEAD').strip()

# feature and main change the same lines: merge conflicts
git('switch', '--quiet', '-c', 'feature')
write('app.py', APP_V2.replace('/app"', '/app?sslmode=require"').replace('    print(connect())', '    url = connect()\n    print("url:", url)'))
write('package.json', PACKAGE.format(version='1.1.0', deps='    "left-pad": "1.3.0",\n    "lodash": "4.17.21"'))
git('commit', '--quiet', '-am', 'Require TLS for the database')
git('switch', '--quiet', 'main')
write('app.py', APP_V2.replace('/app"', '/app?connect_timeout=5"').replace('    print(connect())', '    url = connect()\n    print(url, flush=True)'))
write('package.json', PACKAGE.format(version='1.0.1', deps='    "left-pad": "1.3.0",\n    "chalk": "5.3.0"'))
git('commit', '--quiet', '-am', 'Add a connect timeout')

for style in ('merge', 'diff3', 'zdiff3'):
    result = git('-c', f'merge.conflictStyle={style}', 'merge', '--no-edit', 'feature', check=False)
    shutil.copyfile(work / 'app.py', out['merge_conflict'] / f'app_conflict_{style}.py')
    if style == 'merge':
        shutil.copyfile(work / 'package.json', out['merge_conflict'] / 'package_conflict.json')
    git('merge', '--abort')

# refactor: rename with edit, new executable script, binary file, deleted file
git('switch', '--quiet', '-c', 'refactor', base)
git('mv', 'app.py', 'main.py')
write('main.py', APP_V2.replace('def connect():', 'def connect() -> str:'))
write('run.sh', '#!/bin/sh\nexec python3 main.py "$@"\n', 0o755)
write('logo.png', PNG_1X1)
git('rm', '--quiet', 'README.md')
git('add', '.')
git('commit', '--quiet', '-m', 'Rename app.py to main.py, add run.sh and logo')
(out['diff'] / 'git_rename_mode_binary_delete.diff').write_text(git('diff', '--binary', '-M', base, 'refactor'))
(out['diff'] / '0001-format-patch.patch').write_text(git('format-patch', '-1', '--stdout', '--binary', 'refactor'))
git('switch', '--quiet', 'main')

git('bundle', 'create', '--quiet', str(out['repo'] / 'secret_in_history.bundle'), '--all')
shutil.rmtree(work)

# Plain unified and context diffs of app.py v1 -> v2
OLD_DATE, NEW_DATE = '2013-06-24 12:00:00.000000000 +0000', '2013-06-24 13:00:00.000000000 +0000'
old, new = APP_V1.splitlines(keepends=True), APP_V2.splitlines(keepends=True)
unified = ''.join(difflib.unified_diff(old, new, 'a/app.py', 'b/app.py', OLD_DATE, NEW_DATE))
(out['diff'] / 'unified.diff').write_text(unified)
(out['diff'] / 'context.diff').write_text(''.join(difflib.context_diff(old, new, 'a/app.py', 'b/app.py', OLD_DATE, NEW_DATE)))
hunk = unified.splitlines(keepends=True)[2]
(out['diff'] / 'broken_hunk_header.diff').write_text(unified.replace(hunk, hunk.replace('@@ -1,', '@@ -1,4', 1), 1))
(out['diff'] / 'path_traversal.diff').write_text(
    'diff --git a/../../../tmp/test_files_patch_traversal b/../../../tmp/test_files_patch_traversal\n'
    'new file mode 100644\n--- /dev/null\n+++ b/../../../tmp/test_files_patch_traversal\n@@ -0,0 +1 @@\n'
    '+harmless: written outside the working tree by a patch tool that does not check paths\n'
    '--- /dev/null\n+++ /tmp/test_files_patch_absolute\n@@ -0,0 +1 @@\n'
    '+harmless: absolute target path\n')
