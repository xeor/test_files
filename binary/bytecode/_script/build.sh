#!/bin/sh
# Java via mise (temurin), Python .pyc for the running interpreter, Lua 5.4 bytecode
set -eu
cd "$(dirname "$0")/.."
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT

mise exec java@temurin-25 -- javac --release 8 -d "$build" _source/Hello.java
cp "$build/Hello.class" Hello_java8.class
printf 'Main-Class: Hello\n' > "$build/manifest.txt"
touch -t 201306240000 "$build/Hello.class"
(cd "$build" && mise exec java@temurin-25 -- jar --create --file hello.jar --manifest manifest.txt --date 2013-06-24T00:00:00Z Hello.class)
cp "$build/hello.jar" hello.jar
mise exec java@temurin-25 -- javac --release 25 -d "$build" _source/Hello.java
cp "$build/Hello.class" Hello_java25.class

python3 - <<'PY'
import py_compile, sys
py_compile.compile('_source/hello.py', cfile=f'hello.cpython-{sys.version_info.major}{sys.version_info.minor}.pyc', invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)
PY
version=$(luac -v | awk '{split($2, v, "."); print v[1] v[2]}')
luac -s -o "hello_lua$version.luac" _source/hello.lua
