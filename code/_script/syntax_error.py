#!/usr/bin/env python3
# One small file per language (code/countryinfo languages) with exactly one syntax error, and expected.json with the line
# of the mistake, what is wrong and a command that reports it. Parsers may report the error on a later line (often EOF).
import json
from pathlib import Path

out = Path(__file__).resolve().parent.parent / 'syntax_error'
out.mkdir(exist_ok=True)

# language: (file, line of the mistake, error, check command, source)
FILES = {
    'bash': ('syntax_error.bash', 3, 'if without fi', 'bash -n {file}', '''#!/usr/bin/env bash
greet() {
  if [ -n "$1" ]; then
    echo "Hello, $1"
}
greet world
'''),
    'c': ('syntax_error.c', 4, 'missing semicolon', 'cc -fsyntax-only {file}', '''#include <stdio.h>

static void greet(const char *name) {
    printf("Hello, %s\\n", name)
}

int main(void) {
    greet("world");
    return 0;
}
'''),
    'clojure': ('syntax_error.clj', 1, 'unbalanced parentheses: defn not closed', 'clojure -M -e \'(load-file "{file}")\'', '''(defn greet [name]
  (println (str "Hello, " name))

(greet "world")
'''),
    'cpp': ('syntax_error.cpp', 6, 'missing semicolon after struct definition', 'c++ -fsyntax-only {file}', '''#include <iostream>
#include <string>

struct Greeter {
    void greet(const std::string &name) { std::cout << "Hello, " << name << '\\n'; }
}

int main() {
    Greeter{}.greet("world");
}
'''),
    'csharp': ('syntax_error.cs', 5, 'missing closing parenthesis', 'dotnet build', '''using System;

class Program
{
    static void Greet(string name) => Console.WriteLine($"Hello, {name}";

    static void Main() => Greet("world");
}
'''),
    'dart': ('syntax_error.dart', 6, 'list literal closed with ; instead of ]', 'dart analyze {file}', '''void greet(String name) {
  print('Hello, $name');
}

void main() {
  final names = ['world', 'there';
  names.forEach(greet);
}
'''),
    'elixir': ('syntax_error.exs', 3, 'parenthesis not closed', 'elixir {file}', '''defmodule Greeter do
  def greet(name) do
    IO.puts("Hello, #{name}"
  end
end

Greeter.greet("world")
'''),
    'erlang': ('syntax_error.erl', 5, 'function clause ends with , instead of .', 'erlc {file}', '''-module(syntax_error).
-export([greet/1, main/0]).

greet(Name) ->
    io:format("Hello, ~s~n", [Name]),

main() ->
    greet("world").
'''),
    'fish': ('syntax_error.fish', 1, 'function without end (the end closes the if)', 'fish --no-execute {file}', '''function greet
    if test -n "$argv[1]"
        echo "Hello, $argv[1]"
end

greet world
'''),
    'fortran': ('syntax_error.f90', 4, 'unterminated character literal', 'gfortran -fsyntax-only {file}', '''program syntax_error
  implicit none
  character(len=5) :: name = 'world'
  print *, 'Hello, // name
end program syntax_error
'''),
    'go': ('syntax_error.go', 6, 'opening brace on its own line (semicolon inserted after the signature)', 'gofmt -e {file}', '''package main

import "fmt"

func greet(name string)
{
	fmt.Println("Hello,", name)
}

func main() {
	greet("world")
}
'''),
    'haskell': ('syntax_error.hs', 5, 'let binding without =', 'ghc -fno-code {file}', '''module Main where

main :: IO ()
main = do
  let name "world"
  putStrLn ("Hello, " ++ name)
'''),
    'java': ('SyntaxError.java', 5, 'extra closing brace ends the class early', 'javac -d /tmp {file}', '''public class SyntaxError {
    static void greet(String name) {
        System.out.println("Hello, " + name);
    }
    }

    public static void main(String[] args) {
        greet("world");
    }
}
'''),
    'javascript': ('syntax_error.mjs', 1, 'function body not closed', 'node --check {file}', '''function greet(name) {
  console.log(`Hello, ${name}`);

greet("world");
'''),
    'julia': ('syntax_error.jl', 2, 'unbalanced parenthesis in string interpolation', 'julia {file}', '''function greet(name)
    println("Hello, $(name")
end

greet("world")
'''),
    'kotlin': ('syntax_error.kt', 2, 'string template ${ not closed', 'kotlinc {file}', '''fun greet(name: String) {
    println("Hello, ${name")
}

fun main() = greet("world")
'''),
    'lua': ('syntax_error.lua', 2, 'if without then', 'luac -p {file}', '''local function greet(name)
  if name ~= ""
    print("Hello, " .. name)
  end
end

greet("world")
'''),
    'nim': ('syntax_error.nim', 2, 'parenthesis not closed', 'nim check {file}', '''proc greet(name: string) =
  echo("Hello, ", name
  echo "done"

greet("world")
'''),
    'ocaml': ('syntax_error.ml', 5, 'dangling in at end of file', 'ocamlc -stop-after parsing {file}', '''let greet name = print_endline ("Hello, " ^ name)

let () =
  greet "world";
  greet "there" in
'''),
    'perl': ('syntax_error.pl', 4, 'sub body not closed', 'perl -c {file}', '''use strict;
use warnings;

sub greet {
    my ($name) = @_;
    print "Hello, $name\\n";

greet("world");
'''),
    'php': ('syntax_error.php', 6, 'assignment to name without $', 'php -l {file}', '''<?php
function greet(string $name): void {
    echo "Hello, $name\\n";
}

name = "world";
greet($name);
'''),
    'powershell': ('syntax_error.ps1', 2, 'param( not closed', 'pwsh -NoProfile -Command "[System.Management.Automation.Language.Parser]::ParseFile(\'{file}\', [ref]$null, [ref]$e) > $null; $e"', '''function Greet {
    param([string]$Name
    Write-Output "Hello, $Name"
}

Greet -Name world
'''),
    'python': ('syntax_error.py', 2, 'parenthesis never closed', 'python3 -m py_compile {file}', '''def greet(name):
    print(f"Hello, {name}"


greet("world")
'''),
    'r': ('syntax_error.R', 3, 'extra closing brace', 'Rscript -e \'parse("{file}")\'', '''greet <- function(name) {
  cat("Hello,", name, "\\n")
}}

greet("world")
'''),
    'ruby': ('syntax_error.rb', 1, 'def without end', 'ruby -c {file}', '''def greet(name)
  puts "Hello, #{name}"

greet("world")
'''),
    'rust': ('syntax_error.rs', 6, 'missing semicolon after let', 'rustc --edition 2024 --emit=metadata -o /dev/null {file}', '''fn greet(name: &str) {
    println!("Hello, {name}");
}

fn main() {
    let name = "world"
    greet(name);
}
'''),
    'scala': ('syntax_error.scala', 6, 'val without a right-hand side', 'scala compile {file}', '''object SyntaxError {
  def greet(name: String): Unit =
    println(s"Hello, $name")

  def main(args: Array[String]): Unit = {
    val name =
  }
}
'''),
    'sh': ('syntax_error.sh', 3, 'unterminated double-quoted string', 'sh -n {file}', '''#!/bin/sh
greet() {
  echo "Hello, $1
}
greet world
'''),
    'sql': ('syntax_error.sql', 1, 'trailing comma before FROM', 'sqlite3 :memory: < {file}', '''SELECT name, population,
FROM country
WHERE population > 1000000
ORDER BY population DESC;
'''),
    'swift': ('syntax_error.swift', 2, 'if body without braces', 'swiftc -parse {file}', '''func greet(_ name: String) {
    if name.isEmpty return
    print("Hello, \\(name)")
}

greet("world")
'''),
    'typescript': ('syntax_error.ts', 5, 'array type [ not closed', 'deno check {file}', '''function greet(name: string): void {
  console.log(`Hello, ${name}`);
}

const names: string[ = ["world"];
names.forEach(greet);
'''),
    'zig': ('syntax_error.zig', 4, 'anonymous struct .{ closed with )', 'zig ast-check {file}', '''const std = @import("std");

pub fn main() void {
    std.debug.print("Hello, {s}\\n", .{"world");
}
'''),
}

expected = {}
for language, (name, line, error, check, source) in FILES.items():
    (out / name).write_text(source)
    expected[name] = {'language': language, 'line': line, 'error': error, 'check': check.format(file=name)}
(out / 'expected.json').write_text(json.dumps(expected, indent=2, ensure_ascii=False) + '\n')
