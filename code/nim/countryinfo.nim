import std/[algorithm, json, os, sequtils, strformat, strutils]

let path = if paramCount() > 0: paramStr(1) else: "data/countryinfo.json"
let data = parseFile(path)

var rows = toSeq(data.pairs)
rows.sort(proc (a, b: (string, JsonNode)): int = cmp(b[1]["population"].getBiggestInt, a[1]["population"].getBiggestInt))

var total: BiggestInt = 0
for (name, info) in rows:
  let population = info["population"].getBiggestInt
  total += population
  let languages = info["languages"].getElems.mapIt(it.getStr).join(", ")
  echo &"{name:<10} {population:>12}  {languages}"
echo &"""{"total":<10} {total:>12}"""
