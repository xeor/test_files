-- Reads data/countryinfo.csv. lua countryinfo.lua
local path = arg[1] or "data/countryinfo.csv"
local file = assert(io.open(path, "r"))

local rows = {}
file:read("l") -- header
for line in file:lines() do
  local name, population, _, languages = line:gsub("\r$", ""):match("([^,]+),([^,]+),([^,]+),([^,]+)")
  if name then
    rows[#rows + 1] = { name = name, population = tonumber(population), languages = languages:gsub(";", ", ") }
  end
end
file:close()

table.sort(rows, function(a, b) return a.population > b.population end)
local total = 0
for _, c in ipairs(rows) do
  total = total + c.population
  print(string.format("%-10s %12d  %s", c.name, c.population, c.languages))
end
print(string.format("%-10s %12d", "total", total))
