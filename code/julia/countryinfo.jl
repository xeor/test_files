# Reads data/countryinfo.csv. julia countryinfo.jl
using Printf

path = isempty(ARGS) ? "data/countryinfo.csv" : ARGS[1]
rows = map(readlines(path)[2:end]) do line
    name, population, _, languages = split(strip(line), ",")
    (name = name, population = parse(Int, population), languages = replace(languages, ";" => ", "))
end
sort!(rows; by = r -> r.population, rev = true)

for r in rows
    @printf("%-10s %12d  %s\n", r.name, r.population, r.languages)
end
@printf("%-10s %12d\n", "total", sum(r.population for r in rows))
