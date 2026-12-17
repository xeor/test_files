// Reads data/countryinfo.csv. kotlin countryinfo.main.kts
import java.io.File

data class Country(val name: String, val population: Long, val languages: List<String>)

val path = args.firstOrNull() ?: "data/countryinfo.csv"
val rows = File(path).readLines().drop(1)
    .map { it.trim().split(",") }
    .map { Country(it[0], it[1].toLong(), it[3].split(";")) }
    .sortedByDescending { it.population }

for (c in rows) {
    println("%-10s %12d  %s".format(c.name, c.population, c.languages.joinToString(", ")))
}
println("%-10s %12d".format("total", rows.sumOf { it.population }))
