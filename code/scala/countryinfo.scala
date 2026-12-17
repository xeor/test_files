// Reads data/countryinfo.csv. scala run countryinfo.scala
import scala.io.Source

case class Country(name: String, population: Long, languages: Seq[String])

@main def countryinfo(args: String*): Unit =
  val path = args.headOption.getOrElse("data/countryinfo.csv")
  val source = Source.fromFile(path)
  val rows =
    try
      source.getLines().drop(1).map(_.trim.split(",")).map(f => Country(f(0), f(1).toLong, f(3).split(";").toSeq)).toSeq
    finally source.close()

  for c <- rows.sortBy(-_.population) do
    println(f"${c.name}%-10s ${c.population}%12d  ${c.languages.mkString(", ")}")
  println(f"${"total"}%-10s ${rows.map(_.population).sum}%12d")
