// dotnet run CountryInfo.cs (.NET 10 file-based app)
using System.Text.Json;

var path = args.Length > 0 ? args[0] : "data/countryinfo.json";
var data = JsonSerializer.Deserialize<Dictionary<string, Country>>(File.ReadAllText(path))!;

long total = 0;
foreach (var (name, info) in data.OrderByDescending(kv => kv.Value.population))
{
    total += info.population;
    Console.WriteLine($"{name,-10} {info.population,12}  {string.Join(", ", info.languages)}");
}
Console.WriteLine($"{"total",-10} {total,12}");

record Country(long population, string data_age, string[] languages);
