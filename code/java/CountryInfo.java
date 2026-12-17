// Reads data/countryinfo.csv. java CountryInfo.java
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;

public class CountryInfo {
    record Country(String name, long population, List<String> languages) {}

    public static void main(String[] args) throws IOException {
        Path path = Path.of(args.length > 0 ? args[0] : "data/countryinfo.csv");
        List<Country> rows = Files.readAllLines(path).stream()
                .skip(1)
                .map(line -> line.strip().split(","))
                .map(f -> new Country(f[0], Long.parseLong(f[1]), List.of(f[3].split(";"))))
                .sorted(Comparator.comparingLong(Country::population).reversed())
                .toList();

        for (Country c : rows) {
            System.out.printf("%-10s %12d  %s%n", c.name(), c.population(), String.join(", ", c.languages()));
        }
        System.out.printf("%-10s %12d%n", "total", rows.stream().mapToLong(Country::population).sum());
    }
}
