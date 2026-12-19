// data/countryinfo as Smile (Jackson) and Microsoft Access (Jackcess); each file read back.
// java -cp <jackson-core, jackson-dataformat-smile, jackcess jars> _script/JavaFormats.java <data dir>
import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonGenerator;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.dataformat.smile.SmileFactory;
import com.fasterxml.jackson.dataformat.smile.SmileGenerator;
import com.healthmarketscience.jackcess.ColumnBuilder;
import com.healthmarketscience.jackcess.DataType;
import com.healthmarketscience.jackcess.Database;
import com.healthmarketscience.jackcess.DatabaseBuilder;
import com.healthmarketscience.jackcess.Row;
import com.healthmarketscience.jackcess.Table;
import com.healthmarketscience.jackcess.TableBuilder;
import java.io.IOException;
import java.io.OutputStream;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class JavaFormats {
    public static void main(String[] args) throws IOException {
        Path dir = Path.of(args[0]);
        smile(dir);
        access(dir);
    }

    static String compactJson(JsonParser parser) throws IOException {
        StringWriter writer = new StringWriter();
        try (parser; JsonGenerator generator = new JsonFactory().createGenerator(writer)) {
            parser.nextToken();
            generator.copyCurrentStructure(parser);
        }
        return writer.toString();
    }

    static void smile(Path dir) throws IOException {
        byte[] json = Files.readAllBytes(dir.resolve("countryinfo.json"));
        String expected = compactJson(new JsonFactory().createParser(json));
        Map<String, Boolean> targets = new LinkedHashMap<>();
        targets.put("countryinfo.sml", false);
        targets.put("countryinfo_shared_string_values.sml", true);
        for (Map.Entry<String, Boolean> target : targets.entrySet()) {
            SmileFactory factory = SmileFactory.builder()
                    .configure(SmileGenerator.Feature.CHECK_SHARED_STRING_VALUES, target.getValue())
                    .build();
            Path path = dir.resolve(target.getKey());
            try (JsonParser parser = new JsonFactory().createParser(json);
                 OutputStream stream = Files.newOutputStream(path);
                 JsonGenerator generator = factory.createGenerator(stream)) {
                parser.nextToken();
                generator.copyCurrentStructure(parser);
            }
            if (!compactJson(factory.createParser(Files.readAllBytes(path))).equals(expected)) {
                throw new IllegalStateException(path + " does not decode to countryinfo.json");
            }
            System.out.println(target.getKey() + ": " + Files.size(path) + " bytes");
        }
    }

    static void access(Path dir) throws IOException {
        List<String[]> rows = new ArrayList<>();
        List<String> lines = Files.readAllLines(dir.resolve("countryinfo.csv"));
        for (String line : lines.subList(1, lines.size())) {
            rows.add(line.split(",", -1));
        }
        Map<String, Database.FileFormat> targets = new LinkedHashMap<>();
        targets.put("countryinfo_access2000.mdb", Database.FileFormat.V2000);
        targets.put("countryinfo.accdb", Database.FileFormat.V2016);
        for (Map.Entry<String, Database.FileFormat> target : targets.entrySet()) {
            Path path = dir.resolve(target.getKey());
            Files.deleteIfExists(path);
            try (Database db = DatabaseBuilder.newDatabase(path.toFile())
                    .setFileFormat(target.getValue())
                    .create()) {
                Table table = new TableBuilder("countryinfo")
                        .addColumn(new ColumnBuilder("country", DataType.TEXT))
                        .addColumn(new ColumnBuilder("population", DataType.LONG))
                        .addColumn(new ColumnBuilder("data_age", DataType.SHORT_DATE_TIME))
                        .addColumn(new ColumnBuilder("languages", DataType.TEXT))
                        .setPrimaryKey("country")
                        .toTable(db);
                for (String[] row : rows) {
                    table.addRow(row[0], Integer.parseInt(row[1]), LocalDate.parse(row[2]).atStartOfDay(), row[3]);
                }
            }
            try (Database db = DatabaseBuilder.open(path.toFile())) {
                long total = 0;
                for (Row row : db.getTable("countryinfo")) {
                    total += row.getInt("population");
                }
                if (total != rows.stream().mapToLong(r -> Long.parseLong(r[1])).sum()) {
                    throw new IllegalStateException(path + ": population sum " + total);
                }
                System.out.println(target.getKey() + ": " + db.getFileFormat() + ", " + Files.size(path) + " bytes");
            }
        }
    }
}
