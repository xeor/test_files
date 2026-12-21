-- DuckDB: FROM-first, list and struct literals, list comprehension, SELECT * EXCLUDE, GROUP BY ALL, read_csv
CREATE TABLE country AS SELECT * FROM (VALUES ('norway', 5000000, ['norwegian', 'sami']), ('iceland', 380000, ['icelandic'])) t(name, population, languages);
FROM country SELECT name, len(languages) AS language_count ORDER BY population DESC;
SELECT * EXCLUDE (languages), {'name': name, 'millions': population / 1e6} AS summary FROM country;
SELECT [upper(language) FOR language IN languages IF language <> 'sami'] AS upper_languages FROM country;
SELECT len(languages) AS n, count(*) AS countries FROM country GROUP BY ALL;
