-- SQLite: type affinity, WITHOUT ROWID, INSERT OR REPLACE, json_each, strict table, || concatenation
CREATE TABLE country (name TEXT PRIMARY KEY, population INTEGER NOT NULL, languages TEXT) WITHOUT ROWID;
CREATE TABLE audit (id INTEGER PRIMARY KEY, note TEXT) STRICT;
INSERT OR REPLACE INTO country VALUES ('norway', 5000000, '["norwegian", "sami"]');
INSERT INTO audit (note) VALUES ('inserted ' || 'norway');
SELECT country.name, json_each.value AS language FROM country, json_each(country.languages) ORDER BY 1, 2;
SELECT name, population FROM country WHERE population > 1e6 LIMIT 5 OFFSET 0;
