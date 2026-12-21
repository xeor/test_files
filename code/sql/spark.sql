-- Spark SQL / Hive: LATERAL VIEW explode, USING parquet, PARTITIONED BY, backticks, struct access
CREATE TABLE country (name STRING, population BIGINT, languages ARRAY<STRING>, region STRING) USING parquet PARTITIONED BY (region);
SELECT `name`, language FROM country LATERAL VIEW explode(languages) l AS language;
SELECT name, named_struct('name', name, 'population', population).population AS pop FROM country DISTRIBUTE BY region SORT BY pop DESC;
