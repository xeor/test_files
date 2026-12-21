-- ClickHouse: ENGINE = MergeTree, ORDER BY in DDL, Array, ARRAY JOIN, FINAL, SETTINGS, LowCardinality
CREATE TABLE country (
    name LowCardinality(String),
    population UInt64,
    languages Array(String),
    updated DateTime DEFAULT now()
) ENGINE = ReplacingMergeTree(updated) ORDER BY name;
SELECT name, language FROM country FINAL ARRAY JOIN languages AS language;
SELECT name, population FROM country WHERE has(languages, 'sami') ORDER BY population DESC LIMIT 5 SETTINGS max_threads = 1;
