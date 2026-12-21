-- BigQuery: backtick project.dataset.table, STRUCT, ARRAY, UNNEST, QUALIFY, SAFE_CAST, EXCEPT in SELECT *
SELECT * EXCEPT (internal_id), SAFE_CAST(population AS INT64) AS pop
FROM `test-files.countryinfo.country`
WHERE TRUE
QUALIFY ROW_NUMBER() OVER (PARTITION BY region ORDER BY population DESC) = 1;
SELECT name, language FROM `test-files.countryinfo.country`, UNNEST(languages) AS language;
SELECT STRUCT('norway' AS name, [STRUCT('oslo' AS city, 700000 AS population)] AS cities) AS country;
