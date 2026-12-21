-- Snowflake: VARIANT path access, LATERAL FLATTEN, QUALIFY, IFF, ILIKE, $1 staged columns
CREATE OR REPLACE TABLE country (name STRING, info VARIANT);
SELECT name, info:capital::STRING AS capital, f.value::STRING AS language
FROM country, LATERAL FLATTEN(input => info:languages) f
WHERE name ILIKE 'nor%';
SELECT name, IFF(info:population::NUMBER > 1000000, 'large', 'small') AS size FROM country QUALIFY ROW_NUMBER() OVER (ORDER BY name) <= 5;
SELECT $1, $2 FROM @country_stage (FILE_FORMAT => 'csv_format');
