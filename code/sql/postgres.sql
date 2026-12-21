-- PostgreSQL: ::casts, dollar quoting, RETURNING, ON CONFLICT, DISTINCT ON, arrays, JSONB operators, generated column
CREATE TABLE country (
    name text PRIMARY KEY,
    population bigint NOT NULL CHECK (population >= 0),
    languages text[] NOT NULL DEFAULT '{}',
    info jsonb,
    name_upper text GENERATED ALWAYS AS (upper(name)) STORED
);
INSERT INTO country (name, population, languages, info)
VALUES ('norway', 5000000, ARRAY['norwegian', 'sami'], '{"capital": "oslo"}')
ON CONFLICT (name) DO UPDATE SET population = EXCLUDED.population
RETURNING name, population::numeric / 1e6 AS millions;
SELECT DISTINCT ON (languages[1]) name, info ->> 'capital' AS capital FROM country WHERE info @> '{"capital": "oslo"}' ORDER BY languages[1], population DESC;
CREATE FUNCTION greet(who text) RETURNS text LANGUAGE plpgsql AS $body$
BEGIN
    RETURN 'hello, ' || who;
END;
$body$;
