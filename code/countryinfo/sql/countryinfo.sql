-- SQLite: sqlite3 data/countryinfo.sqlite < code/countryinfo/sql/countryinfo.sql
SELECT line
FROM (
    SELECT printf('%-10s %12d  %s', c.name, c.population, group_concat(l.name, ', ')) AS line, c.population AS sort_key
    FROM country AS c
    JOIN language AS l ON l.country = c.name
    GROUP BY c.name, c.population
    UNION ALL
    SELECT printf('%-10s %12d', 'total', sum(population)), -1
    FROM country
)
ORDER BY sort_key DESC;
