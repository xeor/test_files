param([string]$Path = 'data/countryinfo.json')
$ErrorActionPreference = 'Stop'

$data = Get-Content -Raw $Path | ConvertFrom-Json
$rows = $data.PSObject.Properties | Sort-Object { $_.Value.population } -Descending

foreach ($row in $rows) {
    '{0,-10} {1,12}  {2}' -f $row.Name, $row.Value.population, ($row.Value.languages -join ', ')
}
'{0,-10} {1,12}' -f 'total', ($rows | ForEach-Object { $_.Value.population } | Measure-Object -Sum).Sum
