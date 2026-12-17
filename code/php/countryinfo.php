<?php
declare(strict_types=1);

$path = $argv[1] ?? 'data/countryinfo.json';
$data = json_decode(file_get_contents($path), true, flags: JSON_THROW_ON_ERROR);

uasort($data, fn(array $a, array $b): int => $b['population'] <=> $a['population']);
foreach ($data as $name => $info) {
    printf("%-10s %12d  %s\n", $name, $info['population'], implode(', ', $info['languages']));
}
printf("%-10s %12d\n", 'total', array_sum(array_column($data, 'population')));
