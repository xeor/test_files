#!/usr/bin/env perl
use strict;
use warnings;
use JSON::PP;

my $path = $ARGV[0] // 'data/countryinfo.json';
open my $fh, '<', $path or die "$path: $!\n";
my $data = decode_json(do { local $/; <$fh> });

my $total = 0;
for my $name (sort { $data->{$b}{population} <=> $data->{$a}{population} } keys %$data) {
    my $info = $data->{$name};
    $total += $info->{population};
    printf "%-10s %12d  %s\n", $name, $info->{population}, join(', ', @{ $info->{languages} });
}
printf "%-10s %12d\n", 'total', $total;
