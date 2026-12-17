#!/usr/bin/env ruby
require 'json'

path = ARGV[0] || 'data/countryinfo.json'
data = JSON.parse(File.read(path))

rows = data.sort_by { |_, info| -info['population'] }
rows.each do |name, info|
  puts format('%-10s %12d  %s', name, info['population'], info['languages'].join(', '))
end
puts format('%-10s %12d', 'total', rows.sum { |_, info| info['population'] })
