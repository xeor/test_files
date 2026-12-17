import 'dart:convert';
import 'dart:io';

void main(List<String> args) {
  final path = args.isNotEmpty ? args[0] : 'data/countryinfo.json';
  final data = jsonDecode(File(path).readAsStringSync()) as Map<String, dynamic>;

  final rows = data.entries.toList()
    ..sort((a, b) => (b.value['population'] as int).compareTo(a.value['population'] as int));
  var total = 0;
  for (final row in rows) {
    final population = row.value['population'] as int;
    total += population;
    final languages = (row.value['languages'] as List).join(', ');
    print('${row.key.padRight(10)} ${'$population'.padLeft(12)}  $languages');
  }
  print('${'total'.padRight(10)} ${'$total'.padLeft(12)}');
}
