import 'dart:convert';
import 'dart:io';

import 'package:chaukidar_showcase/lookalike.dart';
import 'package:test/test.dart';

void main() {
  final tables = TyposquatTables(
    jsonDecode(File('data/typosquat.json').readAsStringSync())
        as Map<String, dynamic>,
  );
  final index = TyposquatIndex([
    'jazzcash',
    'easypaisa',
    'hbl',
    'meezanbank',
    'ubl',
  ], tables);

  test('common fakes point back to the real name', () {
    expect(index.match('jazzcahs'), 'jazzcash'); // swapped letters
    expect(index.match('easypisa'), 'easypaisa'); // missing letter
    expect(index.match('hb1'), 'hbl'); // l -> 1
    expect(index.match('rneezanbank'), 'meezanbank'); // m -> rn
    expect(index.match('jazzcash-${tables.words.first}'), 'jazzcash');
  });

  test('a real bank is never called a fake of another', () {
    expect(index.match('ubl'), isNull); // one letter away from hbl
    expect(index.match('hbl'), isNull);
    expect(index.match('wikipedia'), isNull);
  });

  test('a huge list cannot fill the phone\'s memory', () {
    final huge = List.generate(4000, (i) => 'brandname$i');
    expect(
      TyposquatIndex(huge, tables).size,
      lessThanOrEqualTo(TyposquatIndex.maxVariants),
    );
  });
}
