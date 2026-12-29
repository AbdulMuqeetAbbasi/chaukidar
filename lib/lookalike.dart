/// Look-alike domain detection, ported from the fuzzers of dnstwist
/// (github.com/elceef/dnstwist, Apache-2.0).
///
/// Instead of asking "how far is this name from HBL?" (edit distance, which
/// misses tricks like "rn" -> "m" and flags innocent words), we do what
/// dnstwist does for defenders: GENERATE every way a scammer could fake a
/// trusted name - missing letter, swapped letters, keyboard slips, look-alike
/// glyphs, bit flips, extra words like "-verify" - and keep them in a map.
/// Checking a link is then a single lookup.
class TyposquatIndex {
  TyposquatIndex(Iterable<String> protectedLabels, this.t) {
    final protected = protectedLabels
        .where((l) => l.isNotEmpty && l.length <= maxLabelLength)
        .toSet();
    outer:
    for (final target in protected) {
      for (final v in permutations(target, t)) {
        if (v.length < 2 || v == target || protected.contains(v)) continue;
        _variants.putIfAbsent(v, () => target);
        // Hard ceiling: an oversized list (bad rule pack) must not run a
        // 4 GB phone out of memory. Normal size is ~60-80k entries.
        if (_variants.length >= maxVariants) break outer;
      }
    }
  }

  static const maxVariants = 250000;
  static const maxLabelLength = 30;

  static TyposquatIndex? _last;
  static String? _lastKey;

  /// The engine is rebuilt whenever settings or the phishing list change; the
  /// look-alike map only depends on the brand list + tables, so reuse it
  /// instead of regenerating ~70k permutations on the UI thread each time.
  static TyposquatIndex cached(
    Iterable<String> protectedLabels,
    TyposquatTables t,
  ) {
    // Tables object identity changes only when content is reloaded (new rule pack).
    final key =
        '${identityHashCode(t)}|${(protectedLabels.toList()..sort()).join(',')}';
    if (_last != null && identical(_last!.t, t) && _lastKey == key)
      return _last!;
    _lastKey = key;
    return _last = TyposquatIndex(protectedLabels, t);
  }

  /// dnstwist tables, loaded from data/typosquat.json.
  final TyposquatTables t;
  final Map<String, String> _variants = {};

  int get size => _variants.length;

  /// The trusted name this label imitates, or null.
  String? match(String label) => _variants[label];

  /// All dnstwist-style permutations of [d] (one level).
  static Set<String> permutations(String d, TyposquatTables t) {
    final out = <String>{};
    final short =
        d.length <= t.shortLabelMax; // short names: only the precise fuzzers
    // homoglyph (ascii look-alikes, incl. multi-char like rn->m, vv->w)
    for (var i = 0; i < d.length; i++) {
      for (final g in t.glyphsAscii[d[i]] ?? const <String>[]) {
        out.add(d.substring(0, i) + g + d.substring(i + 1));
      }
    }
    for (final pair in t.multiGlyphs) {
      if (d.contains(pair.$2)) out.add(d.replaceFirst(pair.$2, pair.$1));
    }
    // bitsquatting (one bit flipped in memory / on the wire)
    for (var i = 0; i < d.length; i++) {
      final c = d.codeUnitAt(i);
      for (var mask = 1; mask <= 128; mask <<= 1) {
        final b = String.fromCharCode(c ^ mask);
        if (t.chars.contains(b))
          out.add(d.substring(0, i) + b + d.substring(i + 1));
      }
    }
    // repetition
    for (var i = 0; i < d.length; i++) {
      out.add(d.substring(0, i) + d[i] + d.substring(i));
    }
    // transposition
    for (var i = 0; i < d.length - 1; i++) {
      out.add(d.substring(0, i) + d[i + 1] + d[i] + d.substring(i + 2));
    }
    // hyphenation
    for (var i = 1; i < d.length; i++) {
      out.add('${d.substring(0, i)}-${d.substring(i)}');
    }
    // dictionary: hbl-verify, verifyhbl, hbl-login ...
    for (final w in t.words) {
      out.addAll(['$d-$w', '$d$w', '$w-$d', '$w$d']);
    }
    if (short) return out;
    // omission
    for (var i = 0; i < d.length; i++) {
      out.add(d.substring(0, i) + d.substring(i + 1));
    }
    // replacement + insertion (keyboard neighbours)
    for (var i = 0; i < d.length; i++) {
      for (final r in (t.qwerty[d[i]] ?? '').split('')) {
        if (r.isEmpty) continue;
        out.add(d.substring(0, i) + r + d.substring(i + 1));
        out.add(d.substring(0, i) + r + d.substring(i));
        out.add(d.substring(0, i + 1) + r + d.substring(i + 1));
      }
    }
    // vowel swap
    final vowels = t.vowels;
    for (var i = 0; i < d.length; i++) {
      if (!vowels.contains(d[i])) continue;
      for (final v in vowels.split('')) {
        out.add(d.substring(0, i) + v + d.substring(i + 1));
      }
    }
    // addition
    for (final c in t.chars.replaceAll('-', '').split('')) {
      out.add('$d$c');
    }
    return out;
  }
}

class TyposquatTables {
  TyposquatTables(Map<String, dynamic> j)
    : qwerty = (j['qwerty'] as Map<String, dynamic>).cast<String, String>(),
      glyphsAscii = (j['glyphsAscii'] as Map<String, dynamic>).map(
        (k, v) => MapEntry(k, (v as List).cast<String>()),
      ),
      multiGlyphs = (j['multiGlyphs'] as List)
          .map((p) => ((p as List)[0] as String, p[1] as String))
          .toList(),
      words = (j['words'] as List).cast<String>(),
      chars = j['chars'] as String,
      vowels = j['vowels'] as String,
      shortLabelMax = (j['shortLabelMax'] as num).toInt();

  final Map<String, String> qwerty;
  final Map<String, List<String>> glyphsAscii;
  final List<(String, String)> multiGlyphs;
  final List<String> words;
  final String chars;
  final String vowels;
  final int shortLabelMax;
}
