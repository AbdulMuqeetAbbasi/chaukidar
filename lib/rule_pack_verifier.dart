import 'dart:async';
import 'dart:convert';
import 'dart:isolate';

import 'package:cryptography/cryptography.dart';

/// A pack that passed every check (see [RulePackVerifier]).
class VerifiedPack {
  const VerifiedPack(this.version, this.files);
  final int version;
  final Map<String, String> files; // name -> JSON text
}

/// Verifies a downloaded rule pack: new scam rules without an app update.
/// Pure Dart (no HTTP, no storage), so every check is unit-tested.
///
/// Shortened for this repo: the app also checks thresholds, sender flags,
/// helpline numbers and the message guard's settings. A pack is accepted ONLY if:
///  1. its Ed25519 signature matches the public key built into the app;
///  2. it has not expired and is newer than the installed one (no downgrade);
///  3. it only contains known files and they all parse;
///  4. no regex can hang the phone (ReDoS): no nested quantifiers, bounded
///     length, and every pattern finishes quickly on worst-case inputs when
///     run in a separate isolate that is killed on timeout;
///  5. it does NOT add trusted domains - a pack may only remove them, so it can
///     never whitelist a phishing site even if a signing key leaked;
///  6. it cannot QUIETLY weaken detection: shipped rules may not be deleted,
///     lose more than [maxWeaken] weight or lose wording, and no new "safety"
///     (negative) rules may appear.
class RulePackVerifier {
  RulePackVerifier({required this.publicKeyB64, required this.shipped});

  final String publicKeyB64;

  /// The JSON files inside the app (name -> text). A pack cannot bring others.
  final Map<String, String> shipped;

  static const maxWeaken = 0.3;

  static const minRuleWeight = -0.9;
  static const maxRuleWeight = 0.99;

  static const maxPatternLength = 1500;
  static final nestedQuantifier = RegExp(
    r'\((?:[^()\\]|\\.)*(?:[+*]|[^()]*\|[^()]*)(?:[^()\\]|\\.)*\)[+*{]',
  );

  static DateTime? parseExpiry(dynamic value) {
    if (value == null) return null;
    if (value is num) {
      final v = value.toInt();
      final ms = v < 100000000000 ? v * 1000 : v;
      return DateTime.fromMillisecondsSinceEpoch(ms, isUtc: true);
    }
    if (value is String) {
      final s = value.trim();
      final dt = DateTime.tryParse(s);
      if (dt != null) return dt;
      final asNum = num.tryParse(s);
      if (asNum != null) return parseExpiry(asNum);
    }
    return null;
  }

  Future<VerifiedPack> verify(
    String packText, {
    required int currentVersion,
    DateTime? now,
  }) async {
    final dynamic rawDecoded = jsonDecode(packText);
    if (rawDecoded is! Map<String, dynamic>)
      throw const FormatException('Pack is not a JSON object');
    final pack = rawDecoded;
    if (pack['format'] != 'chaukidar-rule-pack-v2')
      throw const FormatException('Unknown pack format');
    if (pack['payload'] is! String || pack['signature'] is! String) {
      throw const FormatException(
        'Invalid or missing payload/signature in rule pack envelope',
      );
    }
    final payload = pack['payload'] as String;
    final signature = base64Decode((pack['signature'] as String).trim());
    if (signature.length != 64) {
      throw const FormatException('Signature length must be exactly 64 bytes');
    }
    final pubKeyBytes = base64Decode(publicKeyB64.trim());
    if (pubKeyBytes.length != 32) {
      throw const FormatException('Public key length must be exactly 32 bytes');
    }

    final ok = await Ed25519().verify(
      utf8.encode(payload),
      signature: Signature(
        signature,
        publicKey: SimplePublicKey(pubKeyBytes, type: KeyPairType.ed25519),
      ),
    );
    if (!ok) throw const FormatException('Wrong signature, pack refused');

    final body = jsonDecode(payload) as Map<String, dynamic>;

    final expiryRaw = body['validUntil'] ?? body['expiresAt'];
    if (expiryRaw == null) {
      throw const FormatException(
        'Rule pack missing expiry (validUntil/expiresAt)',
      );
    }
    final expiry = parseExpiry(expiryRaw);
    final checkTime = (now ?? DateTime.now()).toUtc();
    if (expiry == null || expiry.toUtc().isBefore(checkTime)) {
      throw FormatException('Rule pack has expired (valid until $expiryRaw)');
    }

    final version = (body['version'] as num).toInt();
    if (version <= currentVersion) return VerifiedPack(version, const {});
    final files = (body['files'] as Map<String, dynamic>).map(
      (k, v) => MapEntry(k, jsonEncode(v)),
    );
    final unknown = files.keys.where((k) => !shipped.containsKey(k)).toList();
    if (unknown.isNotEmpty) throw FormatException('Unknown files: $unknown');

    if (files['rules'] != null) {
      await checkRules(files['rules']!);
      checkRulesNotWeakened(files['rules']!, shipped['rules']!);
    }
    if (files['domains'] != null) checkNoNewTrust(files['domains']!);
    return VerifiedPack(version, files);
  }

  /// Rules must compile, have numeric weights and be ReDoS-safe.
  static Future<void> checkRules(String rulesJson) async {
    final rules =
        ((jsonDecode(rulesJson) as Map<String, dynamic>)['rules'] as List)
            .cast<Map<String, dynamic>>();
    final patterns = <String>[];
    for (final r in rules) {
      final p = r['pattern'] as String;
      RegExp(p, caseSensitive: false); // throws on a syntax error
      final w = (r['weight'] as num).toDouble();
      if (w < minRuleWeight || w > maxRuleWeight)
        throw FormatException('Rule ${r['id']}: weight $w out of range');
      if (p.length > maxPatternLength)
        throw FormatException('Rule ${r['id']}: pattern too long');
      if (nestedQuantifier.hasMatch(p))
        throw FormatException(
          'Rule ${r['id']}: nested quantifier (ReDoS risk)',
        );
      patterns.add(p);
    }
    final slow = await slowPattern(patterns);
    if (slow != null)
      throw FormatException('Rule pattern too slow (ReDoS): $slow');
  }

  /// Runs every pattern against worst-case inputs in a throw-away isolate.
  /// Returns null if all finish within [budget], else a description.
  static Future<String?> slowPattern(
    List<String> patterns, {
    Duration budget = const Duration(seconds: 3),
  }) async {
    final port = ReceivePort();
    final isolate = await Isolate.spawn(_probe, [port.sendPort, patterns]);
    try {
      final result = await port.first.timeout(budget);
      return result as String?;
    } on TimeoutException {
      return 'timeout after ${budget.inSeconds}s';
    } finally {
      isolate.kill(priority: Isolate.immediate);
      port.close();
    }
  }

  static void _probe(List<Object> args) {
    final send = args[0] as SendPort;
    final patterns = (args[1] as List).cast<String>();
    final probes = [
      '${'a' * 2500}!',
      '${' ' * 2500}!',
      '${'ab' * 1200}!',
      '${'0' * 2500}x',
      '${'<url> ' * 400}!',
      '${'ا' * 2000}!',
      '${'aaa bbb ' * 300}!',
    ];
    for (final p in patterns) {
      final re = RegExp(p, caseSensitive: false);
      for (final probe in probes) {
        re.hasMatch(probe);
      }
    }
    send.send(null);
  }

  static List<Map<String, dynamic>> _list(String json, String key) =>
      (((jsonDecode(json) as Map<String, dynamic>)[key] as List?) ?? const [])
          .cast<Map<String, dynamic>>();

  /// [pattern] matches everything [shipped] matches: the same text, or the
  /// same text with more alternatives behind it. New wording goes there or in
  /// a new rule; taking wording away needs an app update.
  static bool _onlyAdds(String pattern, String shipped) =>
      pattern == shipped || pattern.startsWith('$shipped|');

  /// Shipped rules stay, and lose at most [maxWeaken]; no new safety rules.
  void checkRulesNotWeakened(String packRules, String bundledRules) {
    final packRulesList = _list(packRules, 'rules');
    final pack = {
      for (final r in packRulesList)
        r['id'] as String: (r['weight'] as num).toDouble(),
    };
    final packPatterns = {
      for (final r in packRulesList) r['id'] as String: r['pattern'] as String?,
    };
    final bundled = {
      for (final r in _list(bundledRules, 'rules'))
        r['id'] as String: (r['weight'] as num).toDouble(),
    };
    final bundledPatterns = {
      for (final r in _list(bundledRules, 'rules'))
        r['id'] as String: r['pattern'] as String?,
    };
    for (final e in bundled.entries) {
      final v = pack[e.key];
      if (v == null) throw FormatException('Pack deletes rule ${e.key}');
      if (e.value > 0 && v < e.value - maxWeaken)
        throw FormatException('Pack weakens rule ${e.key} (${e.value} -> $v)');
      if (e.value < 0 && v < e.value)
        throw FormatException(
          'Pack strengthens safety rule ${e.key} (${e.value} -> $v)',
        );
      final pat = packPatterns[e.key];
      if (pat == null || pat.trim().isEmpty)
        throw FormatException('Pack empties pattern for rule ${e.key}');
      // A weight that stays the same means nothing if the pattern can be
      // swapped for one that never matches (or a safety phrase for one that
      // always does).
      final shipped = bundledPatterns[e.key] ?? '';
      if (e.value < 0 ? pat != shipped : !_onlyAdds(pat, shipped))
        throw FormatException('Pack changes the shipped rule ${e.key}');
    }
    for (final e in pack.entries) {
      if (!bundled.containsKey(e.key) && e.value < 0)
        throw FormatException(
          'Pack adds a new safety (negative) rule ${e.key}',
        );
    }
  }

  /// Lists that make the app MORE trusting when they grow: a pack may only
  /// remove entries.
  static const shrinkOnly = ['official', 'officialSuffixes', 'safeSites'];

  /// Lists that make the app LESS trusting when they grow: a pack may only add.
  static const growOnly = ['brands', 'riskyTlds'];

  void checkNoNewTrust(String domainsJson) {
    final bundled = jsonDecode(shipped['domains']!) as Map<String, dynamic>;
    final incoming = jsonDecode(domainsJson) as Map<String, dynamic>;
    final unknownKeys = incoming.keys
        .where((k) => !bundled.containsKey(k))
        .toList();
    if (unknownKeys.isNotEmpty)
      throw FormatException('Pack adds unknown keys to domains: $unknownKeys');

    Set<String> set(Map<String, dynamic> j, String k) =>
        (j[k] as List? ?? const [])
            .map((e) => '$e'.trim().toLowerCase())
            .toSet();
    for (final key in shrinkOnly) {
      if (!incoming.containsKey(key)) continue;
      final added = set(incoming, key).difference(set(bundled, key));
      if (added.isNotEmpty)
        throw FormatException('Pack tries to add to $key: $added');
    }
    for (final key in growOnly) {
      if (!incoming.containsKey(key)) continue;
      final removed = set(bundled, key).difference(set(incoming, key));
      if (removed.isNotEmpty)
        throw FormatException('Pack tries to remove from $key: $removed');
    }
  }
}
