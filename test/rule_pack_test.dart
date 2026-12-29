import 'dart:convert';

import 'package:chaukidar_showcase/rule_pack_verifier.dart';
import 'package:cryptography/cryptography.dart';
import 'package:test/test.dart';

/// Made-up rules and domains: the app's own are not in this repo.
const rules = {
  'rules': [
    {'id': 'prize', 'weight': 0.5, 'pattern': r'\bprize\b'},
    {'id': 'never_share', 'weight': -0.2, 'pattern': r'never share'},
  ],
};
const domains = {
  'official': ['bank.example'],
  'safeSites': ['news.example'],
  'brands': ['bank'],
  'riskyTlds': ['top'],
};

void main() {
  late SimpleKeyPair key;
  late RulePackVerifier verifier;

  setUpAll(() async {
    key = await Ed25519().newKeyPair();
    verifier = RulePackVerifier(
      publicKeyB64: base64Encode((await key.extractPublicKey()).bytes),
      shipped: {'rules': jsonEncode(rules), 'domains': jsonEncode(domains)},
    );
  });

  Future<String> pack(
    Map<String, Object?> files, {
    int version = 2,
    String validUntil = '2100-01-01T00:00:00Z',
    SimpleKeyPair? signedWith,
  }) async {
    final payload = jsonEncode({
      'version': version,
      'validUntil': validUntil,
      'files': files,
    });
    final signature = await Ed25519().sign(
      utf8.encode(payload),
      keyPair: signedWith ?? key,
    );
    return jsonEncode({
      'format': 'chaukidar-rule-pack-v2',
      'payload': payload,
      'signature': base64Encode(signature.bytes),
    });
  }

  Map<String, Object?> withRules(List<Map<String, Object>> list) => {
    'rules': {'rules': list},
  };
  final shippedRules = (rules['rules']!).cast<Map<String, Object>>();

  Future<void> refused(Future<String> text, String why) async => expect(
    verifier.verify(await text, currentVersion: 1),
    throwsA(
      isA<FormatException>().having((e) => e.message, 'why', contains(why)),
    ),
  );

  test('a signed pack with a new rule is accepted', () async {
    final result = await verifier.verify(
      await pack(
        withRules([
          ...shippedRules,
          {'id': 'courier', 'weight': 0.4, 'pattern': r'\bparcel is stuck\b'},
        ]),
      ),
      currentVersion: 1,
    );
    expect(result.version, 2);
    expect(result.files.keys, ['rules']);
  });

  test('a changed pack, or one signed by someone else, is refused', () async {
    final good = await pack({'domains': domains});
    await refused(
      Future.value(good.replaceFirst('bank.example', 'evil.example')),
      'Wrong signature',
    );
    final stranger = await Ed25519().newKeyPair();
    await refused(
      pack({'domains': domains}, signedWith: stranger),
      'Wrong signature',
    );
  });

  test('an expired pack is refused, an older one changes nothing', () async {
    await refused(
      pack({'domains': domains}, validUntil: '2020-01-01T00:00:00Z'),
      'expired',
    );
    final old = await verifier.verify(
      await pack({'domains': domains}),
      currentVersion: 9,
    );
    expect(old.files, isEmpty);
  });

  // From here on the signature is right: this is what a stolen key could do.
  test('a stolen key cannot trust a new site', () async {
    await refused(
      pack({
        'domains': {
          ...domains,
          'official': ['bank.example', 'evil.example'],
        },
      }),
      'add to official',
    );
  });

  test('a stolen key cannot weaken the shipped rules', () async {
    final prize = shippedRules.first, safe = shippedRules.last;
    await refused(pack(withRules([safe])), 'deletes rule prize');
    await refused(
      pack(
        withRules([
          {...prize, 'weight': 0.1},
          safe,
        ]),
      ),
      'weakens rule prize',
    );
    await refused(
      pack(
        withRules([
          {...prize, 'pattern': 'zzzz'},
          safe,
        ]),
      ),
      'changes the shipped rule',
    );
    await refused(
      pack(
        withRules([
          prize,
          safe,
          {'id': 'all_fine', 'weight': -0.9, 'pattern': '.'},
        ]),
      ),
      'new safety',
    );
  });

  test('a pattern that would freeze the phone is refused', () async {
    await refused(
      pack(
        withRules([
          ...shippedRules,
          {'id': 'slow', 'weight': 0.4, 'pattern': r'(a+)+$'},
        ]),
      ),
      'ReDoS',
    );
    expect(
      await RulePackVerifier.slowPattern([
        r'(a|aa)+$',
      ], budget: const Duration(milliseconds: 500)),
      startsWith('timeout'),
    );
  });

  test('a pack cannot bring files the app does not know', () async {
    await refused(pack({'helplines': <String, Object>{}}), 'Unknown files');
  });
}
