import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:chaukidar_showcase/hosts.dart';
import 'package:chaukidar_showcase/link_expander.dart';
import 'package:chaukidar_showcase/safe_net.dart';
import 'package:test/test.dart';

void main() {
  test('private addresses are recognised however they are written', () {
    for (final h in [
      'localhost', '127.0.0.1', '127.1', '2130706433', '0x7f000001', //
      '0177.0.0.1', '192.168.1.1', '0xc0a80101', '10.0.0.5', '100.64.0.1',
      '169.254.169.254', 'router.local', '[::1]', '::', 'fe80::1', 'fd00::1',
      '[::ffff:7f00:1]', '::ffff:c0a8:1', '64:ff9b::a00:1',
    ]) {
      expect(UrlUtils.isPrivateHost(h), isTrue, reason: h);
    }
    for (final h in ['8.8.8.8', 'example.com', '2606:4700::1111']) {
      expect(UrlUtils.isPrivateHost(h), isFalse, reason: h);
    }
  });

  test('DNS rebinding: one private answer is enough to refuse', () async {
    final saved = SafeNet.lookup;
    addTearDown(() => SafeNet.lookup = saved);
    SafeNet.lookup = (_) async => [
      InternetAddress('8.8.8.8'),
      InternetAddress('127.0.0.1'),
    ];
    expect(await SafeNet.resolvePublic('rebind.example'), isNull);
    SafeNet.lookup = (_) async => [InternetAddress('93.184.216.34')];
    expect(
      (await SafeNet.resolvePublic('example.com'))!.address,
      '93.184.216.34',
    );
  });

  test('a short link may not lead into the home network', () async {
    Future<bool> safe(String url, String ip) => HttpUrlExpander.isSafeTarget(
      Uri.parse(url),
      lookup: (_) async => [InternetAddress(ip)],
    );
    expect(await safe('http://bit.ly/x', '192.168.0.1'), isFalse);
    expect(await safe('http://192.168.1.1/admin', '8.8.8.8'), isFalse);
    expect(await safe('file:///etc/hosts', '8.8.8.8'), isFalse);
    expect(await safe('http://bit.ly/x', '67.199.248.10'), isTrue);
  });

  test('redirects written into the page are found', () {
    String? next(String html) => HttpUrlExpander.clientRedirect(html);
    expect(
      next('<meta http-equiv="refresh" content="0; url=https://evil.top/x">'),
      'https://evil.top/x',
    );
    expect(
      next('<script>window.location.replace("https://evil.top/y")</script>'),
      'https://evil.top/y',
    );
    expect(next('<p>hello</p>'), isNull);
  });

  test('a background check learns the target of a short link without ever contacting it', () async {
    final savedLookup = SafeNet.lookup;
    final lookedUp = <String>[], requested = <String>[];
    SafeNet.lookup = (host) async {
      lookedUp.add(host);
      return [InternetAddress('93.184.216.34')];
    };
    Future<String?> expand({required bool background}) => HttpUrlExpander(
      isShortener: (h) => h == 'bit.ly',
      stopAtShortener: background,
    ).expand('https://bit.ly/x');
    try {
      await HttpOverrides.runWithHttpOverrides(
        () async {
          const target = 'https://evil.top/victim-42';
          expect(await expand(background: true), target);
          expect([...lookedUp, ...requested], everyElement('bit.ly'));
          // The person asked about this link: now it is followed.
          expect(await expand(background: false), target);
          expect(requested, contains('evil.top'));
        },
        _TestHttpOverrides((method, uri) async {
          requested.add(uri.host);
          return uri.host == 'bit.ly'
              ? _MockHttpResponse(
                  statusCode: 302,
                  isRedirect: true,
                  headerValues: {
                    HttpHeaders.locationHeader: 'https://evil.top/victim-42',
                  },
                )
              : _MockHttpResponse(statusCode: 200, body: 'hello');
        }),
      );
    } finally {
      SafeNet.lookup = savedLookup;
    }
  });

  test('a redirect that never ends has no answer, not a wrong one', () async {
    final savedLookup = SafeNet.lookup;
    SafeNet.lookup = (host) async => [
      InternetAddress('93.184.216.34'),
    ]; // mock public IP

    try {
      await HttpOverrides.runWithHttpOverrides(
        () async {
          // Case 1: maxHops reached while still on a redirect hop
          final expanderMaxHops = HttpUrlExpander(maxHops: 1);
          final res1 = await expanderMaxHops.expand(
            'http://short.ly/redirect1',
          );
          expect(res1, isNull);

          // Case 2: fully resolved redirect returns landing page
          final expanderSuccess = HttpUrlExpander(maxHops: 3);
          final res2 = await expanderSuccess.expand(
            'http://short.ly/redirect1',
          );
          expect(res2, equals('https://final.target.com/home'));

          // Case 3: meta refresh unresolved due to hop limit
          final expanderMetaLimit = HttpUrlExpander(maxHops: 1);
          final res3 = await expanderMetaLimit.expand('http://short.ly/meta1');
          expect(res3, isNull);

          // Case 4: meta refresh resolved with sufficient hops
          final expanderMetaSuccess = HttpUrlExpander(maxHops: 3);
          final res4 = await expanderMetaSuccess.expand(
            'http://short.ly/meta1',
          );
          expect(res4, equals('https://meta.final.com/welcome'));
        },
        _TestHttpOverrides((method, uri) async {
          if (uri.toString().contains('redirect1')) {
            return _MockHttpResponse(
              statusCode: 302,
              isRedirect: true,
              headerValues: {
                HttpHeaders.locationHeader:
                    'https://intermediate.short.ly/hop2',
              },
            );
          }
          if (uri.toString().contains('hop2')) {
            return _MockHttpResponse(
              statusCode: 301,
              isRedirect: true,
              headerValues: {
                HttpHeaders.locationHeader: 'https://final.target.com/home',
              },
            );
          }
          if (uri.toString().contains('final.target.com')) {
            return _MockHttpResponse(
              statusCode: 200,
              body: 'Welcome to destination',
            );
          }
          if (uri.toString().contains('meta1')) {
            final html =
                '<html><head><meta http-equiv="refresh" content="0; url=https://meta.final.com/welcome"></head></html>';
            final resp = _MockHttpResponse(statusCode: 200, body: html);
            resp.headers.contentType = ContentType.html;
            return resp;
          }
          if (uri.toString().contains('meta.final.com')) {
            return _MockHttpResponse(
              statusCode: 200,
              body: 'Final Meta Landing',
            );
          }
          return _MockHttpResponse(statusCode: 404);
        }),
      );
    } finally {
      SafeNet.lookup = savedLookup;
    }
  });
}

class _TestHttpOverrides extends HttpOverrides {
  _TestHttpOverrides(this.responder);
  final Future<HttpClientResponse> Function(String method, Uri uri) responder;

  @override
  HttpClient createHttpClient(SecurityContext? context) =>
      _MockHttpClient(responder);
}

class _MockHttpResponse extends Stream<List<int>>
    implements HttpClientResponse {
  _MockHttpResponse({
    required this.statusCode,
    this.isRedirect = false,
    Map<String, String>? headerValues,
    this.body = '',
  }) {
    if (headerValues != null) {
      headerValues.forEach((k, v) => headers.set(k, v));
    }
  }

  @override
  final int statusCode;
  @override
  final bool isRedirect;
  final String body;
  @override
  final HttpHeaders headers = _MockHeaders();

  @override
  StreamSubscription<List<int>> listen(
    void Function(List<int> event)? onData, {
    Function? onError,
    void Function()? onDone,
    bool? cancelOnError,
  }) {
    final stream = Stream.value(utf8.encode(body));
    return stream.listen(
      onData,
      onError: onError,
      onDone: onDone,
      cancelOnError: cancelOnError,
    );
  }

  @override
  int get contentLength => utf8.encode(body).length;

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _MockHttpClient implements HttpClient {
  _MockHttpClient(this.responder);
  final Future<HttpClientResponse> Function(String method, Uri uri) responder;

  @override
  dynamic connectionFactory;
  @override
  Duration? connectionTimeout;
  @override
  bool autoUncompress = true;

  @override
  Future<HttpClientRequest> openUrl(String method, Uri url) async {
    final res = await responder(method, url);
    return _MockHttpRequest(res);
  }

  @override
  Future<HttpClientRequest> postUrl(Uri url) => openUrl('POST', url);

  @override
  void close({bool force = false}) {}

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _MockHeaders implements HttpHeaders {
  final Map<String, List<String>> _headers = {};

  @override
  List<String>? operator [](String name) => _headers[name.toLowerCase()];

  @override
  void add(String name, Object value, {bool preserveHeaderCase = false}) {
    _headers.putIfAbsent(name.toLowerCase(), () => []).add(value.toString());
  }

  @override
  void set(String name, Object value, {bool preserveHeaderCase = false}) {
    _headers[name.toLowerCase()] = [value.toString()];
  }

  @override
  String? value(String name) {
    final list = _headers[name.toLowerCase()];
    return (list == null || list.isEmpty) ? null : list.first;
  }

  @override
  ContentType? contentType;

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _MockHttpRequest implements HttpClientRequest {
  _MockHttpRequest(this.response);
  final HttpClientResponse response;
  @override
  final HttpHeaders headers = _MockHeaders();
  @override
  bool followRedirects = false;

  @override
  void add(List<int> data) {}
  @override
  void write(Object? obj) {}
  @override
  Future<HttpClientResponse> close() async => response;

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}
