import 'dart:async';
import 'dart:io';

import 'hosts.dart';

/// Network guard shared by every outgoing request (URL expander, feeds, rule
/// packs, RDAP, Safe Browsing).
///
/// DNS-rebinding safe: the host name is resolved ONCE, every address is
/// checked (no loopback / LAN / link-local / CGNAT / mapped-private IPv6),
/// and the socket is then opened to that exact, already-checked address via
/// [HttpClient.connectionFactory]. A second DNS answer (TTL=0 rebinding to
/// 127.0.0.1) is therefore never used. TLS still verifies the certificate for
/// the real host name (SNI).
class SafeNet {
  SafeNet._();

  /// Resolver, replaceable in tests.
  static Future<List<InternetAddress>> Function(String host) lookup =
      InternetAddress.lookup;

  /// The public address to connect to, or null if [host] is (or resolves to)
  /// anything private. ALL answers must be public: one private answer in a
  /// mixed set is treated as an attack.
  static Future<InternetAddress?> resolvePublic(
    String host, {
    Duration timeout = const Duration(seconds: 4),
  }) async {
    if (host.isEmpty || UrlUtils.isPrivateHost(host)) return null;
    final literal = InternetAddress.tryParse(
      host.replaceAll(RegExp(r'^\[|\]$'), ''),
    );
    if (literal != null) {
      if (literal.isLoopback ||
          literal.isLinkLocal ||
          literal.isMulticast ||
          UrlUtils.isPrivateHost(literal.address)) {
        return null;
      }
      return literal;
    }
    if (UrlUtils.isIpAddress(host)) {
      final v4 = UrlUtils.ipv4Value(host);
      if (v4 == null) return null;
      final ipStr = [
        (v4 >> 24) & 255,
        (v4 >> 16) & 255,
        (v4 >> 8) & 255,
        v4 & 255,
      ].join('.');
      if (UrlUtils.isPrivateHost(ipStr)) return null;
      return InternetAddress(ipStr);
    }
    try {
      final addrs = await lookup(host).timeout(timeout);
      if (addrs.isEmpty) return null;
      final bad = addrs.any(
        (a) =>
            a.isLoopback ||
            a.isLinkLocal ||
            a.isMulticast ||
            UrlUtils.isPrivateHost(a.address),
      );
      return bad ? null : addrs.first;
    } catch (_) {
      return null;
    }
  }

  /// An HttpClient whose connections can only go to checked public addresses,
  /// and that never follows redirects by itself (callers re-check every hop).
  static HttpClient client({Duration timeout = const Duration(seconds: 6)}) {
    final client = HttpClient()
      ..connectionTimeout = timeout
      ..autoUncompress = true;
    client.connectionFactory =
        (Uri uri, String? proxyHost, int? proxyPort) async {
          if (uri.scheme != 'http' && uri.scheme != 'https')
            throw const SocketException('Only http/https');
          final address = await resolvePublic(uri.host, timeout: timeout);
          if (address == null)
            throw SocketException(
              'Blocked private / unresolvable host: ${uri.host}',
            );
          final port = uri.hasPort
              ? uri.port
              : (uri.scheme == 'https' ? 443 : 80);
          if (port != 80 && port != 443 && port != 8080 && port != 8443) {
            throw const SocketException(
              'Port blocked by network security policy',
            );
          }
          if (uri.scheme == 'https') {
            Socket? raw;
            var cancelled = false;
            final socket = Socket.connect(address, port, timeout: timeout)
                .then((s) async {
                  if (cancelled) {
                    s.destroy();
                    throw const SocketException('Connection cancelled');
                  }
                  raw = s;
                  try {
                    final sniHost = uri.host.replaceAll(RegExp(r'^\[|\]$'), '');
                    return await SecureSocket.secure(s, host: sniHost).timeout(
                      timeout,
                      onTimeout: () {
                        s.destroy();
                        throw SocketException(
                          'TLS handshake timeout for $sniHost',
                        );
                      },
                    );
                  } catch (e) {
                    s.destroy();
                    rethrow;
                  }
                })
                .then((s) {
                  if (cancelled) {
                    s.destroy();
                    throw const SocketException('Connection cancelled');
                  }
                  return s;
                });
            return ConnectionTask.fromSocket(socket, () {
              cancelled = true;
              raw?.destroy();
            });
          }
          Socket? rawHttp;
          var cancelled = false;
          final socket = Socket.connect(address, port, timeout: timeout).then((
            s,
          ) {
            if (cancelled) {
              s.destroy();
              throw const SocketException('Connection cancelled');
            }
            rawHttp = s;
            return s;
          });
          return ConnectionTask.fromSocket(socket, () {
            cancelled = true;
            rawHttp?.destroy();
          });
        };
    return client;
  }
}
