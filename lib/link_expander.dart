import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'hosts.dart';
import 'safe_net.dart';

/// Follows short links (bit.ly, tinyurl ...) to the real address WITHOUT
/// opening the final website in a browser.
///
///  1. HEAD request, read the "Location" header of each hop.
///  2. If HEAD is refused (403 / 405 / 400 / 501 - common behind Cloudflare /
///     bot walls) the same hop is retried with GET.
///  3. A 200 page from the SHORTENER is inspected (first 64 KB only) for
///     client-side redirects: <meta http-equiv="refresh" ...> and
///     window.location / location.href / location.replace(...).
///  4. Safety: only http/https; never connects to the phone's own network
///     (router 192.168.x.x, localhost, link-local ...) - checked on the name
///     AND on the resolved addresses, so DNS tricks don't work either.
///  5. Privacy: page BODIES are only downloaded from link shorteners
///     ([isShortener]); the scam site itself only ever sees header requests,
///     and with [stopAtShortener] (background scans) nothing at all.
class HttpUrlExpander {
  HttpUrlExpander({
    this.maxHops = 5,
    this.timeout = const Duration(seconds: 4),
    this.isShortener,
    this.stopAtShortener = false,
  });

  final int maxHops;
  final Duration timeout;
  final bool Function(String host)? isShortener;

  /// Read where the short link points, but never contact that site: a message
  /// that was only RECEIVED must not tell its sender "this phone is active".
  final bool stopAtShortener;

  /// Public, so tests (and callers) can reuse the same rule. The real
  /// connection is pinned to the checked address (see [SafeNet]), so a DNS
  /// answer that changes between this check and the request cannot be used.
  static Future<bool> isSafeTarget(
    Uri uri, {
    Future<List<InternetAddress>> Function(String host)? lookup,
  }) async {
    if (uri.scheme != 'http' && uri.scheme != 'https') return false;
    if (lookup == null) return await SafeNet.resolvePublic(uri.host) != null;
    final saved = SafeNet.lookup;
    SafeNet.lookup = lookup;
    try {
      return await SafeNet.resolvePublic(uri.host) != null;
    } finally {
      SafeNet.lookup = saved;
    }
  }

  static const _headRefused = {400, 403, 405, 501};
  static final _metaRefresh = RegExp(
    r'''<meta[^>]+(?:http-equiv\s*=\s*["']?refresh["']?[^>]*content\s*=\s*["']?\s*\d+\s*;\s*url\s*=\s*['"]?([^"'>\s]+)['"]?|content\s*=\s*["']?\s*\d+\s*;\s*url\s*=\s*['"]?([^"'>\s]+)['"]?[^>]*http-equiv\s*=\s*["']?refresh["']?)''',
    caseSensitive: false,
  );
  static final _jsLocation = RegExp(
    r'''(?:window\.|document\.|top\.)?location(?:\.href)?\s*=\s*["']([^"']+)["']|location\.replace\(\s*["']([^"']+)["']\s*\)''',
    caseSensitive: false,
  );

  /// Strips enclosing quotes (' or ") if present.
  static String? _stripQuotes(String? s) {
    if (s == null) return null;
    var trimmed = s.trim();
    while (trimmed.length >= 2 &&
        ((trimmed.startsWith("'") && trimmed.endsWith("'")) ||
            (trimmed.startsWith('"') && trimmed.endsWith('"')))) {
      trimmed = trimmed.substring(1, trimmed.length - 1).trim();
    }
    if (trimmed.startsWith("'") || trimmed.startsWith('"')) {
      trimmed = trimmed.substring(1).trim();
    }
    if (trimmed.endsWith("'") || trimmed.endsWith('"')) {
      trimmed = trimmed.substring(0, trimmed.length - 1).trim();
    }
    return trimmed.isEmpty ? null : trimmed;
  }

  /// Extracts a client-side redirect target from HTML (public for tests).
  static String? clientRedirect(String html) {
    final m = _metaRefresh.firstMatch(html);
    if (m != null) return _stripQuotes(m[1] ?? m[2]);
    final j = _jsLocation.firstMatch(html);
    return j == null ? null : _stripQuotes(j[1] ?? j[2]);
  }

  Future<String?> expand(String url) async {
    final start = Uri.tryParse(url);
    if (start == null || start.host.isEmpty) return null;
    final client = SafeNet.client(timeout: timeout); // pinned to checked IPs
    var current = start;
    final visited = <Uri>{};
    final deadline = DateTime.now().add(timeout * 2);
    // The hop check above only runs BETWEEN hops; a server trickling a body
    // (each chunk just inside [timeout]) is cut off by force-closing the
    // client at the deadline - the pending read / request then fails.
    var expired = false;
    final killer = Timer(timeout * 2, () {
      expired = true;
      client.close(force: true);
    });
    var unresolvedRedirect = false;
    try {
      for (var hop = 0; hop < maxHops; hop++) {
        if (DateTime.now().isAfter(deadline)) break;
        if (!visited.add(current)) break; // prevent cyclic redirects
        final shortener = isShortener?.call(UrlUtils.hostOf(current)) ?? true;
        if (stopAtShortener && !shortener) {
          unresolvedRedirect = false;
          break;
        }
        if (!await isSafeTarget(current)
            .timeout(timeout, onTimeout: () => false))
          break;
        var method = 'HEAD';
        var res = await _send(client, method, current);
        if (_headRefused.contains(res.statusCode) && shortener) {
          await _safeDrain(res);
          method = 'GET';
          res = await _send(client, method, current);
        }
        final location = res.headers.value(HttpHeaders.locationHeader);
        if (res.isRedirect && location != null) {
          await _safeDrain(res);
          unresolvedRedirect = true;
          current = current.resolve(location);
          continue;
        }
        String? next;
        final isHtml = (res.headers.contentType?.mimeType ?? '').contains(
          'html',
        );
        if (res.statusCode == 200 && isHtml && shortener) {
          if (method == 'HEAD') {
            await _safeDrain(res); // HEAD has no body - fetch the page itself
            res = await _send(client, 'GET', current);
          }
          next = clientRedirect(await _readStart(res));
        } else {
          await _safeDrain(res);
        }
        if (next != null) {
          unresolvedRedirect = true;
          current = current.resolve(next.trim());
          continue;
        }
        unresolvedRedirect = false;
        break;
      }
    } catch (_) {
      // offline / blocked: return whatever we reached so far
    } finally {
      killer.cancel();
      client.close(force: true);
    }
    // Cut off mid-page: a client-side redirect may be hidden in the part
    // that never arrived, so the address reached is not the final one.
    if (expired) unresolvedRedirect = true;
    if (unresolvedRedirect) return null;
    return current.toString() == start.toString() ? null : current.toString();
  }

  Future<HttpClientResponse> _send(
    HttpClient client,
    String method,
    Uri uri,
  ) async {
    final req = await client.openUrl(method, uri).timeout(timeout);
    req.followRedirects = false;
    req.headers.set(
      HttpHeaders.userAgentHeader,
      // An ordinary phone browser: naming Chaukidar told scammers which
      // victims are protected (and let them show it a harmless page).
      'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 '
      '(KHTML, like Gecko) Chrome/142.0.0.0 Mobile Safari/537.36',
    );
    return req.close().timeout(timeout);
  }

  /// First 64 KB of the page (enough for `<head>` redirects); the rest is dropped.
  Future<String> _readStart(HttpClientResponse res) async {
    const limit = 64 * 1024;
    final bytes = <int>[];
    try {
      await for (final chunk in res.timeout(timeout)) {
        final remaining = limit - bytes.length;
        if (chunk.length >= remaining) {
          bytes.addAll(chunk.sublist(0, remaining));
          break; // cancels the rest of the download cleanly
        } else {
          bytes.addAll(chunk);
        }
      }
    } catch (_) {}
    return utf8.decode(bytes, allowMalformed: true); // UTF-8, not Latin-1
  }

  /// Bounded drainage protecting against decompression/gzip bombs and Slowloris streams.
  Future<void> _safeDrain(HttpClientResponse res) async {
    try {
      const maxDrain = 8 * 1024;
      var count = 0;
      await for (final chunk in res.timeout(const Duration(seconds: 1))) {
        count += chunk.length;
        if (count >= maxDrain) break;
      }
    } catch (_) {}
  }
}
