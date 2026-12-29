import 'dart:math';

/// Tells public addresses from private ones, however they are written.
/// Part of the app's link code.
class UrlUtils {
  UrlUtils._();

  /// Lower-case host without "www." and without trailing root dots
  /// ("hbl.com." is the same site as "hbl.com").
  static String hostOf(Uri uri) {
    var h = uri.host.toLowerCase().replaceAll(RegExp(r'\.+$'), '');
    if (h.startsWith('www.')) h = h.substring(4);
    return h;
  }

  /// Any way of writing an IP address instead of a name: dotted IPv4,
  /// IPv6, a single decimal number (http://2130706433), hex (0x7f000001)
  /// or dotted octal / hex parts.
  static bool isIpAddress(String host) {
    final h = host
        .replaceAll(RegExp(r'^\[|\]$'), '')
        .replaceAll(RegExp(r'\.+$'), '');
    if (h.contains(':')) {
      try {
        Uri.parseIPv6Address(h.split('%').first);
        return true;
      } catch (_) {
        return false;
      }
    }
    return ipv4Value(h) != null;
  }

  /// Addresses that must never be fetched from the phone (the URL expander
  /// would otherwise poke the user's router / local services - SSRF):
  /// loopback, private LAN ranges, link-local, CGNAT, "localhost", ".local".
  static bool isPrivateHost(String host) {
    final h = host
        .toLowerCase()
        .replaceAll(RegExp(r'^\[|\]$'), '')
        .replaceAll(RegExp(r'\.+$'), '');
    if (h == 'localhost' ||
        h.endsWith('.localhost') ||
        h.endsWith('.local') ||
        h.endsWith('.internal') ||
        h.endsWith('.lan') ||
        h.endsWith('.home.arpa')) {
      return true;
    }
    if (h.contains(':')) return _privateIpv6(h);
    final v4 = ipv4Value(h);
    if (v4 == null) return false;
    return _privateIpv4(v4);
  }

  /// Full IPv6 parse (so hex-written mapped addresses like ::ffff:7f00:1 or
  /// ::ffff:c0a8:1 are recognised): loopback, unspecified, link-local
  /// fe80::/10, unique-local fc00::/7, IPv4-mapped ::ffff:0:0/96,
  /// IPv4-compatible ::/96, NAT64 64:ff9b::/96, 6to4 2002::/16, and
  /// RFC 8215 local translation prefix 64:ff9b:1::/48.
  static bool _privateIpv6(String h) {
    final List<int> b;
    try {
      b = Uri.parseIPv6Address(h.split('%').first);
    } catch (_) {
      return true; // unparsable "IPv6" - never connect to it
    }
    bool zero(int from, int to) => b.sublist(from, to).every((x) => x == 0);
    int v4At() => (b[12] << 24) | (b[13] << 16) | (b[14] << 8) | b[15];
    if (zero(0, 15) && (b[15] == 0 || b[15] == 1)) return true; // :: and ::1
    if (b[0] == 0xfe && (b[1] & 0xc0) == 0x80) return true; // fe80::/10
    if (b[0] == 0xfe && (b[1] & 0xc0) == 0xc0)
      return true; // fec0::/10 site-local (RFC 3879)
    if ((b[0] & 0xfe) == 0xfc) return true; // fc00::/7
    if (b[0] == 0xff) return true; // multicast
    if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8)
      return true; // 2001:db8::/32 documentation
    if (b[0] == 0x01 && b[1] == 0x00 && zero(2, 8))
      return true; // 100::/64 discard
    if (zero(0, 10) && b[10] == 0xff && b[11] == 0xff)
      return _privateIpv4(v4At()); // ::ffff:a.b.c.d
    if (zero(0, 12)) return _privateIpv4(v4At()); // ::a.b.c.d (deprecated)
    if (b[0] == 0x00 &&
        b[1] == 0x64 &&
        b[2] == 0xff &&
        b[3] == 0x9b &&
        zero(4, 12))
      return _privateIpv4(v4At()); // 64:ff9b::
    if (b[0] == 0x20 && b[1] == 0x02) {
      final v4_6to4 = (b[2] << 24) | (b[3] << 16) | (b[4] << 8) | b[5];
      if (_privateIpv4(v4_6to4)) return true; // 2002::/16 6to4
    }
    if (b[0] == 0x00 &&
        b[1] == 0x64 &&
        b[2] == 0xff &&
        b[3] == 0x9b &&
        b[4] == 0x00 &&
        b[5] == 0x01) {
      return true; // 64:ff9b:1::/48 RFC 8215 local translation
    }
    return false;
  }

  static bool _privateIpv4(int v4) {
    bool inRange(String net, int bits) {
      final base = ipv4Value(net)!;
      final mask = bits == 0 ? 0 : (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF;
      return (v4 & mask) == (base & mask);
    }

    return inRange('0.0.0.0', 8) ||
        inRange('10.0.0.0', 8) ||
        inRange('100.64.0.0', 10) ||
        inRange('127.0.0.0', 8) ||
        inRange('169.254.0.0', 16) ||
        inRange('172.16.0.0', 12) ||
        inRange('192.0.0.0', 24) ||
        inRange('192.0.2.0', 24) ||
        inRange('192.168.0.0', 16) ||
        inRange('198.18.0.0', 15) ||
        inRange('198.51.100.0', 24) ||
        inRange('203.0.113.0', 24) ||
        inRange('224.0.0.0', 3);
  }

  /// IPv4 in any notation (dotted, single decimal, hex, octal parts) -> 32-bit
  /// value, or null if [host] is not an IPv4 address. Mirrors how browsers /
  /// inet_aton read "2130706433", "0x7f000001", "0177.0.0.1", "127.1".
  static int? ipv4Value(String host) {
    final clean = host.replaceAll(RegExp(r'\.+$'), '');
    if (clean.isEmpty) return null;
    final parts = clean.split('.');
    if (parts.isEmpty || parts.length > 4) return null;
    final nums = <int>[];
    for (final p in parts) {
      final int? n;
      if (RegExp(r'^0x[0-9a-f]+$', caseSensitive: false).hasMatch(p)) {
        n = int.tryParse(p.substring(2), radix: 16);
      } else if (RegExp(r'^0[0-7]+$').hasMatch(p)) {
        n = int.tryParse(p.substring(1), radix: 8);
      } else if (RegExp(r'^0\d+$').hasMatch(p)) {
        return null; // "08", "09": invalid octal - inet_aton rejects it, so do we
      } else if (RegExp(r'^\d+$').hasMatch(p)) {
        n = int.tryParse(p);
      } else {
        return null;
      }
      if (n == null) return null;
      nums.add(n);
    }
    var value = 0;
    for (var i = 0; i < nums.length - 1; i++) {
      if (nums[i] > 255) return null;
      value = value * 256 + nums[i];
    }
    final rest = 4 - (nums.length - 1);
    final last = nums.last;
    if (last >= pow(256, rest)) return null;
    return value * pow(256, rest).toInt() + last;
  }
}
