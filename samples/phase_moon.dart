import 'dart:math' as math;
import 'dart:ui' as ui;

import 'package:flutter/material.dart';

import '../../../app/theme.dart';
import 'moon_images.dart';

/// A small still moon, [light] of it lit (0 new .. 1 full). Needs no SkyStage.
///
/// With [eclipsed] it is a blood moon: a scam was stopped here.
class PhaseMoon extends StatefulWidget {
  const PhaseMoon({
    super.key,
    required this.light,
    required this.size,
    this.eclipsed = false,
    this.child,
  });

  final double light;
  final double size;
  final bool eclipsed;

  /// On the moon, e.g. a count or a tick.
  final Widget? child;

  @override
  State<PhaseMoon> createState() => _PhaseMoonState();
}

class _PhaseMoonState extends State<PhaseMoon> {
  @override
  void initState() {
    super.initState();
    MoonImages.ensureLoaded();
  }

  @override
  Widget build(BuildContext context) => SizedBox.square(
    dimension: widget.size,
    child: Stack(
      fit: StackFit.expand,
      children: [
        TweenAnimationBuilder<double>(
          tween: Tween(end: widget.light.clamp(0.0, 1.0)),
          duration: MediaQuery.disableAnimationsOf(context)
              ? Duration.zero
              : const Duration(milliseconds: 500),
          curve: Curves.easeOutCubic,
          builder: (context, light, _) => RepaintBoundary(
            child: CustomPaint(
              painter: _PhasePainter(light: light, eclipsed: widget.eclipsed),
            ),
          ),
        ),
        if (widget.child != null) Center(child: widget.child),
      ],
    ),
  );
}

class _PhasePainter extends CustomPainter {
  _PhasePainter({required this.light, required this.eclipsed})
    : super(repaint: MoonImages.loaded);

  final double light;
  final bool eclipsed;

  /// The picture is grey; this is the light on it (as on Home).
  static final _moonlight = () {
    const c = EclipseColors.moon, gain = 1.12;
    return ColorFilter.matrix([
      c.r * gain, 0, 0, 0, 0, //
      0, c.g * gain, 0, 0, 0,
      0, 0, c.b * gain, 0, 0,
      0, 0, 0, 1, 0,
    ]);
  }();

  @override
  void paint(Canvas canvas, Size size) {
    final center = size.center(Offset.zero);
    final r = size.shortestSide / 2 * 0.86;
    final disc = Rect.fromCircle(center: center, radius: r);
    final glow = eclipsed ? EclipseColors.flareRed : EclipseColors.moonGlow;
    canvas.drawCircle(
      center,
      r * 1.16,
      Paint()
        ..shader = RadialGradient(
          colors: [
            glow.withValues(alpha: eclipsed ? 0.75 : 0.10 + 0.40 * light),
            glow.withValues(alpha: 0),
          ],
          stops: const [0.80, 1],
        ).createShader(Rect.fromCircle(center: center, radius: r * 1.16)),
    );
    canvas
      ..save()
      ..clipPath(Path()..addOval(disc));
    _surface(canvas, disc);
    if (eclipsed) {
      canvas.drawCircle(
        center,
        r * 0.93,
        Paint()
          ..color = EclipseColors.dangerTop
          ..maskFilter = MaskFilter.blur(BlurStyle.normal, r * 0.05),
      );
    } else if (light < 1) {
      canvas.drawPath(
        _shadow(center, r),
        Paint()
          ..color = EclipseColors.skyMid.withValues(alpha: 0.84)
          ..maskFilter = MaskFilter.blur(BlurStyle.normal, r * 0.05),
      );
    }
    canvas.restore();
    canvas.drawCircle(
      center,
      r,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = math.max(1, r * 0.03)
        ..color = eclipsed
            ? EclipseColors.bloodMoon
            : EclipseColors.moon.withValues(alpha: 0.35),
    );
  }

  void _surface(Canvas canvas, Rect disc) {
    final ui.Image? picture = MoonImages.loaded.value?.full;
    if (picture == null) {
      canvas.drawRect(disc, Paint()..color = EclipseColors.moon);
      return;
    }
    canvas.drawImageRect(
      picture,
      Offset.zero & Size(picture.width.toDouble(), picture.height.toDouble()),
      disc,
      Paint()
        ..filterQuality = FilterQuality.medium
        ..colorFilter = _moonlight,
    );
  }

  /// Everything the sun does not reach; the light grows from the right.
  Path _shadow(Offset c, double r) {
    final edge = r * (1 - 2 * light); // terminator: +r new, -r full
    final path = Path()
      ..moveTo(c.dx, c.dy + r)
      ..arcTo(
        Rect.fromCircle(center: c, radius: r * 1.02),
        math.pi / 2,
        math.pi,
        false,
      );
    for (var i = 0; i <= 24; i++) {
      final a = -math.pi / 2 + math.pi * i / 24;
      path.lineTo(c.dx + edge * math.cos(a), c.dy + r * math.sin(a));
    }
    return path..close();
  }

  @override
  bool shouldRepaint(_PhasePainter old) =>
      old.light != light || old.eclipsed != eclipsed;
}
