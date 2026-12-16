#include "icons.h"
#include "theme.h"
#include <QHash>
#include <QPainter>
#include <QPainterPath>
#include <QPixmap>

namespace ui {
namespace {
QHash<QString, QIcon> g_cache;

void draw(QPainter& p, const QString& n) {
  const auto& c = colors();
  QPen pen(c.text, 2.2, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin);
  p.setPen(pen);
  p.setBrush(Qt::NoBrush);
  auto accentFill = [&] { p.setPen(Qt::NoPen); p.setBrush(c.accent); };

  if (n == "start" || n == "app") {
    // A fin cutting through a wave: capture is "listening" to the line.
    QPainterPath fin;
    fin.moveTo(7, 22);
    fin.cubicTo(11, 18, 15, 9, 22, 5);
    fin.cubicTo(20, 11, 21, 17, 25, 22);
    fin.closeSubpath();
    accentFill();
    p.drawPath(fin);
    QPen wave(n == "app" ? c.accent : c.text, 2.2, Qt::SolidLine, Qt::RoundCap);
    p.setPen(wave);
    p.setBrush(Qt::NoBrush);
    QPainterPath w;
    w.moveTo(3, 26);
    w.cubicTo(8, 23, 11, 29, 16, 26);
    w.cubicTo(21, 23, 24, 29, 29, 26);
    p.drawPath(w);
  } else if (n == "stop") {
    p.setPen(Qt::NoPen);
    p.setBrush(c.danger);
    p.drawRoundedRect(QRectF(8, 8, 16, 16), 2.5, 2.5);
  } else if (n == "restart" || n == "reload") {
    QPainterPath arc;
    arc.arcMoveTo(QRectF(7, 7, 18, 18), 60);
    arc.arcTo(QRectF(7, 7, 18, 18), 60, 280);
    p.drawPath(arc);
    p.setPen(Qt::NoPen);
    p.setBrush(n == "restart" ? c.accent : c.text);
    QPolygonF head;
    head << QPointF(21, 4) << QPointF(26, 10) << QPointF(18.5, 11.5);
    p.drawPolygon(head);
  } else if (n == "options") {
    p.drawEllipse(QPointF(16, 16), 5, 5);
    for (int i = 0; i < 8; ++i) {
      p.save();
      p.translate(16, 16);
      p.rotate(i * 45);
      p.drawLine(QPointF(0, -8), QPointF(0, -11));
      p.restore();
    }
  } else if (n == "open") {
    QPainterPath f;
    f.moveTo(4, 25);
    f.lineTo(4, 8);
    f.lineTo(12, 8);
    f.lineTo(15, 11);
    f.lineTo(26, 11);
    f.lineTo(26, 14);
    p.drawPath(f);
    QPainterPath front;
    front.moveTo(4, 25);
    front.lineTo(8, 15);
    front.lineTo(29, 15);
    front.lineTo(25, 25);
    front.closeSubpath();
    p.drawPath(front);
  } else if (n == "save") {
    p.drawRoundedRect(QRectF(6, 6, 20, 20), 2, 2);
    p.drawRect(QRectF(11, 6, 10, 6));
    p.drawRect(QRectF(10, 17, 12, 9));
  } else if (n == "close") {
    p.drawLine(QPointF(9, 9), QPointF(23, 23));
    p.drawLine(QPointF(23, 9), QPointF(9, 23));
  } else if (n == "find") {
    p.drawEllipse(QPointF(14, 14), 7, 7);
    p.drawLine(QPointF(19, 19), QPointF(26, 26));
  } else if (n == "prev" || n == "next") {
    const bool up = n == "prev";
    QPolygonF a;
    if (up) a << QPointF(8, 19) << QPointF(16, 11) << QPointF(24, 19);
    else a << QPointF(8, 13) << QPointF(16, 21) << QPointF(24, 13);
    p.drawPolyline(a);
  } else if (n == "first" || n == "last") {
    const bool top = n == "first";
    QPolygonF a;
    if (top) a << QPointF(8, 21) << QPointF(16, 13) << QPointF(24, 21);
    else a << QPointF(8, 11) << QPointF(16, 19) << QPointF(24, 11);
    p.drawPolyline(a);
    p.drawLine(QPointF(8, top ? 8 : 24), QPointF(24, top ? 8 : 24));
  } else if (n == "goto") {
    p.drawLine(QPointF(6, 16), QPointF(24, 16));
    QPolygonF a;
    a << QPointF(18, 10) << QPointF(25, 16) << QPointF(18, 22);
    p.drawPolyline(a);
    p.drawLine(QPointF(27, 8), QPointF(27, 24));
  } else if (n == "autoscroll") {
    for (int y : {7, 12, 17}) p.drawLine(QPointF(6, y), QPointF(18, y));
    p.setPen(QPen(c.accent, 2.2, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
    p.drawLine(QPointF(24, 6), QPointF(24, 25));
    QPolygonF a;
    a << QPointF(19, 20) << QPointF(24, 26) << QPointF(29, 20);
    p.drawPolyline(a);
  } else if (n == "colorize") {
    const QColor sw[4] = {QColor("#e7e6ff"), QColor("#daeeff"), QColor("#e4ffc7"), QColor("#a40000")};
    p.setPen(QPen(c.border, 1));
    for (int i = 0; i < 4; ++i) {
      p.setBrush(sw[i]);
      p.drawRect(QRectF(6, 5 + i * 6, 20, 5));
    }
  } else if (n == "zoomin" || n == "zoomout" || n == "zoomreset") {
    p.drawEllipse(QPointF(14, 14), 8, 8);
    p.drawLine(QPointF(20, 20), QPointF(27, 27));
    if (n != "zoomreset") p.drawLine(QPointF(10, 14), QPointF(18, 14));
    if (n == "zoomin") p.drawLine(QPointF(14, 10), QPointF(14, 18));
    if (n == "zoomreset") { QFont f; f.setPixelSize(9); f.setBold(true); p.setFont(f); p.drawText(QRectF(6, 6, 16, 16), Qt::AlignCenter, "1"); }
  } else if (n == "resize") {
    p.drawLine(QPointF(16, 6), QPointF(16, 26));
    QPolygonF l, r;
    l << QPointF(10, 12) << QPointF(5, 16) << QPointF(10, 20);
    r << QPointF(22, 12) << QPointF(27, 16) << QPointF(22, 20);
    p.drawPolyline(l);
    p.drawPolyline(r);
    p.drawLine(QPointF(5, 16), QPointF(12, 16));
    p.drawLine(QPointF(20, 16), QPointF(27, 16));
  } else if (n == "threat") {
    QPainterPath shield;
    shield.moveTo(16, 4);
    shield.lineTo(26, 8);
    shield.cubicTo(26, 18, 22, 24, 16, 28);
    shield.cubicTo(10, 24, 6, 18, 6, 8);
    shield.closeSubpath();
    p.drawPath(shield);
    p.setPen(QPen(c.danger, 2.4, Qt::SolidLine, Qt::RoundCap));
    p.drawLine(QPointF(16, 10), QPointF(16, 17));
    p.drawPoint(QPointF(16, 21.5));
  } else if (n == "expert") {
    p.drawEllipse(QPointF(16, 16), 11, 11);
    p.setPen(QPen(c.text, 2.6, Qt::SolidLine, Qt::RoundCap));
    p.drawPoint(QPointF(16, 10));
    p.drawLine(QPointF(16, 14.5), QPointF(16, 22));
  } else if (n == "apply") {
    p.setPen(QPen(c.accent, 2.6, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
    p.drawLine(QPointF(6, 16), QPointF(23, 16));
    QPolygonF a;
    a << QPointF(17, 9) << QPointF(24, 16) << QPointF(17, 23);
    p.drawPolyline(a);
  } else if (n == "clear") {
    p.setPen(QPen(c.muted, 2.2, Qt::SolidLine, Qt::RoundCap));
    p.drawLine(QPointF(10, 10), QPointF(22, 22));
    p.drawLine(QPointF(22, 10), QPointF(10, 22));
  } else if (n == "bookmark") {
    QPainterPath b;
    b.moveTo(9, 5);
    b.lineTo(23, 5);
    b.lineTo(23, 27);
    b.lineTo(16, 21);
    b.lineTo(9, 27);
    b.closeSubpath();
    p.drawPath(b);
  } else if (n == "follow") {
    p.drawLine(QPointF(5, 11), QPointF(22, 11));
    p.drawLine(QPointF(10, 21), QPointF(27, 21));
    p.setPen(QPen(c.accent, 2.2, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
    QPolygonF a, b;
    a << QPointF(18, 7) << QPointF(22, 11) << QPointF(18, 15);
    b << QPointF(14, 17) << QPointF(10, 21) << QPointF(14, 25);
    p.drawPolyline(a);
    p.drawPolyline(b);
  } else if (n == "stats" || n == "graph") {
    p.drawLine(QPointF(5, 27), QPointF(27, 27));
    p.setPen(Qt::NoPen);
    p.setBrush(c.accent);
    const double h[4] = {8, 15, 11, 19};
    for (int i = 0; i < 4; ++i) p.drawRect(QRectF(7 + i * 5.5, 25 - h[i], 3.5, h[i]));
  } else {
    p.drawEllipse(QPointF(16, 16), 4, 4);
  }
}
}  // namespace

QIcon icon(const QString& name) {
  const auto it = g_cache.constFind(name);
  if (it != g_cache.constEnd()) return *it;
  QIcon result;
  for (int size : {16, 20, 24, 32, 48, 64}) {
    QPixmap pm(size, size);
    pm.fill(Qt::transparent);
    QPainter p(&pm);
    p.setRenderHint(QPainter::Antialiasing);
    p.scale(size / 32.0, size / 32.0);
    draw(p, name);
    p.end();
    result.addPixmap(pm);
  }
  g_cache.insert(name, result);
  return result;
}

void clearIconCache() { g_cache.clear(); }

}  // namespace ui
