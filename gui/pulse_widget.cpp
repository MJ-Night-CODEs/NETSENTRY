#include "pulse_widget.h"
#include "theme.h"
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <QToolTip>
#include <algorithm>
#include <cmath>

PulseWidget::PulseWidget(QWidget* parent) : QWidget(parent) {
  setMouseTracking(true);
  setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
  setFixedHeight(58);
  setToolTip(tr("Traffic pulse: packets per second over the whole capture. Click to jump to that moment; red markers are threat findings."));
}

void PulseWidget::setSession(std::shared_ptr<netsentry::CaptureSession> session) {
  session_ = std::move(session);
  buckets_.clear();
  markers_.clear();
  alertsSeen_ = 0;
  cursor_ = -1;
  firstUs_ = 0;
  update();
}

void PulseWidget::refresh() {
  if (!session_) return;
  buckets_ = session_->io_buckets();
  if (session_->size() && !firstUs_) firstUs_ = session_->entry(0).timestamp_us;
  const auto alerts = session_->alerts(alertsSeen_);
  for (const auto& a : alerts) {
    if (a.frame == 0 || a.frame > session_->size()) continue;
    const auto ts = session_->entry(a.frame - 1).timestamp_us;
    markers_.push_back({static_cast<double>(static_cast<std::int64_t>(ts - firstUs_)) / 1e6, a.frame, a.severity,
                        QString::fromStdString(a.finding.rule + ": " + a.finding.evidence)});
  }
  alertsSeen_ += alerts.size();
  update();
}

void PulseWidget::setCursorTime(double seconds) {
  cursor_ = seconds;
  update();
}

QRectF PulseWidget::plotRect() const { return QRectF(8, 8, width() - 16, height() - 18); }

int PulseWidget::bucketAt(double x) const {
  if (buckets_.empty()) return -1;
  const auto r = plotRect();
  const double t = (x - r.left()) / std::max(1.0, r.width());
  if (t < 0 || t > 1) return -1;
  return std::clamp(static_cast<int>(t * static_cast<double>(buckets_.size())), 0, static_cast<int>(buckets_.size()) - 1);
}

void PulseWidget::paintEvent(QPaintEvent*) {
  QPainter p(this);
  p.setRenderHint(QPainter::Antialiasing);
  const auto& c = ui::colors();
  p.fillRect(rect(), c.window);
  p.setPen(c.border);
  p.drawLine(0, height() - 1, width(), height() - 1);
  const auto r = plotRect();
  if (buckets_.empty()) {
    p.setPen(c.muted);
    p.drawText(rect(), Qt::AlignCenter, tr("Traffic pulse appears here as packets arrive"));
    return;
  }
  // Downsample to at most one column per pixel, keeping maxima so bursts stay visible.
  const int columns = std::max(1, static_cast<int>(r.width()));
  const std::size_t n = buckets_.size();
  std::vector<double> peak(static_cast<std::size_t>(std::min<std::size_t>(n, static_cast<std::size_t>(columns))), 0.0);
  std::vector<double> trouble(peak.size(), 0.0);
  for (std::size_t i = 0; i < n; ++i) {
    const std::size_t col = std::min(peak.size() - 1, i * peak.size() / n);
    peak[col] = std::max(peak[col], static_cast<double>(buckets_[i].packets));
    trouble[col] += static_cast<double>(buckets_[i].tcp_problems);
  }
  const double maxv = std::max(1.0, *std::max_element(peak.begin(), peak.end()));
  const double scale = std::log1p(maxv);
  const double step = r.width() / static_cast<double>(peak.size());
  QPainterPath area;
  area.moveTo(r.left(), r.bottom());
  for (std::size_t i = 0; i < peak.size(); ++i) {
    const double h = std::log1p(peak[i]) / scale * r.height();
    const double x = r.left() + (static_cast<double>(i) + 0.5) * step;
    area.lineTo(x, r.bottom() - h);
  }
  area.lineTo(r.right(), r.bottom());
  area.closeSubpath();
  QColor fill = c.accent;
  fill.setAlpha(c.dark ? 70 : 55);
  p.setPen(Qt::NoPen);
  p.setBrush(fill);
  p.drawPath(area);
  QPainterPath line;
  for (std::size_t i = 0; i < peak.size(); ++i) {
    const double h = std::log1p(peak[i]) / scale * r.height();
    const double x = r.left() + (static_cast<double>(i) + 0.5) * step;
    if (i == 0) line.moveTo(x, r.bottom() - h);
    else line.lineTo(x, r.bottom() - h);
  }
  p.setBrush(Qt::NoBrush);
  p.setPen(QPen(c.accent, 1.4));
  p.drawPath(line);
  // TCP trouble ticks along the baseline
  p.setPen(Qt::NoPen);
  p.setBrush(c.warn);
  for (std::size_t i = 0; i < trouble.size(); ++i) {
    if (trouble[i] <= 0) continue;
    const double x = r.left() + static_cast<double>(i) * step;
    p.drawRect(QRectF(x, r.bottom() + 2, std::max(1.5, step), 3));
  }
  // Threat markers
  const double duration = std::max(1.0, static_cast<double>(n));
  for (const auto& m : markers_) {
    const double x = r.left() + std::clamp(m.seconds / duration, 0.0, 1.0) * r.width();
    const QColor col = ui::severityColor(m.severity == netsentry::Severity::note ? netsentry::Severity::warn : m.severity);
    p.setPen(QPen(col, 1.2));
    p.drawLine(QPointF(x, r.top()), QPointF(x, r.bottom()));
    p.setPen(Qt::NoPen);
    p.setBrush(col);
    QPolygonF tri;
    tri << QPointF(x - 4, r.top() - 6) << QPointF(x + 4, r.top() - 6) << QPointF(x, r.top() + 1);
    p.drawPolygon(tri);
  }
  if (cursor_ >= 0) {
    const double x = r.left() + std::clamp(cursor_ / duration, 0.0, 1.0) * r.width();
    p.setPen(QPen(c.text, 1.5));
    p.drawLine(QPointF(x, r.top() - 4), QPointF(x, r.bottom() + 4));
  }
  if (hover_ >= 0) {
    const double x = r.left() + (static_cast<double>(hover_) + 0.5) / static_cast<double>(n) * r.width();
    QColor hc = c.text;
    hc.setAlpha(90);
    p.setPen(QPen(hc, 1, Qt::DashLine));
    p.drawLine(QPointF(x, r.top()), QPointF(x, r.bottom()));
  }
  p.setPen(c.muted);
  QFont f = font();
  f.setPointSizeF(f.pointSizeF() * 0.85);
  p.setFont(f);
  p.drawText(QRectF(r.right() - 160, r.top() - 6, 160, 14), Qt::AlignRight | Qt::AlignTop, tr("peak %1 pkt/s").arg(ui::formatCount(static_cast<quint64>(maxv))));
}

void PulseWidget::mouseMoveEvent(QMouseEvent* event) {
  const int b = bucketAt(event->position().x());
  if (b != hover_) {
    hover_ = b;
    update();
  }
  if (b < 0) return;
  // Marker under the mouse?
  const auto r = plotRect();
  const double duration = std::max(1.0, static_cast<double>(buckets_.size()));
  for (const auto& m : markers_) {
    const double x = r.left() + std::clamp(m.seconds / duration, 0.0, 1.0) * r.width();
    if (std::abs(x - event->position().x()) <= 4) {
      QToolTip::showText(event->globalPosition().toPoint(), tr("Frame %1 — %2").arg(m.frame).arg(m.text), this);
      return;
    }
  }
  const auto& bk = buckets_[static_cast<std::size_t>(b)];
  QString text = tr("%1 s: %2 packets, %3").arg(b).arg(ui::formatCount(bk.packets), ui::formatBytes(bk.bytes));
  if (bk.tcp_problems) text += tr("\n%1 TCP problems").arg(bk.tcp_problems);
  if (bk.alerts) text += tr("\n%1 threat findings").arg(bk.alerts);
  QToolTip::showText(event->globalPosition().toPoint(), text, this);
}

void PulseWidget::mousePressEvent(QMouseEvent* event) {
  if (event->button() != Qt::LeftButton || buckets_.empty()) return;
  const auto r = plotRect();
  const double duration = std::max(1.0, static_cast<double>(buckets_.size()));
  for (const auto& m : markers_) {
    const double x = r.left() + std::clamp(m.seconds / duration, 0.0, 1.0) * r.width();
    if (std::abs(x - event->position().x()) <= 4) {
      emit frameClicked(m.frame);
      return;
    }
  }
  const double t = std::clamp((event->position().x() - r.left()) / std::max(1.0, r.width()), 0.0, 1.0);
  emit timeClicked(t * duration);
}

void PulseWidget::leaveEvent(QEvent*) {
  hover_ = -1;
  update();
}
