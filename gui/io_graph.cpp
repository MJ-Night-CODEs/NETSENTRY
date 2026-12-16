#include "io_graph.h"
#include "icons.h"
#include "theme.h"
#include <QCheckBox>
#include <QComboBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <QPushButton>
#include <QToolTip>
#include <QVBoxLayout>
#include <algorithm>
#include <cmath>

namespace {
double niceCeil(double v) {
  if (v <= 0) return 1;
  const double exp = std::pow(10.0, std::floor(std::log10(v)));
  for (double m : {1.0, 2.0, 2.5, 5.0, 10.0})
    if (m * exp >= v) return m * exp;
  return 10 * exp;
}
QString compact(double v) {
  if (v >= 1e9) return QString::number(v / 1e9, 'f', 1) + "G";
  if (v >= 1e6) return QString::number(v / 1e6, 'f', 1) + "M";
  if (v >= 1e3) return QString::number(v / 1e3, 'f', 1) + "k";
  return QString::number(v, 'f', v < 10 && v != std::floor(v) ? 1 : 0);
}
}  // namespace

IoGraphWidget::IoGraphWidget(QWidget* parent) : QWidget(parent) {
  setMouseTracking(true);
  setMinimumHeight(260);
}

void IoGraphWidget::setData(std::vector<Series> series, double interval, const QString& unit) {
  series_ = std::move(series);
  interval_ = interval;
  unit_ = unit;
  update();
}

QRectF IoGraphWidget::plot() const { return QRectF(64, 16, width() - 120, height() - 52); }

void IoGraphWidget::paintEvent(QPaintEvent*) {
  QPainter p(this);
  p.setRenderHint(QPainter::Antialiasing);
  const auto& c = ui::colors();
  p.fillRect(rect(), c.pane);
  const auto r = plot();
  if (series_.empty() || series_.front().values.empty()) {
    p.setPen(c.muted);
    p.drawText(rect(), Qt::AlignCenter, tr("No traffic to chart yet"));
    return;
  }
  const std::size_t n = series_.front().values.size();
  double maxPrimary = 0, maxSecondary = 0;
  for (const auto& s : series_)
    for (double v : s.values) (s.secondaryAxis ? maxSecondary : maxPrimary) = std::max(s.secondaryAxis ? maxSecondary : maxPrimary, v);
  maxPrimary = niceCeil(maxPrimary);
  bool hasSecondary = false;
  for (const auto& s : series_) hasSecondary = hasSecondary || s.secondaryAxis;
  // Event counts are whole numbers: keep the four grid steps on integers.
  maxSecondary = std::max(4.0, std::ceil(maxSecondary / 4.0) * 4.0);
  // grid + axes
  QFont small = font();
  small.setPointSizeF(small.pointSizeF() * 0.9);
  p.setFont(small);
  QColor grid = c.border;
  grid.setAlpha(140);
  for (int i = 0; i <= 4; ++i) {
    const double y = r.bottom() - r.height() * i / 4.0;
    p.setPen(QPen(grid, 1, i == 0 ? Qt::SolidLine : Qt::DotLine));
    p.drawLine(QPointF(r.left(), y), QPointF(r.right(), y));
    p.setPen(c.muted);
    p.drawText(QRectF(0, y - 8, r.left() - 8, 16), Qt::AlignRight | Qt::AlignVCenter, compact(maxPrimary * i / 4.0));
    if (hasSecondary) p.drawText(QRectF(r.right() + 8, y - 8, 48, 16), Qt::AlignLeft | Qt::AlignVCenter, compact(maxSecondary * i / 4.0));
  }
  const double totalSeconds = static_cast<double>(n) * interval_;
  const int ticks = std::max(2, static_cast<int>(r.width() / 110));
  for (int i = 0; i <= ticks; ++i) {
    const double x = r.left() + r.width() * i / ticks;
    p.setPen(c.muted);
    p.drawText(QRectF(x - 50, r.bottom() + 4, 100, 16), Qt::AlignHCenter | Qt::AlignTop, QStringLiteral("%1 s").arg(totalSeconds * i / ticks, 0, 'f', totalSeconds < 10 ? 1 : 0));
  }
  p.save();
  p.translate(14, r.center().y());
  p.rotate(-90);
  p.drawText(QRectF(-80, -10, 160, 20), Qt::AlignCenter, unit_);
  p.restore();
  if (hasSecondary) {
    p.save();
    p.translate(width() - 12, r.center().y());
    p.rotate(90);
    p.drawText(QRectF(-80, -10, 160, 20), Qt::AlignCenter, tr("Events per interval"));
    p.restore();
  }
  const double step = r.width() / static_cast<double>(n);
  for (const auto& s : series_) {
    const double top = s.secondaryAxis ? maxSecondary : maxPrimary;
    if (s.bars) {
      p.setPen(Qt::NoPen);
      QColor fill = s.color;
      fill.setAlpha(150);
      p.setBrush(fill);
      for (std::size_t i = 0; i < n; ++i) {
        if (s.values[i] <= 0) continue;
        const double h = std::max(2.0, s.values[i] / top * r.height());
        p.drawRect(QRectF(r.left() + static_cast<double>(i) * step, r.bottom() - h, std::max(1.5, step * 0.8), h));
      }
    } else {
      QPainterPath path, area;
      area.moveTo(r.left(), r.bottom());
      for (std::size_t i = 0; i < n; ++i) {
        const double x = r.left() + (static_cast<double>(i) + 0.5) * step;
        const double y = r.bottom() - s.values[i] / top * r.height();
        if (i == 0) path.moveTo(x, y);
        else path.lineTo(x, y);
        area.lineTo(x, y);
      }
      area.lineTo(r.right(), r.bottom());
      QColor fill = s.color;
      fill.setAlpha(45);
      p.setPen(Qt::NoPen);
      p.setBrush(fill);
      p.drawPath(area);
      p.setBrush(Qt::NoBrush);
      p.setPen(QPen(s.color, 1.8));
      p.drawPath(path);
    }
  }
  // legend
  double lx = r.left() + 8;
  for (const auto& s : series_) {
    p.setPen(Qt::NoPen);
    p.setBrush(s.color);
    p.drawRoundedRect(QRectF(lx, r.top() + 4, 10, 10), 2, 2);
    p.setPen(c.text);
    const double w = QFontMetricsF(small).horizontalAdvance(s.name);
    p.drawText(QPointF(lx + 14, r.top() + 13), s.name);
    lx += w + 34;
  }
  if (hover_ >= 0 && hover_ < static_cast<int>(n)) {
    const double x = r.left() + (hover_ + 0.5) * step;
    p.setPen(QPen(c.text, 1, Qt::DashLine));
    p.drawLine(QPointF(x, r.top()), QPointF(x, r.bottom()));
  }
}

void IoGraphWidget::mouseMoveEvent(QMouseEvent* event) {
  const auto r = plot();
  if (series_.empty() || series_.front().values.empty() || !r.contains(event->position())) {
    hover_ = -1;
    update();
    return;
  }
  const std::size_t n = series_.front().values.size();
  hover_ = std::clamp(static_cast<int>((event->position().x() - r.left()) / r.width() * static_cast<double>(n)), 0, static_cast<int>(n) - 1);
  QString text = QStringLiteral("%1 – %2 s").arg(hover_ * interval_, 0, 'f', 1).arg((hover_ + 1) * interval_, 0, 'f', 1);
  for (const auto& s : series_) text += QStringLiteral("\n%1: %2").arg(s.name, compact(s.values[static_cast<std::size_t>(hover_)]));
  QToolTip::showText(event->globalPosition().toPoint(), text, this);
  update();
}

void IoGraphWidget::mousePressEvent(QMouseEvent* event) {
  if (hover_ >= 0 && event->button() == Qt::LeftButton) emit timeClicked(hover_ * interval_);
}

void IoGraphWidget::leaveEvent(QEvent*) {
  hover_ = -1;
  update();
}

IoGraphDialog::IoGraphDialog(std::shared_ptr<netsentry::CaptureSession> session, QWidget* parent) : QDialog(parent), session_(std::move(session)) {
  setAttribute(Qt::WA_DeleteOnClose);
  setWindowTitle(tr("I/O graph"));
  resize(1000, 520);
  auto* layout = new QVBoxLayout(this);
  graph_ = new IoGraphWidget;
  layout->addWidget(graph_, 1);
  connect(graph_, &IoGraphWidget::timeClicked, this, &IoGraphDialog::timeClicked);
  auto* row = new QHBoxLayout;
  metric_ = new QComboBox;
  metric_->addItems({tr("Packets"), tr("Bytes"), tr("Bits")});
  interval_ = new QComboBox;
  interval_->addItems({tr("1 s"), tr("10 s"), tr("1 min"), tr("10 min")});
  problems_ = new QCheckBox(tr("TCP problems"));
  problems_->setChecked(true);
  alerts_ = new QCheckBox(tr("Threat findings"));
  alerts_->setChecked(true);
  auto* refreshButton = new QPushButton(ui::icon("reload"), tr("Refresh"));
  row->addWidget(new QLabel(tr("Show")));
  row->addWidget(metric_);
  row->addWidget(new QLabel(tr("per")));
  row->addWidget(interval_);
  row->addSpacing(12);
  row->addWidget(problems_);
  row->addWidget(alerts_);
  row->addStretch();
  summary_ = new QLabel;
  summary_->setProperty("role", "muted");
  row->addWidget(summary_);
  row->addWidget(refreshButton);
  layout->addLayout(row);
  for (auto* box : {metric_, interval_}) connect(box, qOverload<int>(&QComboBox::currentIndexChanged), this, &IoGraphDialog::refresh);
  for (auto* box : {problems_, alerts_}) connect(box, &QCheckBox::toggled, this, &IoGraphDialog::refresh);
  connect(refreshButton, &QPushButton::clicked, this, &IoGraphDialog::refresh);
  refresh();
}

void IoGraphDialog::refresh() {
  const auto buckets = session_->io_buckets();
  static const int widths[] = {1, 10, 60, 600};
  const int width = widths[interval_->currentIndex()];
  const std::size_t n = (buckets.size() + static_cast<std::size_t>(width) - 1) / static_cast<std::size_t>(width);
  IoGraphWidget::Series main, trouble, threats;
  main.values.assign(n, 0);
  trouble.values.assign(n, 0);
  threats.values.assign(n, 0);
  const int metric = metric_->currentIndex();
  for (std::size_t i = 0; i < buckets.size(); ++i) {
    const auto k = i / static_cast<std::size_t>(width);
    const auto& b = buckets[i];
    main.values[k] += metric == 0 ? static_cast<double>(b.packets) : metric == 1 ? static_cast<double>(b.bytes) : static_cast<double>(b.bytes) * 8;
    trouble.values[k] += static_cast<double>(b.tcp_problems);
    threats.values[k] += static_cast<double>(b.alerts);
  }
  const auto& c = ui::colors();
  main.color = c.accent;
  main.name = metric_->currentText() + " / " + interval_->currentText();
  trouble.color = c.warn;
  trouble.name = tr("TCP problems (right axis)");
  trouble.bars = true;
  trouble.secondaryAxis = true;
  threats.color = c.danger;
  threats.name = tr("Threat findings (right axis)");
  threats.bars = true;
  threats.secondaryAxis = true;
  std::vector<IoGraphWidget::Series> series{main};
  if (problems_->isChecked()) series.push_back(trouble);
  if (alerts_->isChecked()) series.push_back(threats);
  graph_->setData(std::move(series), width, metric_->currentText() + tr(" per interval"));
  double peak = 0;
  for (double v : main.values) peak = std::max(peak, v);
  summary_->setText(tr("Peak %1 · click the graph to jump to that moment").arg(compact(peak)));
}
