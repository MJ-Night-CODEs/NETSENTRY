#pragma once
#include "netsentry/session.hpp"
#include <QWidget>
#include <memory>
#include <vector>

// Compact overview of the whole capture: packets per second as a filled
// trace, TCP trouble as amber ticks, threat findings as red markers, and the
// selected packet as a cursor. Click to jump; hover for numbers.
class PulseWidget : public QWidget {
  Q_OBJECT
 public:
  explicit PulseWidget(QWidget* parent = nullptr);
  void setSession(std::shared_ptr<netsentry::CaptureSession> session);
  void refresh();
  void setCursorTime(double secondsSinceStart);
  QSize sizeHint() const override { return {600, 58}; }
  QSize minimumSizeHint() const override { return {200, 40}; }

 signals:
  void timeClicked(double secondsSinceStart);
  void frameClicked(std::uint64_t frameNumber);

 protected:
  void paintEvent(QPaintEvent* event) override;
  void mouseMoveEvent(QMouseEvent* event) override;
  void mousePressEvent(QMouseEvent* event) override;
  void leaveEvent(QEvent* event) override;

 private:
  QRectF plotRect() const;
  int bucketAt(double x) const;
  std::shared_ptr<netsentry::CaptureSession> session_;
  std::vector<netsentry::IoBucket> buckets_;
  struct Marker { double seconds; std::uint64_t frame; netsentry::Severity severity; QString text; };
  std::vector<Marker> markers_;
  std::size_t alertsSeen_{0};
  std::uint64_t firstUs_{0};
  double cursor_{-1};
  int hover_{-1};
};
