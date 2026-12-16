#pragma once
#include "netsentry/session.hpp"
#include <QDialog>
#include <QWidget>
#include <memory>
#include <vector>

class QComboBox;
class QCheckBox;
class QLabel;

class IoGraphWidget : public QWidget {
  Q_OBJECT
 public:
  explicit IoGraphWidget(QWidget* parent = nullptr);
  struct Series {
    std::vector<double> values;
    QColor color;
    QString name;
    bool bars{false};
    bool secondaryAxis{false};
  };
  void setData(std::vector<Series> series, double interval, const QString& unit);

 signals:
  void timeClicked(double seconds);

 protected:
  void paintEvent(QPaintEvent* event) override;
  void mouseMoveEvent(QMouseEvent* event) override;
  void mousePressEvent(QMouseEvent* event) override;
  void leaveEvent(QEvent* event) override;

 private:
  QRectF plot() const;
  std::vector<Series> series_;
  double interval_{1};
  QString unit_;
  int hover_{-1};
};

class IoGraphDialog : public QDialog {
  Q_OBJECT
 public:
  IoGraphDialog(std::shared_ptr<netsentry::CaptureSession> session, QWidget* parent = nullptr);
  void refresh();

 signals:
  void timeClicked(double seconds);

 private:
  std::shared_ptr<netsentry::CaptureSession> session_;
  IoGraphWidget* graph_;
  QComboBox* metric_;
  QComboBox* interval_;
  QCheckBox* problems_;
  QCheckBox* alerts_;
  QLabel* summary_;
};
