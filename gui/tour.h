#pragma once
#include <QPointer>
#include <QVector>
#include <QWidget>
#include <functional>

class QLabel;
class QPushButton;
class QFrame;

// Step-by-step guided tour: dims the window, spotlights one area at a time and
// explains it in a callout. Esc or "Skip tour" closes it; arrow keys navigate.
class TourOverlay : public QWidget {
  Q_OBJECT
 public:
  struct Step {
    QPointer<QWidget> target;
    QString title;
    QString text;
    std::function<void()> before;  // e.g. make sure the target is visible
  };
  TourOverlay(QWidget* window, QVector<Step> steps);
  void start(int step = 0);

 signals:
  void finished(bool completed);

 protected:
  void paintEvent(QPaintEvent* event) override;
  bool eventFilter(QObject* watched, QEvent* event) override;
  void keyPressEvent(QKeyEvent* event) override;
  void mousePressEvent(QMouseEvent* event) override;

 private:
  void showStep(int index);
  void layoutBubble();
  void finish(bool completed);
  QRect hole() const;

  QVector<Step> steps_;
  int current_{0};
  QRect lastHole_;
  QFrame* bubble_;
  QLabel* counter_;
  QLabel* title_;
  QLabel* text_;
  QPushButton* back_;
  QPushButton* next_;
  QPushButton* skip_;
};
