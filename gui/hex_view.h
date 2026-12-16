#pragma once
#include <QAbstractScrollArea>
#include <QByteArray>

// Offset / hex / ASCII pane. Highlights the bytes of the selected field and
// reports clicks so the detail tree can follow.
class HexView : public QAbstractScrollArea {
  Q_OBJECT
 public:
  explicit HexView(QWidget* parent = nullptr);
  void setBytes(const QByteArray& bytes);
  void clear();
  void setHighlight(int offset, int length);
  void setSecondaryHighlight(int offset, int length);
  void zoom(int delta);

 signals:
  void byteClicked(int offset);

 protected:
  void paintEvent(QPaintEvent* event) override;
  void resizeEvent(QResizeEvent* event) override;
  void mousePressEvent(QMouseEvent* event) override;
  void mouseMoveEvent(QMouseEvent* event) override;
  void leaveEvent(QEvent* event) override;

 private:
  int byteAt(const QPoint& pos) const;
  void updateScrollBars();
  int lineHeight() const;
  int charWidth() const;

  QByteArray bytes_;
  int hlOffset_{-1}, hlLength_{0};
  int secOffset_{-1}, secLength_{0};
  int hover_{-1};
};
