#include "tour.h"
#include "theme.h"
#include <QEvent>
#include <QMouseEvent>
#include <algorithm>
#include <QFrame>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QPainter>
#include <QPainterPath>
#include <QPushButton>
#include <QTimer>
#include <QVBoxLayout>

TourOverlay::TourOverlay(QWidget* window, QVector<Step> steps) : QWidget(window), steps_(std::move(steps)) {
  setAttribute(Qt::WA_DeleteOnClose);
  setFocusPolicy(Qt::StrongFocus);
  window->installEventFilter(this);

  bubble_ = new QFrame(this);
  bubble_->setProperty("role", "card");
  bubble_->setFixedWidth(380);
  auto* layout = new QVBoxLayout(bubble_);
  layout->setContentsMargins(16, 14, 16, 12);
  layout->setSpacing(6);
  counter_ = new QLabel;
  counter_->setProperty("role", "muted");
  title_ = new QLabel;
  title_->setProperty("role", "subheading");
  title_->setWordWrap(true);
  QFont tf = title_->font();
  tf.setPointSizeF(tf.pointSizeF() * 1.15);
  title_->setFont(tf);
  text_ = new QLabel;
  text_->setWordWrap(true);
  text_->setTextFormat(Qt::RichText);
  layout->addWidget(counter_);
  layout->addWidget(title_);
  layout->addWidget(text_);
  layout->addSpacing(6);
  auto* buttons = new QHBoxLayout;
  skip_ = new QPushButton(tr("Skip tour"));
  skip_->setFlat(true);
  back_ = new QPushButton(tr("Back"));
  next_ = new QPushButton(tr("Next"));
  next_->setProperty("primary", true);
  buttons->addWidget(skip_);
  buttons->addStretch();
  buttons->addWidget(back_);
  buttons->addWidget(next_);
  layout->addLayout(buttons);
  connect(skip_, &QPushButton::clicked, this, [this] { finish(false); });
  connect(back_, &QPushButton::clicked, this, [this] { showStep(current_ - 1); });
  connect(next_, &QPushButton::clicked, this, [this] {
    if (current_ + 1 >= steps_.size()) finish(true);
    else showStep(current_ + 1);
  });
}

void TourOverlay::start(int step) {
  setGeometry(parentWidget()->rect());
  show();
  raise();
  setFocus();
  showStep(step);
}

void TourOverlay::showStep(int index) {
  if (index < 0 || index >= steps_.size()) return;
  current_ = index;
  auto& s = steps_[index];
  if (s.before) s.before();
  counter_->setText(tr("Step %1 of %2").arg(index + 1).arg(steps_.size()));
  title_->setText(s.title);
  text_->setText(s.text);
  back_->setEnabled(index > 0);
  next_->setText(index + 1 == steps_.size() ? tr("Finish") : tr("Next"));
  bubble_->adjustSize();
  layoutBubble();
  update();
  QTimer::singleShot(60, this, [this] { layoutBubble(); update(); });  // after any layout change made by "before"
}

QRect TourOverlay::hole() const {
  if (current_ >= steps_.size()) return {};
  const auto& t = steps_[current_].target;
  if (!t || !t->isVisible()) return {};
  const QPoint topLeft = t->mapTo(parentWidget(), QPoint(0, 0));
  return QRect(topLeft, t->size()).adjusted(-4, -4, 4, 4).intersected(rect().adjusted(2, 2, -2, -2));
}

void TourOverlay::layoutBubble() {
  const QRect h = hole();
  const int bw = bubble_->width();
  const int bh = bubble_->layout()->hasHeightForWidth() ? bubble_->layout()->totalHeightForWidth(bw) : bubble_->sizeHint().height();
  const QSize b(bw, bh);
  const int margin = 14;
  QPoint pos;
  if (h.isNull()) {
    pos = rect().center() - QPoint(b.width() / 2, b.height() / 2);
  } else if (h.bottom() + margin + b.height() <= height()) {
    pos = QPoint(h.left() + 24, h.bottom() + margin);
  } else if (h.top() - margin - b.height() >= 0) {
    pos = QPoint(h.left() + 24, h.top() - margin - b.height());
  } else if (h.left() - margin - b.width() >= 0) {
    pos = QPoint(h.left() - margin - b.width(), h.top() + 24);
  } else if (h.right() + margin + b.width() <= width()) {
    pos = QPoint(h.right() + margin, h.top() + 24);
  } else {
    pos = QPoint(h.center().x() - b.width() / 2, h.center().y() - b.height() / 2);  // inside a large target
  }
  pos.setX(std::clamp(pos.x(), margin, std::max(margin, width() - b.width() - margin)));
  pos.setY(std::clamp(pos.y(), margin, std::max(margin, height() - b.height() - margin)));
  bubble_->setGeometry(QRect(pos, b));
}

void TourOverlay::paintEvent(QPaintEvent*) {
  QPainter p(this);
  p.setRenderHint(QPainter::Antialiasing);
  QPainterPath dim;
  dim.addRect(rect());
  const QRect h = hole();
  if (h != lastHole_) {  // the target moved or appeared (e.g. a dock that was just shown)
    lastHole_ = h;
    QTimer::singleShot(0, this, &TourOverlay::layoutBubble);
  }
  if (!h.isNull()) {
    QPainterPath cut;
    cut.addRoundedRect(h, 6, 6);
    dim = dim.subtracted(cut);
  }
  p.fillPath(dim, QColor(0, 0, 0, ui::colors().dark ? 165 : 120));
  if (!h.isNull()) {
    p.setPen(QPen(ui::colors().accent, 2));
    p.setBrush(Qt::NoBrush);
    p.drawRoundedRect(h, 6, 6);
  }
}

bool TourOverlay::eventFilter(QObject* watched, QEvent* event) {
  if (watched == parentWidget() && (event->type() == QEvent::Resize || event->type() == QEvent::LayoutRequest)) {
    setGeometry(parentWidget()->rect());
    layoutBubble();
    update();
  }
  return QWidget::eventFilter(watched, event);
}

void TourOverlay::keyPressEvent(QKeyEvent* event) {
  switch (event->key()) {
    case Qt::Key_Escape: finish(false); return;
    case Qt::Key_Right:
    case Qt::Key_Return:
    case Qt::Key_Enter: next_->click(); return;
    case Qt::Key_Left: if (current_ > 0) showStep(current_ - 1); return;
    default: QWidget::keyPressEvent(event);
  }
}

void TourOverlay::mousePressEvent(QMouseEvent* event) { event->accept(); }  // the tour is modal

void TourOverlay::finish(bool completed) {
  parentWidget()->removeEventFilter(this);
  emit finished(completed);
  close();
}
