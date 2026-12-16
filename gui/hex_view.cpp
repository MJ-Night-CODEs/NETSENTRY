#include "hex_view.h"
#include "theme.h"
#include <QMouseEvent>
#include <QPainter>
#include <QScrollBar>

namespace {
constexpr int kPerLine = 16;
constexpr int kOffsetChars = 6;  // "0000  "
constexpr int kHexStart = kOffsetChars;
constexpr int kAsciiStart = kHexStart + kPerLine * 3 + 2;  // "xx " * 16 + extra gap

int hexColumn(int col) { return kHexStart + col * 3 + (col >= 8 ? 1 : 0); }
}  // namespace

HexView::HexView(QWidget* parent) : QAbstractScrollArea(parent) {
  setFont(ui::monoFont());
  setMouseTracking(true);
  viewport()->setMouseTracking(true);
  setFrameShape(QFrame::NoFrame);
}

void HexView::setBytes(const QByteArray& bytes) {
  bytes_ = bytes;
  hlOffset_ = -1;
  hlLength_ = 0;
  secOffset_ = -1;
  secLength_ = 0;
  verticalScrollBar()->setValue(0);
  updateScrollBars();
  viewport()->update();
}

void HexView::clear() { setBytes({}); }

void HexView::setHighlight(int offset, int length) {
  hlOffset_ = offset;
  hlLength_ = length;
  if (offset >= 0 && length > 0) {
    const int line = offset / kPerLine;
    const int visible = std::max(1, viewport()->height() / lineHeight());
    auto* bar = verticalScrollBar();
    if (line < bar->value() || line >= bar->value() + visible) bar->setValue(std::max(0, line - visible / 3));
  }
  viewport()->update();
}

void HexView::setSecondaryHighlight(int offset, int length) {
  secOffset_ = offset;
  secLength_ = length;
  viewport()->update();
}

void HexView::zoom(int delta) {
  QFont f = font();
  f.setPointSize(std::clamp(f.pointSize() + delta, 6, 28));
  setFont(f);
  updateScrollBars();
  viewport()->update();
}

int HexView::lineHeight() const { return fontMetrics().height() + 2; }
int HexView::charWidth() const { return fontMetrics().horizontalAdvance(QLatin1Char('0')); }

void HexView::updateScrollBars() {
  const int lines = (bytes_.size() + kPerLine - 1) / kPerLine;
  const int visible = std::max(1, viewport()->height() / lineHeight());
  verticalScrollBar()->setRange(0, std::max(0, lines - visible));
  verticalScrollBar()->setPageStep(visible);
  const int width = (kAsciiStart + kPerLine + 2) * charWidth();
  horizontalScrollBar()->setRange(0, std::max(0, width - viewport()->width()));
  horizontalScrollBar()->setPageStep(viewport()->width());
}

void HexView::resizeEvent(QResizeEvent* event) {
  QAbstractScrollArea::resizeEvent(event);
  updateScrollBars();
}

int HexView::byteAt(const QPoint& pos) const {
  const int cw = charWidth();
  const int line = pos.y() / lineHeight() + verticalScrollBar()->value();
  const int x = (pos.x() + horizontalScrollBar()->value()) / cw - 1;  // 1 char left margin
  int col = -1;
  for (int c = 0; c < kPerLine; ++c) {
    const int hc = hexColumn(c);
    if (x >= hc && x < hc + 2) { col = c; break; }
    if (x == kAsciiStart + c) { col = c; break; }
  }
  if (col < 0) return -1;
  const int offset = line * kPerLine + col;
  return offset < bytes_.size() ? offset : -1;
}

void HexView::mousePressEvent(QMouseEvent* event) {
  const int b = byteAt(event->position().toPoint());
  if (b >= 0) emit byteClicked(b);
}

void HexView::mouseMoveEvent(QMouseEvent* event) {
  const int b = byteAt(event->position().toPoint());
  if (b != hover_) {
    hover_ = b;
    viewport()->update();
  }
}

void HexView::leaveEvent(QEvent*) {
  hover_ = -1;
  viewport()->update();
}

void HexView::paintEvent(QPaintEvent*) {
  QPainter p(viewport());
  const auto& c = ui::colors();
  p.fillRect(viewport()->rect(), c.pane);
  if (bytes_.isEmpty()) {
    p.setPen(c.muted);
    p.drawText(viewport()->rect(), Qt::AlignCenter, tr("Select a packet to see its bytes"));
    return;
  }
  p.setFont(font());
  const int lh = lineHeight();
  const int cw = charWidth();
  const int ascent = fontMetrics().ascent() + 1;
  const int first = verticalScrollBar()->value();
  const int visible = viewport()->height() / lh + 2;
  const int lines = (bytes_.size() + kPerLine - 1) / kPerLine;
  const int xoff = cw - horizontalScrollBar()->value();
  QColor hl = c.accent;
  hl.setAlpha(c.dark ? 120 : 90);
  QColor sec = c.warn;
  sec.setAlpha(70);
  QColor hov = c.text;
  hov.setAlpha(40);
  for (int line = first; line < std::min(lines, first + visible); ++line) {
    const int y = (line - first) * lh;
    p.setPen(c.muted);
    p.drawText(xoff, y + ascent, QStringLiteral("%1").arg(line * kPerLine, 4, 16, QLatin1Char('0')));
    for (int col = 0; col < kPerLine; ++col) {
      const int off = line * kPerLine + col;
      if (off >= bytes_.size()) break;
      const auto byte = static_cast<unsigned char>(bytes_[off]);
      const QRect hexRect(xoff + hexColumn(col) * cw - 1, y, cw * 2 + 2 + ((col != 7 && col != 15) ? cw : 0), lh);
      const QRect ascRect(xoff + (kAsciiStart + col) * cw, y, cw, lh);
      const bool inHl = hlOffset_ >= 0 && off >= hlOffset_ && off < hlOffset_ + hlLength_;
      const bool inSec = secOffset_ >= 0 && off >= secOffset_ && off < secOffset_ + secLength_;
      if (inSec) { p.fillRect(hexRect, sec); p.fillRect(ascRect, sec); }
      if (inHl) {
        const bool lastInRange = off == hlOffset_ + hlLength_ - 1;
        QRect r = hexRect;
        if (lastInRange || col == 7 || col == 15) r.setWidth(cw * 2 + 2);
        p.fillRect(r, hl);
        p.fillRect(ascRect, hl);
      }
      if (off == hover_) { p.fillRect(QRect(hexRect.x(), y, cw * 2 + 2, lh), hov); p.fillRect(ascRect, hov); }
      p.setPen(inHl ? c.text : (byte == 0 ? c.muted : c.text));
      p.drawText(xoff + hexColumn(col) * cw, y + ascent, QStringLiteral("%1").arg(byte, 2, 16, QLatin1Char('0')));
      const QChar ch = (byte >= 0x20 && byte < 0x7f) ? QChar(byte) : QChar('.');
      p.setPen(byte >= 0x20 && byte < 0x7f ? c.text : c.muted);
      p.drawText(xoff + (kAsciiStart + col) * cw, y + ascent, QString(ch));
    }
  }
}
