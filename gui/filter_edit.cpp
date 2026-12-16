#include "filter_edit.h"
#include "icons.h"
#include "netsentry/capture.hpp"
#include "netsentry/filter.hpp"
#include <QRegularExpression>
#include <QAbstractItemView>
#include <QCompleter>
#include <QInputDialog>
#include <QKeyEvent>
#include <QMenu>
#include <QSettings>
#include <QStringListModel>
#include <QStyle>
#include <QTimer>
#include <QToolButton>
#include <QWidgetAction>

namespace {
struct Preset {
  const char* name;
  const char* filter;
};
const Preset kPresets[] = {
    {"Threat indicators", "netsentry.alert"},
    {"TCP problems (retransmissions, lost segments, dup ACKs)", "tcp.analysis.flags && !tcp.analysis.window_update"},
    {"Retransmissions only", "tcp.analysis.retransmission || tcp.analysis.fast_retransmission"},
    {"Connection resets", "tcp.flags.reset == 1"},
    {"New connections (SYN)", "tcp.flags.syn == 1 && tcp.flags.ack == 0"},
    {"Slow responses (ACK RTT over 200 ms)", "tcp.analysis.ack_rtt > 0.2"},
    {"Failed DNS lookups", "dns.flags.response == 1 && dns.flags.rcode != 0"},
    {"TLS servers contacted (Client Hello)", "tls.handshake.type == 1"},
    {"Unencrypted web requests", "http.request"},
    {"Cleartext credentials", "http.authorization || frame contains \"PASS \""},
    {"Bad checksums", "ip.checksum.status == \"bad\" || tcp.checksum.status == \"bad\" || udp.checksum.status == \"bad\""},
    {"Malformed packets", "_ws.malformed"},
    {"ARP traffic", "arp"},
    {"Everything except my noise (DNS, mDNS, SSDP)", "!(dns || mdns || ssdp || llmnr)"},
};
}  // namespace

DisplayFilterEdit::DisplayFilterEdit(QWidget* parent) : QLineEdit(parent) {
  setPlaceholderText(tr("Apply a display filter … <Ctrl-/>"));
  setClearButtonEnabled(true);
  setObjectName("displayFilter");
  model_ = new QStringListModel(this);
  completer_ = new QCompleter(model_, this);
  completer_->setWidget(this);
  completer_->setCompletionMode(QCompleter::PopupCompletion);
  completer_->setCaseSensitivity(Qt::CaseInsensitive);
  completer_->setMaxVisibleItems(14);
  connect(completer_, qOverload<const QString&>(&QCompleter::activated), this, &DisplayFilterEdit::insertCompletion);
  connect(this, &QLineEdit::textEdited, this, [this] { updateCompletions(); });
  connect(this, &QLineEdit::textChanged, this, [this] { validate(); });
  connect(this, &QLineEdit::returnPressed, this, [this] {
    if (completer_->popup()->isVisible()) return;
    if (valid_) emit applyRequested(text().trimmed());
  });

  bookmarks_ = new QToolButton(this);
  bookmarks_->setIcon(ui::icon("bookmark"));
  bookmarks_->setToolTip(tr("Saved and suggested filters"));
  bookmarks_->setPopupMode(QToolButton::InstantPopup);
  bookmarks_->setAutoRaise(true);
  bookmarks_->setMenu(new QMenu(bookmarks_));
  connect(bookmarks_->menu(), &QMenu::aboutToShow, this, &DisplayFilterEdit::rebuildBookmarks);
  history_ = QSettings().value("filters/history").toStringList();
  validate();
}

void DisplayFilterEdit::rememberApplied(const QString& text) {
  if (text.isEmpty()) return;
  history_.removeAll(text);
  history_.prepend(text);
  while (history_.size() > 20) history_.removeLast();
  QSettings().setValue("filters/history", history_);
}

void DisplayFilterEdit::rebuildBookmarks() {
  auto* menu = bookmarks_->menu();
  menu->clear();
  const auto saved = QSettings().value("filters/saved").toStringList();
  auto addFilter = [&](QMenu* m, const QString& label, const QString& filter) {
    auto* a = m->addAction(label);
    a->setToolTip(filter);
    connect(a, &QAction::triggered, this, [this, filter] {
      setText(filter);
      emit applyRequested(filter);
    });
  };
  auto* save = menu->addAction(tr("Save this filter…"));
  save->setEnabled(valid_ && !text().trimmed().isEmpty());
  connect(save, &QAction::triggered, this, [this] {
    bool ok = false;
    const auto name = QInputDialog::getText(this, tr("Save filter"), tr("Name for this filter:"), QLineEdit::Normal, text().trimmed(), &ok);
    if (!ok || name.trimmed().isEmpty()) return;
    auto list = QSettings().value("filters/saved").toStringList();
    list.append(name.trimmed() + "\t" + text().trimmed());
    QSettings().setValue("filters/saved", list);
  });
  if (!saved.isEmpty()) {
    menu->addSection(tr("Saved"));
    for (const auto& item : saved) {
      const auto parts = item.split('\t');
      if (parts.size() == 2) addFilter(menu, parts[0], parts[1]);
    }
    auto* remove = menu->addMenu(tr("Remove saved filter"));
    for (const auto& item : saved) {
      const auto parts = item.split('\t');
      auto* a = remove->addAction(parts.value(0));
      connect(a, &QAction::triggered, this, [item] {
        auto list = QSettings().value("filters/saved").toStringList();
        list.removeAll(item);
        QSettings().setValue("filters/saved", list);
      });
    }
  }
  menu->addSection(tr("Investigate"));
  for (const auto& p : kPresets) addFilter(menu, tr(p.name), QString::fromUtf8(p.filter));
  if (!history_.isEmpty()) {
    auto* recent = menu->addMenu(tr("Recently applied"));
    for (const auto& h : history_) addFilter(recent, h, h);
  }
}

QString DisplayFilterEdit::currentToken(int* start) const {
  const QString t = text();
  int end = cursorPosition();
  int s = end;
  while (s > 0) {
    const QChar c = t[s - 1];
    if (c.isLetterOrNumber() || c == '.' || c == '_') --s;
    else break;
  }
  if (start) *start = s;
  return t.mid(s, end - s);
}

void DisplayFilterEdit::updateCompletions() {
  int start = 0;
  const QString token = currentToken(&start);
  // Only complete in a field position: start of text or after an operator/paren/space following and/or/not.
  if (token.isEmpty() || (token.size() < 2 && !token.contains('.')) || token[0].isDigit()) {
    completer_->popup()->hide();
    return;
  }
  const QString before = text().left(start).trimmed();
  static const QStringList fieldContexts = {"", "(", "!", "&&", "||", "and", "or", "not"};
  bool fieldPos = before.isEmpty();
  for (const auto& ctx : fieldContexts) if (!ctx.isEmpty() && before.endsWith(ctx)) fieldPos = true;
  if (!fieldPos) {
    completer_->popup()->hide();
    return;
  }
  QStringList list;
  for (const auto& c : netsentry::filter_completions(token.toStdString(), 60)) list << QString::fromStdString(c.name);
  if (list.isEmpty() || (list.size() == 1 && list.first() == token)) {
    completer_->popup()->hide();
    return;
  }
  model_->setStringList(list);
  completer_->setCompletionPrefix(token);
  QRect r = cursorRect();
  r.setWidth(std::max(320, completer_->popup()->sizeHintForColumn(0) + 30));
  completer_->complete(r);
}

void DisplayFilterEdit::insertCompletion(const QString& completion) {
  int start = 0;
  const QString token = currentToken(&start);
  QString t = text();
  t.replace(start, token.size(), completion);
  setText(t);
  setCursorPosition(start + completion.size());
}

void DisplayFilterEdit::keyPressEvent(QKeyEvent* event) {
  if (completer_->popup()->isVisible()) {
    switch (event->key()) {
      case Qt::Key_Enter:
      case Qt::Key_Return:
      case Qt::Key_Tab:
      case Qt::Key_Escape:
      case Qt::Key_Backtab:
        event->ignore();
        return;
      default: break;
    }
  }
  if (event->key() == Qt::Key_Escape && !text().isEmpty()) {  // Esc clears and shows all packets
    clear();
    emit applyRequested(QString());
    return;
  }
  QLineEdit::keyPressEvent(event);
}

void DisplayFilterEdit::validate() {
  const auto t = text().trimmed();
  std::string error;
  const auto f = netsentry::DisplayFilter::compile(t.toStdString(), &error);
  valid_ = f.valid();
  error_ = QString::fromStdString(error);
  // A bare field name tests that the field exists, as in Wireshark. Negating a
  // bare flag ("!tcp.flags.ack") therefore matches only packets without TCP,
  // which is rarely what was meant: flag it as a warning with the fix.
  QString warning;
  if (valid_) {
    static const QRegularExpression negated(QStringLiteral(R"((?:!|\bnot\s+)\s*([A-Za-z_][\w.]*)\b(?!\s*(?:==|!=|>=|<=|>|<|\beq\b|\bne\b|\bcontains\b|\bmatches\b|\bin\b|~)))"));
    auto it = negated.globalMatch(t);
    while (it.hasNext() && warning.isEmpty()) {
      const auto name = it.next().captured(1);
      const int id = netsentry::field_index(name.toStdString());
      if (id >= 0 && netsentry::field_registry()[static_cast<std::size_t>(id)].kind == netsentry::FieldKind::boolean)
        warning = tr("\"!%1\" is true only for packets that have no %1 field at all. To test for the flag being unset, use %1 == 0.").arg(name);
    }
  }
  const char* state = t.isEmpty() ? "" : !valid_ ? "invalid" : warning.isEmpty() ? "valid" : "warning";
  if (property("filterState").toString() != state) {
    setProperty("filterState", state);
    style()->unpolish(this);
    style()->polish(this);
  }
  setToolTip(!valid_ ? error_ : !warning.isEmpty() ? warning : tr("Press Enter to apply. Examples: tcp.port == 443, ip.addr == 10.0.0.0/8, dns.qry.name contains \"google\""));
  emit validityChanged(valid_, valid_ ? warning : error_);
}

CaptureFilterEdit::CaptureFilterEdit(QWidget* parent) : QLineEdit(parent) {
  setPlaceholderText(tr("Enter a capture filter … e.g. tcp port 443 or udp port 53"));
  setClearButtonEnabled(true);
  auto* timer = new QTimer(this);
  timer->setSingleShot(true);
  timer->setInterval(250);
  connect(timer, &QTimer::timeout, this, &CaptureFilterEdit::validate);
  connect(this, &QLineEdit::textChanged, timer, qOverload<>(&QTimer::start));
}

void CaptureFilterEdit::validate() {
  const auto t = text().trimmed();
  const auto error = netsentry::validate_capture_filter(t.toStdString());
  valid_ = error.empty();
  const char* state = t.isEmpty() ? "" : valid_ ? "valid" : "invalid";
  setProperty("filterState", state);
  style()->unpolish(this);
  style()->polish(this);
  setToolTip(valid_ ? tr("Capture filters use libpcap (BPF) syntax and limit what is recorded.") : QString::fromStdString(error));
}
