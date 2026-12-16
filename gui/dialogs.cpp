#include "dialogs.h"
#include "filter_edit.h"
#include "help_text.h"
#include "icons.h"
#include "netsentry/capture.hpp"
#include "theme.h"
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QCoreApplication>
#include <QDateTime>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QPainter>
#include <QPushButton>
#include <QSaveFile>
#include <QSettings>
#include <QSpinBox>
#include <QStyledItemDelegate>
#include <QTabWidget>
#include <QTextBrowser>
#include <QTextBlock>
#include <QTextEdit>
#include <QTreeWidget>
#include <QVBoxLayout>

namespace {
class NumericItem : public QTreeWidgetItem {
 public:
  using QTreeWidgetItem::QTreeWidgetItem;
  bool operator<(const QTreeWidgetItem& other) const override {
    const int col = treeWidget() ? treeWidget()->sortColumn() : 0;
    const auto a = data(col, Qt::UserRole + 7), b = other.data(col, Qt::UserRole + 7);
    if (a.isValid() && b.isValid()) return a.toDouble() < b.toDouble();
    return text(col).toLower() < other.text(col).toLower();
  }
};
void setNum(QTreeWidgetItem* item, int col, double value, const QString& text) {
  item->setText(col, text);
  item->setData(col, Qt::UserRole + 7, value);
  item->setTextAlignment(col, Qt::AlignRight | Qt::AlignVCenter);
}

// Paints a proportional bar behind a percentage column.
class BarDelegate : public QStyledItemDelegate {
 public:
  using QStyledItemDelegate::QStyledItemDelegate;
  void paint(QPainter* p, const QStyleOptionViewItem& option, const QModelIndex& index) const override {
    const double v = index.data(Qt::UserRole + 7).toDouble();
    QStyleOptionViewItem opt(option);
    initStyleOption(&opt, index);
    opt.widget->style()->drawPrimitive(QStyle::PE_PanelItemViewItem, &opt, p, opt.widget);
    QRectF r = QRectF(option.rect).adjusted(3, 4, -3, -4);
    QColor fill = ui::severityColor(netsentry::Severity::note);
    fill.setAlpha(110);
    p->fillRect(QRectF(r.left(), r.top(), r.width() * std::clamp(v / 100.0, 0.0, 1.0), r.height()), fill);
    p->setPen(option.state & QStyle::State_Selected ? option.palette.highlightedText().color() : option.palette.text().color());
    p->drawText(r.adjusted(4, 0, -4, 0), Qt::AlignVCenter | Qt::AlignRight, index.data().toString());
  }
};

QString duration(double seconds) {
  if (seconds < 1) return QStringLiteral("%1 ms").arg(seconds * 1000, 0, 'f', 1);
  if (seconds < 120) return QStringLiteral("%1 s").arg(seconds, 0, 'f', 2);
  return QStringLiteral("%1 min").arg(seconds / 60, 0, 'f', 1);
}

QString protoName(std::uint8_t p) {
  switch (p) {
    case 6: return QStringLiteral("TCP");
    case 17: return QStringLiteral("UDP");
    case 1: return QStringLiteral("ICMP");
    case 58: return QStringLiteral("ICMPv6");
    case 2: return QStringLiteral("IGMP");
    default: return QStringLiteral("IP proto %1").arg(p);
  }
}
}  // namespace

QString addressFilter(const QString& address) {
  if (address.contains(':') && address.count(':') == 5 && address.size() == 17) return QStringLiteral("eth.addr == %1").arg(address);
  return address.contains(':') ? QStringLiteral("ipv6.addr == %1").arg(address) : QStringLiteral("ip.addr == %1").arg(address);
}

QString conversationFilter(const netsentry::Conversation& c) {
  const bool v6 = QString::fromStdString(c.a).contains(':');
  const QString ipf = v6 ? QStringLiteral("ipv6.addr") : QStringLiteral("ip.addr");
  QString f = QStringLiteral("%1 == %2 && %1 == %3").arg(ipf, QString::fromStdString(c.a), QString::fromStdString(c.b));
  if (c.protocol == 6 && c.stream != UINT32_MAX) return QStringLiteral("tcp.stream == %1").arg(c.stream);
  if (c.protocol == 17 && c.stream != UINT32_MAX) return QStringLiteral("udp.stream == %1").arg(c.stream);
  return f;
}

// ---------------------------------------------------------------------------
FollowStreamDialog::FollowStreamDialog(SessionPtr session, bool tcp, std::uint32_t stream, QWidget* parent)
    : QDialog(parent), session_(std::move(session)), tcp_(tcp), stream_(stream) {
  setAttribute(Qt::WA_DeleteOnClose);
  resize(900, 640);
  auto* layout = new QVBoxLayout(this);
  view_ = new QTextEdit;
  view_->setReadOnly(true);
  view_->setFont(ui::monoFont());
  view_->setLineWrapMode(QTextEdit::WidgetWidth);
  layout->addWidget(view_, 1);
  summary_ = new QLabel;
  summary_->setProperty("role", "muted");
  layout->addWidget(summary_);
  auto* row = new QHBoxLayout;
  direction_ = new QComboBox;
  format_ = new QComboBox;
  format_->addItems({tr("ASCII"), tr("Hex dump"), tr("UTF-8"), tr("Raw (hex)")});
  streamBox_ = new QSpinBox;
  streamBox_->setPrefix(tcp ? tr("TCP stream ") : tr("UDP stream "));
  streamBox_->setRange(0, static_cast<int>(std::max<std::uint64_t>(1, tcp ? session_->totals().tcp_streams : session_->totals().udp_streams) - 1));
  streamBox_->setValue(static_cast<int>(stream));
  find_ = new QLineEdit;
  find_->setPlaceholderText(tr("Find in stream"));
  row->addWidget(new QLabel(tr("Show")));
  row->addWidget(direction_);
  row->addWidget(new QLabel(tr("as")));
  row->addWidget(format_);
  row->addWidget(streamBox_);
  row->addWidget(find_, 1);
  layout->addLayout(row);
  auto* buttons = new QHBoxLayout;
  auto* filterOut = new QPushButton(tr("Filter out this stream"));
  auto* onlyThis = new QPushButton(tr("Show only this stream"));
  auto* save = new QPushButton(ui::icon("save"), tr("Save as…"));
  auto* close = new QPushButton(tr("Close"));
  buttons->addWidget(onlyThis);
  buttons->addWidget(filterOut);
  buttons->addStretch();
  buttons->addWidget(save);
  buttons->addWidget(close);
  layout->addLayout(buttons);
  const QString key = tcp ? QStringLiteral("tcp.stream") : QStringLiteral("udp.stream");
  connect(onlyThis, &QPushButton::clicked, this, [this, key] { emit filterRequested(QStringLiteral("%1 == %2").arg(key).arg(stream_)); });
  connect(filterOut, &QPushButton::clicked, this, [this, key] { emit filterRequested(QStringLiteral("!(%1 == %2)").arg(key).arg(stream_)); });
  connect(close, &QPushButton::clicked, this, &QDialog::close);
  connect(save, &QPushButton::clicked, this, [this] {
    const auto path = QFileDialog::getSaveFileName(this, tr("Save stream content"), QStringLiteral("stream-%1.bin").arg(stream_));
    if (path.isEmpty()) return;
    QSaveFile f(path);
    if (!f.open(QIODevice::WriteOnly)) return;
    for (const auto& s : result_.segments) {
      const int dir = direction_->currentIndex();
      if (dir == 1 && !s.from_client) continue;
      if (dir == 2 && s.from_client) continue;
      f.write(s.data.data(), static_cast<qint64>(s.data.size()));
    }
    f.commit();
  });
  connect(direction_, qOverload<int>(&QComboBox::currentIndexChanged), this, &FollowStreamDialog::render);
  connect(format_, qOverload<int>(&QComboBox::currentIndexChanged), this, &FollowStreamDialog::render);
  connect(streamBox_, qOverload<int>(&QSpinBox::valueChanged), this, [this](int v) { stream_ = static_cast<std::uint32_t>(v); load(); });
  connect(find_, &QLineEdit::returnPressed, this, [this] {
    if (!view_->find(find_->text())) {
      view_->moveCursor(QTextCursor::Start);
      view_->find(find_->text());
    }
  });
  load();
}

void FollowStreamDialog::load() {
  result_ = tcp_ ? session_->follow_tcp(stream_) : session_->follow_udp(stream_);
  setWindowTitle(tr("Follow %1 stream %2 — %3 ⇄ %4").arg(tcp_ ? "TCP" : "UDP").arg(stream_).arg(QString::fromStdString(result_.client), QString::fromStdString(result_.server)));
  const int keep = direction_->currentIndex();
  direction_->blockSignals(true);
  direction_->clear();
  direction_->addItem(tr("Entire conversation (%1)").arg(ui::formatBytes(result_.client_bytes + result_.server_bytes)));
  direction_->addItem(tr("%1 → %2 (%3)").arg(QString::fromStdString(result_.client), QString::fromStdString(result_.server), ui::formatBytes(result_.client_bytes)));
  direction_->addItem(tr("%1 → %2 (%3)").arg(QString::fromStdString(result_.server), QString::fromStdString(result_.client), ui::formatBytes(result_.server_bytes)));
  direction_->setCurrentIndex(std::max(0, keep));
  direction_->blockSignals(false);
  render();
}

void FollowStreamDialog::render() {
  view_->clear();
  const auto& c = ui::colors();
  QTextCharFormat client, server;
  client.setForeground(c.dark ? QColor("#ff9a9a") : QColor("#a3141b"));
  client.setBackground(c.dark ? QColor("#3a1f24") : QColor("#fbeded"));
  server.setForeground(c.dark ? QColor("#9ac8ff") : QColor("#0b3d91"));
  server.setBackground(c.dark ? QColor("#1d2a40") : QColor("#edf2fb"));
  QTextCursor cursor(view_->document());
  const int dir = direction_->currentIndex();
  const int fmt = format_->currentIndex();
  std::size_t clientOffset = 0, serverOffset = 0;
  int shown = 0;
  for (const auto& s : result_.segments) {
    if (dir == 1 && !s.from_client) continue;
    if (dir == 2 && s.from_client) continue;
    if (++shown > 20000) break;
    QString text;
    const auto& d = s.data;
    if (fmt == 0) {
      text.reserve(static_cast<int>(d.size()));
      for (unsigned char ch : d) text += (ch == '\n' || ch == '\r' || ch == '\t' || (ch >= 0x20 && ch < 0x7f)) ? QChar(ch) : QChar('.');
    } else if (fmt == 2) {
      text = QString::fromUtf8(d.data(), static_cast<int>(d.size()));
    } else if (fmt == 1) {
      std::size_t& base = s.from_client ? clientOffset : serverOffset;
      for (std::size_t i = 0; i < d.size(); i += 16) {
        QString hex, asc;
        for (std::size_t j = i; j < i + 16; ++j) {
          if (j < d.size()) {
            const auto ch = static_cast<unsigned char>(d[j]);
            hex += QStringLiteral("%1 ").arg(ch, 2, 16, QLatin1Char('0'));
            asc += (ch >= 0x20 && ch < 0x7f) ? QChar(ch) : QChar('.');
          } else {
            hex += QStringLiteral("   ");
          }
          if (j - i == 7) hex += ' ';
        }
        text += QStringLiteral("%1%2  %3  %4\n").arg(s.from_client ? "" : "    ").arg(base + i, 8, 16, QLatin1Char('0')).arg(hex, asc);
      }
      base += d.size();
    } else {
      for (unsigned char ch : d) text += QStringLiteral("%1").arg(ch, 2, 16, QLatin1Char('0'));
      text += '\n';
    }
    cursor.insertText(text, s.from_client ? client : server);
    if (fmt == 0 || fmt == 2) {
      if (!text.endsWith('\n')) cursor.insertText("\n", s.from_client ? client : server);
    }
  }
  view_->moveCursor(QTextCursor::Start);
  summary_->setText(tr("%1 sent by the client (red) and %2 sent by the server (blue). Data is shown in sequence order; retransmissions appear once.")
                        .arg(ui::formatBytes(result_.client_bytes), ui::formatBytes(result_.server_bytes)));
}

// ---------------------------------------------------------------------------
ConversationsDialog::ConversationsDialog(SessionPtr session, QWidget* parent) : QDialog(parent), session_(std::move(session)) {
  setAttribute(Qt::WA_DeleteOnClose);
  setWindowTitle(tr("Conversations"));
  resize(1100, 560);
  auto* layout = new QVBoxLayout(this);
  tabs_ = new QTabWidget;
  auto make = [&](const QString& name) {
    auto* t = new QTreeWidget;
    t->setRootIsDecorated(false);
    t->setSortingEnabled(true);
    t->setUniformRowHeights(true);
    t->setContextMenuPolicy(Qt::CustomContextMenu);
    t->setHeaderLabels({tr("Address A"), tr("Port A"), tr("Address B"), tr("Port B"), tr("Service"), tr("Packets"), tr("Bytes"), tr("A → B"), tr("B → A"), tr("Start"), tr("Duration"), tr("Bits/s A → B"), tr("Problems"), tr("State")});
    t->header()->setSectionResizeMode(QHeaderView::ResizeToContents);
    tabs_->addTab(t, name);
    connect(t, &QTreeWidget::customContextMenuRequested, this, [this, t](const QPoint& pos) {
      auto* item = t->itemAt(pos);
      if (!item) return;
      QMenu menu;
      const auto filter = item->data(0, Qt::UserRole + 20).toString();
      menu.addAction(ui::icon("apply"), tr("Apply as filter: %1").arg(filter), this, [this, filter] { emit filterRequested(filter); });
      menu.addAction(tr("Exclude this conversation"), this, [this, filter] { emit filterRequested(QStringLiteral("!(%1)").arg(filter)); });
      const auto proto = item->data(0, Qt::UserRole + 21).toInt();
      const auto stream = item->data(0, Qt::UserRole + 22).toUInt();
      if ((proto == 6 || proto == 17) && stream != UINT32_MAX)
        menu.addAction(ui::icon("follow"), tr("Follow stream"), this, [this, proto, stream] { emit followRequested(proto == 6, stream); });
      menu.exec(t->viewport()->mapToGlobal(pos));
    });
    connect(t, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem* item) { emit filterRequested(item->data(0, Qt::UserRole + 20).toString()); });
    return t;
  };
  tcp_ = make(tr("TCP"));
  udp_ = make(tr("UDP"));
  ip_ = make(tr("Other IP"));
  layout->addWidget(tabs_, 1);
  auto* row = new QHBoxLayout;
  resolve_ = new QCheckBox(tr("Show names learned from DNS, TLS and HTTP"));
  connect(resolve_, &QCheckBox::toggled, this, &ConversationsDialog::refresh);
  auto* refreshButton = new QPushButton(ui::icon("reload"), tr("Refresh"));
  connect(refreshButton, &QPushButton::clicked, this, &ConversationsDialog::refresh);
  auto* hint = new QLabel(tr("Double-click a row to filter on it; right-click to follow its stream."));
  hint->setProperty("role", "muted");
  row->addWidget(resolve_);
  row->addWidget(hint, 1);
  row->addWidget(refreshButton);
  layout->addLayout(row);
  refresh();
}

void ConversationsDialog::refresh() {
  const auto convs = session_->conversations();
  const auto first = session_->size() ? session_->entry(0).timestamp_us : 0;
  for (auto* t : {tcp_, udp_, ip_}) { t->setSortingEnabled(false); t->clear(); }
  int counts[3] = {0, 0, 0};
  for (const auto& c : convs) {
    auto* t = c.protocol == 6 ? tcp_ : c.protocol == 17 ? udp_ : ip_;
    ++counts[c.protocol == 6 ? 0 : c.protocol == 17 ? 1 : 2];
    auto* item = new NumericItem(t);
    auto name = [&](const std::string& a) {
      const auto q = QString::fromStdString(a);
      if (!resolve_->isChecked()) return q;
      const auto n = session_->resolve(a);
      return n.empty() ? q : QString::fromStdString(n);
    };
    item->setText(0, name(c.a));
    item->setText(2, name(c.b));
    item->setToolTip(0, QString::fromStdString(c.a));
    item->setToolTip(2, QString::fromStdString(c.b));
    if (c.protocol == 6 || c.protocol == 17) {
      setNum(item, 1, c.port_a, QString::number(c.port_a));
      setNum(item, 3, c.port_b, QString::number(c.port_b));
    }
    item->setText(4, c.service.empty() ? protoName(c.protocol) : QString::fromStdString(c.service));
    const auto packets = c.packets_ab + c.packets_ba, bytes = c.bytes_ab + c.bytes_ba;
    setNum(item, 5, static_cast<double>(packets), ui::formatCount(packets));
    setNum(item, 6, static_cast<double>(bytes), ui::formatBytes(bytes));
    setNum(item, 7, static_cast<double>(c.bytes_ab), ui::formatBytes(c.bytes_ab));
    setNum(item, 8, static_cast<double>(c.bytes_ba), ui::formatBytes(c.bytes_ba));
    const double start = static_cast<double>(static_cast<std::int64_t>(c.first_us - first)) / 1e6;
    const double dur = static_cast<double>(c.last_us - c.first_us) / 1e6;
    setNum(item, 9, start, QString::number(start, 'f', 3));
    setNum(item, 10, dur, duration(dur));
    const double bps = dur > 0 ? static_cast<double>(c.bytes_ab) * 8 / dur : 0;
    setNum(item, 11, bps, dur > 0 ? ui::formatBytes(static_cast<quint64>(bps)).replace("B", "b") + "/s" : QStringLiteral("—"));
    setNum(item, 12, c.problems, c.problems ? QString::number(c.problems) : QString());
    if (c.problems) item->setForeground(12, ui::colors().warn);
    item->setText(13, QString::fromStdString(c.state));
    if (c.state == "reset") item->setForeground(13, ui::colors().danger);
    item->setData(0, Qt::UserRole + 20, conversationFilter(c));
    item->setData(0, Qt::UserRole + 21, c.protocol);
    item->setData(0, Qt::UserRole + 22, c.stream);
  }
  tabs_->setTabText(0, tr("TCP · %1").arg(counts[0]));
  tabs_->setTabText(1, tr("UDP · %1").arg(counts[1]));
  tabs_->setTabText(2, tr("Other IP · %1").arg(counts[2]));
  for (auto* t : {tcp_, udp_, ip_}) {
    t->setSortingEnabled(true);
    if (t->sortColumn() < 0 || t->sortColumn() == 0) t->sortByColumn(6, Qt::DescendingOrder);
  }
}

// ---------------------------------------------------------------------------
EndpointsDialog::EndpointsDialog(SessionPtr session, QWidget* parent) : QDialog(parent), session_(std::move(session)) {
  setAttribute(Qt::WA_DeleteOnClose);
  setWindowTitle(tr("Endpoints and risk"));
  resize(1150, 560);
  auto* layout = new QVBoxLayout(this);
  summary_ = new QLabel;
  summary_->setWordWrap(true);
  summary_->setProperty("role", "muted");
  layout->addWidget(summary_);
  tree_ = new QTreeWidget;
  tree_->setRootIsDecorated(false);
  tree_->setSortingEnabled(true);
  tree_->setUniformRowHeights(true);
  tree_->setHeaderLabels({tr("Address"), tr("Name (learned)"), tr("Risk"), tr("Findings"), tr("Top finding"), tr("Packets"), tr("Bytes"), tr("Tx packets"), tr("Rx packets"), tr("TCP problems"), tr("MAC"), tr("Servers contacted"), tr("TLS client fingerprints (JA3)")});
  tree_->header()->setSectionResizeMode(QHeaderView::ResizeToContents);
  tree_->setItemDelegateForColumn(2, new BarDelegate(tree_));
  tree_->setContextMenuPolicy(Qt::CustomContextMenu);
  connect(tree_, &QTreeWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
    auto* item = tree_->itemAt(pos);
    if (!item) return;
    QMenu menu;
    const auto f = addressFilter(item->text(0));
    menu.addAction(ui::icon("apply"), tr("Apply as filter: %1").arg(f), this, [this, f] { emit filterRequested(f); });
    menu.addAction(tr("Show findings from this host"), this, [this, item] { emit filterRequested(QStringLiteral("netsentry.alert && %1").arg(addressFilter(item->text(0)))); });
    menu.addAction(tr("Copy address"), this, [item] { QApplication::clipboard()->setText(item->text(0)); });
    menu.exec(tree_->viewport()->mapToGlobal(pos));
  });
  connect(tree_, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem* item) { emit filterRequested(addressFilter(item->text(0))); });
  layout->addWidget(tree_, 1);
  auto* row = new QHBoxLayout;
  auto* refreshButton = new QPushButton(ui::icon("reload"), tr("Refresh"));
  connect(refreshButton, &QPushButton::clicked, this, &EndpointsDialog::refresh);
  row->addStretch();
  row->addWidget(refreshButton);
  layout->addLayout(row);
  refresh();
}

void EndpointsDialog::refresh() {
  const auto eps = session_->endpoints();
  tree_->setSortingEnabled(false);
  tree_->clear();
  int risky = 0;
  for (const auto& e : eps) {
    auto* item = new NumericItem(tree_);
    item->setText(0, QString::fromStdString(e.address));
    item->setText(1, QString::fromStdString(e.name));
    setNum(item, 2, e.risk, QString::number(e.risk));
    item->setData(2, Qt::UserRole + 7, e.risk);
    if (e.risk >= 50) ++risky;
    setNum(item, 3, e.alerts, e.alerts ? QString::number(e.alerts) : QString());
    item->setText(4, QString::fromStdString(e.top_rule));
    const auto packets = e.tx_packets + e.rx_packets;
    setNum(item, 5, static_cast<double>(packets), ui::formatCount(packets));
    setNum(item, 6, static_cast<double>(e.tx_bytes + e.rx_bytes), ui::formatBytes(e.tx_bytes + e.rx_bytes));
    setNum(item, 7, static_cast<double>(e.tx_packets), ui::formatCount(e.tx_packets));
    setNum(item, 8, static_cast<double>(e.rx_packets), ui::formatCount(e.rx_packets));
    setNum(item, 9, e.tcp_problems, e.tcp_problems ? QString::number(e.tcp_problems) : QString());
    QString mac = QString::fromStdString(e.mac);
    const auto vendor = netsentry::mac_vendor(e.mac);
    if (!vendor.empty()) mac += QStringLiteral(" (%1)").arg(QString::fromStdString(vendor));
    item->setText(10, mac);
    QStringList names;
    for (const auto& n : e.server_names) names << QString::fromStdString(n);
    item->setText(11, names.join(", "));
    item->setToolTip(11, names.join("\n"));
    QStringList ja3;
    for (const auto& j : e.ja3) ja3 << QString::fromStdString(j);
    item->setText(12, ja3.join(", "));
    if (e.risk >= 50) item->setForeground(0, ui::colors().danger);
    else if (e.risk >= 20) item->setForeground(0, ui::colors().warn);
  }
  tree_->setSortingEnabled(true);
  tree_->sortByColumn(2, Qt::DescendingOrder);
  summary_->setText(tr("%1 endpoints. Risk combines NetSentry findings attributed to the host (high 35, medium 15, low 5 points) with its share of TCP problems, capped at 100. %2")
                        .arg(eps.size()).arg(risky == 0 ? tr("No host scores 50 or more.") : risky == 1 ? tr("1 host scores 50 or more.") : tr("%1 hosts score 50 or more.").arg(risky)));
}

// ---------------------------------------------------------------------------
ProtocolHierarchyDialog::ProtocolHierarchyDialog(SessionPtr session, QWidget* parent) : QDialog(parent), session_(std::move(session)) {
  setAttribute(Qt::WA_DeleteOnClose);
  setWindowTitle(tr("Protocol hierarchy"));
  resize(820, 560);
  auto* layout = new QVBoxLayout(this);
  tree_ = new QTreeWidget;
  tree_->setHeaderLabels({tr("Protocol"), tr("Percent packets"), tr("Packets"), tr("Percent bytes"), tr("Bytes")});
  tree_->setItemDelegateForColumn(1, new BarDelegate(tree_));
  tree_->setItemDelegateForColumn(3, new BarDelegate(tree_));
  tree_->header()->setStretchLastSection(false);
  tree_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
  for (int c = 1; c < 5; ++c) tree_->header()->setSectionResizeMode(c, QHeaderView::Fixed);
  tree_->header()->resizeSection(1, 130);
  tree_->header()->resizeSection(2, 80);
  tree_->header()->resizeSection(3, 130);
  tree_->header()->resizeSection(4, 90);
  tree_->setContextMenuPolicy(Qt::CustomContextMenu);
  connect(tree_, &QTreeWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
    auto* item = tree_->itemAt(pos);
    if (!item) return;
    const auto proto = item->data(0, Qt::UserRole).toString();
    QMenu menu;
    menu.addAction(ui::icon("apply"), tr("Apply as filter: %1").arg(proto), this, [this, proto] { emit filterRequested(proto); });
    menu.addAction(tr("Exclude: !%1").arg(proto), this, [this, proto] { emit filterRequested("!" + proto); });
    menu.exec(tree_->viewport()->mapToGlobal(pos));
  });
  connect(tree_, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem* item) { emit filterRequested(item->data(0, Qt::UserRole).toString()); });
  layout->addWidget(tree_, 1);
  auto* row = new QHBoxLayout;
  auto* hint = new QLabel(tr("Counts include every packet that contains the protocol. Double-click to filter."));
  hint->setProperty("role", "muted");
  auto* refreshButton = new QPushButton(ui::icon("reload"), tr("Refresh"));
  connect(refreshButton, &QPushButton::clicked, this, &ProtocolHierarchyDialog::refresh);
  row->addWidget(hint, 1);
  row->addWidget(refreshButton);
  layout->addLayout(row);
  refresh();
}

void ProtocolHierarchyDialog::refresh() {
  static const QHash<QString, QString> names = {
      {"frame", "Frame"}, {"eth", "Ethernet"}, {"sll", "Linux cooked capture"}, {"null", "Loopback"}, {"vlan", "802.1Q VLAN"},
      {"ip", "Internet Protocol Version 4"}, {"ipv6", "Internet Protocol Version 6"}, {"arp", "Address Resolution Protocol"},
      {"tcp", "Transmission Control Protocol"}, {"udp", "User Datagram Protocol"}, {"icmp", "Internet Control Message Protocol"},
      {"icmpv6", "ICMPv6"}, {"igmp", "IGMP"}, {"dns", "Domain Name System"}, {"mdns", "Multicast DNS"}, {"llmnr", "LLMNR"},
      {"dhcp", "DHCP"}, {"tls", "Transport Layer Security"}, {"http", "Hypertext Transfer Protocol"}, {"ssdp", "SSDP"},
      {"ssh", "SSH Protocol"}, {"quic", "QUIC"}, {"ntp", "Network Time Protocol"}, {"data", "Data"}};
  const auto stats = session_->protocol_hierarchy();
  const auto totals = session_->totals();
  tree_->clear();
  QHash<QString, QTreeWidgetItem*> items;
  for (const auto& s : stats) {
    const auto path = QString::fromStdString(s.path);
    const auto parentPath = path.section(':', 0, -2);
    const auto leaf = path.section(':', -1);
    QTreeWidgetItem* parent = items.value(parentPath);
    auto* item = parent ? new QTreeWidgetItem(parent) : new QTreeWidgetItem(tree_);
    item->setText(0, names.value(leaf, leaf.toUpper()));
    item->setData(0, Qt::UserRole, leaf);
    const double pp = totals.packets ? 100.0 * static_cast<double>(s.packets) / static_cast<double>(totals.packets) : 0;
    const double pb = totals.bytes ? 100.0 * static_cast<double>(s.bytes) / static_cast<double>(totals.bytes) : 0;
    item->setText(1, QStringLiteral("%1 %").arg(pp, 0, 'f', 1));
    item->setData(1, Qt::UserRole + 7, pp);
    item->setText(2, ui::formatCount(s.packets));
    item->setText(3, QStringLiteral("%1 %").arg(pb, 0, 'f', 1));
    item->setData(3, Qt::UserRole + 7, pb);
    item->setText(4, ui::formatBytes(s.bytes));
    item->setTextAlignment(2, Qt::AlignRight | Qt::AlignVCenter);
    item->setTextAlignment(4, Qt::AlignRight | Qt::AlignVCenter);
    items.insert(path, item);
  }
  tree_->expandAll();
}

// ---------------------------------------------------------------------------
CapturePropertiesDialog::CapturePropertiesDialog(SessionPtr session, const QString& source, const QString& format, quint64 drops, QWidget* parent) : QDialog(parent) {
  setAttribute(Qt::WA_DeleteOnClose);
  setWindowTitle(tr("Capture properties"));
  resize(640, 680);
  auto* layout = new QVBoxLayout(this);
  auto* text = new QTextEdit;
  text->setReadOnly(true);
  const auto t = session->totals();
  const double secs = t.last_us > t.first_us ? static_cast<double>(t.last_us - t.first_us) / 1e6 : 0;
  auto dt = [](std::uint64_t us) { return QDateTime::fromMSecsSinceEpoch(static_cast<qint64>(us / 1000)).toString("yyyy-MM-dd HH:mm:ss.zzz"); };
  QString html = QStringLiteral("<h3>%1</h3><table cellspacing=6>").arg(tr("Capture"));
  auto row = [&](const QString& k, const QString& v) { html += QStringLiteral("<tr><td style='color:%1'>%2</td><td>%3</td></tr>").arg(ui::colors().muted.name(), k, v.toHtmlEscaped()); };
  row(tr("Source"), source);
  if (!format.isEmpty()) row(tr("Format"), format.toUpper());
  QFileInfo info(source);
  if (info.exists()) row(tr("File size"), ui::formatBytes(static_cast<quint64>(info.size())));
  row(tr("First packet"), t.packets ? dt(t.first_us) : QStringLiteral("—"));
  row(tr("Last packet"), t.packets ? dt(t.last_us) : QStringLiteral("—"));
  row(tr("Elapsed"), duration(secs));
  html += "</table><h3>" + tr("Traffic") + "</h3><table cellspacing=6>";
  row(tr("Packets"), ui::formatCount(t.packets));
  row(tr("Bytes"), ui::formatBytes(t.bytes));
  row(tr("Average packets/s"), secs > 0 ? QString::number(static_cast<double>(t.packets) / secs, 'f', 1) : QStringLiteral("—"));
  row(tr("Average bits/s"), secs > 0 ? ui::formatBytes(static_cast<quint64>(static_cast<double>(t.bytes) * 8 / secs)).replace("B", "b") + "/s" : QStringLiteral("—"));
  row(tr("Average packet size"), t.packets ? QString::number(static_cast<double>(t.bytes) / static_cast<double>(t.packets), 'f', 1) + " B" : QStringLiteral("—"));
  row(tr("TCP streams"), ui::formatCount(t.tcp_streams));
  row(tr("UDP streams"), ui::formatCount(t.udp_streams));
  if (format == "live") row(tr("Dropped by capture"), ui::formatCount(drops));
  html += "</table><h3>" + tr("Analysis") + "</h3><table cellspacing=6>";
  row(tr("Threat findings"), ui::formatCount(t.alerts));
  row(tr("Packets with TCP problems"), ui::formatCount(t.tcp_problems));
  row(tr("Malformed packets"), ui::formatCount(t.malformed));
  row(tr("Bad checksums"), ui::formatCount(t.bad_checksums));
  row(tr("Expert errors / warnings / notes"), QStringLiteral("%1 / %2 / %3").arg(t.expert[4]).arg(t.expert[3]).arg(t.expert[2]));
  html += "</table>";
  text->setHtml(html);
  layout->addWidget(text);
  auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close);
  connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::close);
  layout->addWidget(buttons);
}

// ---------------------------------------------------------------------------
CaptureOptionsDialog::CaptureOptionsDialog(QWidget* parent) : QDialog(parent) {
  setWindowTitle(tr("Capture options"));
  resize(760, 560);
  auto* layout = new QVBoxLayout(this);
  interfaces_ = new QTreeWidget;
  interfaces_->setHeaderLabels({tr("Interface"), tr("Addresses"), tr("State")});
  interfaces_->setRootIsDecorated(false);
  interfaces_->header()->setSectionResizeMode(QHeaderView::ResizeToContents);
  for (const auto& i : netsentry::list_interfaces()) {
    auto* item = new QTreeWidgetItem(interfaces_);
    item->setText(0, QString::fromStdString(i.name));
    QStringList a;
    for (const auto& x : i.addresses) a << QString::fromStdString(x);
    item->setText(1, a.join(", "));
    item->setText(2, i.loopback ? tr("loopback") : (i.up && i.running) ? tr("up") : tr("down"));
  }
  if (interfaces_->topLevelItemCount()) interfaces_->setCurrentItem(interfaces_->topLevelItem(0));
  layout->addWidget(interfaces_, 1);
  auto* form = new QFormLayout;
  filter_ = new CaptureFilterEdit;
  form->addRow(tr("Capture filter"), filter_);
  promiscuous_ = new QCheckBox(tr("Capture traffic not addressed to this computer (promiscuous mode)"));
  promiscuous_->setChecked(true);
  form->addRow(QString(), promiscuous_);
  snaplen_ = new QSpinBox;
  snaplen_->setRange(64, 262144);
  snaplen_->setValue(262144);
  snaplen_->setSuffix(tr(" bytes"));
  form->addRow(tr("Snapshot length"), snaplen_);
  buffer_ = new QSpinBox;
  buffer_->setRange(1, 64);
  buffer_->setValue(16);
  buffer_->setSuffix(tr(" MiB"));
  form->addRow(tr("Kernel buffer"), buffer_);
  auto* stops = new QHBoxLayout;
  stopPackets_ = new QSpinBox;
  stopPackets_->setRange(0, 100000000);
  stopPackets_->setSpecialValueText(tr("no limit"));
  stopPackets_->setSuffix(tr(" packets"));
  stopSeconds_ = new QSpinBox;
  stopSeconds_->setRange(0, 86400);
  stopSeconds_->setSpecialValueText(tr("no limit"));
  stopSeconds_->setSuffix(tr(" s"));
  stopMegabytes_ = new QSpinBox;
  stopMegabytes_->setRange(0, 100000);
  stopMegabytes_->setSpecialValueText(tr("no limit"));
  stopMegabytes_->setSuffix(tr(" MB"));
  stops->addWidget(stopPackets_);
  stops->addWidget(stopSeconds_);
  stops->addWidget(stopMegabytes_);
  form->addRow(tr("Stop automatically after"), stops);
  layout->addLayout(form);
  auto* buttons = new QDialogButtonBox;
  auto* start = buttons->addButton(tr("Start capture"), QDialogButtonBox::AcceptRole);
  start->setIcon(ui::icon("start"));
  start->setDefault(true);
  buttons->addButton(QDialogButtonBox::Cancel);
  connect(buttons, &QDialogButtonBox::accepted, this, [this] { if (filter_->isValidFilter() && interfaces_->currentItem()) accept(); });
  connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
  connect(interfaces_, &QTreeWidget::itemDoubleClicked, this, [this] { if (filter_->isValidFilter()) accept(); });
  layout->addWidget(buttons);
}

void CaptureOptionsDialog::setInterface(const QString& name) {
  for (int i = 0; i < interfaces_->topLevelItemCount(); ++i)
    if (interfaces_->topLevelItem(i)->text(0) == name) interfaces_->setCurrentItem(interfaces_->topLevelItem(i));
}
void CaptureOptionsDialog::setCaptureFilter(const QString& filter) { filter_->setText(filter); }

CaptureWorker::Source CaptureOptionsDialog::source() const {
  CaptureWorker::Source s;
  s.interfaceName = interfaces_->currentItem() ? interfaces_->currentItem()->text(0) : QString();
  s.captureFilter = filter_->text().trimmed();
  s.promiscuous = promiscuous_->isChecked();
  s.snaplen = snaplen_->value();
  s.bufferMiB = buffer_->value();
  s.stopPackets = stopPackets_->value();
  s.stopSeconds = stopSeconds_->value();
  s.stopBytes = static_cast<qint64>(stopMegabytes_->value()) * 1000 * 1000;
  return s;
}

// ---------------------------------------------------------------------------
PreferencesDialog::PreferencesDialog(QWidget* parent) : QDialog(parent) {
  setWindowTitle(tr("Preferences"));
  resize(620, 360);
  QSettings s;
  auto* layout = new QVBoxLayout(this);
  auto* form = new QFormLayout;
  theme_ = new QComboBox;
  theme_->addItems({tr("Dark"), tr("Light")});
  theme_->setCurrentIndex(s.value("ui/theme", "dark").toString() == "light" ? 1 : 0);
  form->addRow(tr("Theme"), theme_);
  fontSize_ = new QSpinBox;
  fontSize_->setRange(7, 24);
  fontSize_->setValue(s.value("ui/packetFontSize", QApplication::font().pointSize()).toInt());
  fontSize_->setSuffix(tr(" pt"));
  form->addRow(tr("Packet list text size"), fontSize_);
  resolve_ = new QCheckBox(tr("Show host names learned from DNS answers, TLS server names and HTTP hosts"));
  resolve_->setChecked(s.value("analysis/resolveNames", false).toBool());
  form->addRow(tr("Names"), resolve_);
  checksums_ = new QCheckBox(tr("Validate IPv4, TCP, UDP and ICMP checksums"));
  checksums_->setChecked(s.value("analysis/checksums", true).toBool());
  form->addRow(tr("Checksums"), checksums_);
  detection_ = new QCheckBox(tr("Run NetSentry threat detection while capturing"));
  detection_->setChecked(s.value("analysis/detection", true).toBool());
  form->addRow(tr("Detection"), detection_);
  auto* cfgRow = new QHBoxLayout;
  config_ = new QLineEdit(s.value("analysis/config").toString());
  config_->setPlaceholderText(tr("Built-in thresholds"));
  auto* browse = new QPushButton(tr("Browse…"));
  connect(browse, &QPushButton::clicked, this, [this] {
    const auto p = QFileDialog::getOpenFileName(this, tr("Detection configuration"), QString(), tr("JSON (*.json)"));
    if (!p.isEmpty()) config_->setText(p);
  });
  cfgRow->addWidget(config_, 1);
  cfgRow->addWidget(browse);
  form->addRow(tr("Detection thresholds"), cfgRow);
  layout->addLayout(form);
  auto* note = new QLabel(tr("Checksum, detection and threshold changes apply to the next capture or file you open."));
  note->setProperty("role", "muted");
  note->setWordWrap(true);
  layout->addWidget(note);
  layout->addStretch();
  auto* buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
  connect(buttons, &QDialogButtonBox::accepted, this, &QDialog::accept);
  connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
  layout->addWidget(buttons);
}

void PreferencesDialog::accept() {
  QSettings s;
  s.setValue("ui/theme", theme_->currentIndex() == 1 ? "light" : "dark");
  s.setValue("ui/packetFontSize", fontSize_->value());
  s.setValue("analysis/resolveNames", resolve_->isChecked());
  s.setValue("analysis/checksums", checksums_->isChecked());
  s.setValue("analysis/detection", detection_->isChecked());
  s.setValue("analysis/config", config_->text().trimmed());
  QDialog::accept();
}

// ---------------------------------------------------------------------------
PermissionDialog::PermissionDialog(const QString& problem, QWidget* parent) : QDialog(parent) {
  setWindowTitle(tr("Allow packet capture"));
  resize(760, 340);
  auto* layout = new QVBoxLayout(this);
  auto* title = new QLabel(tr("NetSentry can't open the network interface"));
  title->setProperty("role", "heading");
  layout->addWidget(title);
  auto* why = new QLabel(tr("Reading raw packets requires the CAP_NET_RAW and CAP_NET_ADMIN capabilities. Grant them once to the NetSentry program instead of running NetSentry as root:"));
  why->setWordWrap(true);
  layout->addWidget(why);
  const QString exe = QCoreApplication::applicationFilePath();
  const QString command = QStringLiteral("sudo setcap cap_net_raw,cap_net_admin=eip \"%1\"").arg(exe);
  auto* cmd = new QLineEdit(command);
  cmd->setReadOnly(true);
  cmd->setFont(ui::monoFont());
  cmd->setCursorPosition(0);
  layout->addWidget(cmd);
  auto* after = new QLabel(tr("Run it in a terminal, then restart NetSentry. Rebuilding the program removes the capability, so run the command again after each build. Opening saved capture files never needs extra permission."));
  after->setWordWrap(true);
  after->setProperty("role", "muted");
  layout->addWidget(after);
  if (!problem.isEmpty()) {
    auto* detail = new QLabel(tr("System message: %1").arg(problem));
    detail->setWordWrap(true);
    detail->setProperty("role", "muted");
    layout->addWidget(detail);
  }
  layout->addStretch();
  auto* buttons = new QDialogButtonBox;
  auto* copy = buttons->addButton(tr("Copy command"), QDialogButtonBox::ActionRole);
  buttons->addButton(QDialogButtonBox::Close);
  connect(copy, &QPushButton::clicked, this, [command, copy] {
    QApplication::clipboard()->setText(command);
    copy->setText(QObject::tr("Copied"));
  });
  connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::close);
  layout->addWidget(buttons);
}

// ---------------------------------------------------------------------------
GlossaryDialog::GlossaryDialog(QWidget* parent) : QDialog(parent) {
  setWindowTitle(tr("Networking terms explained"));
  resize(640, 620);
  auto* layout = new QVBoxLayout(this);
  auto* intro = new QLabel(tr("Short, plain explanations of the words you will meet while analysing traffic."));
  intro->setProperty("role", "muted");
  intro->setWordWrap(true);
  layout->addWidget(intro);
  auto* search = new QLineEdit;
  search->setPlaceholderText(tr("Search terms, e.g. port, retransmission, DNS"));
  search->setClearButtonEnabled(true);
  layout->addWidget(search);
  auto* view = new QTextBrowser;
  view->setOpenLinks(false);
  layout->addWidget(view, 1);
  auto render = [view](const QString& needle) {
    const auto& c = ui::colors();
    QString html;
    int shown = 0;
    for (const auto& t : help::glossary()) {
      if (!needle.isEmpty() && !t.term.contains(needle, Qt::CaseInsensitive) && !t.definition.contains(needle, Qt::CaseInsensitive)) continue;
      html += QStringLiteral("<p style='margin:0 0 10px 0'><b>%1</b><br><span style='color:%2'>%3</span></p>").arg(t.term.toHtmlEscaped(), c.text.name(), t.definition.toHtmlEscaped());
      ++shown;
    }
    if (!shown) html = QStringLiteral("<p style='color:%1'>%2</p>").arg(c.muted.name(), QObject::tr("No term matches \"%1\".").arg(needle.toHtmlEscaped()));
    view->setHtml(html);
  };
  connect(search, &QLineEdit::textChanged, this, [render](const QString& t) { render(t.trimmed()); });
  render({});
  auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close);
  connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
  layout->addWidget(buttons);
}
