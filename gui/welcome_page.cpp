#include "welcome_page.h"
#include <QFrame>
#include <QCoreApplication>
#include "capture_worker.h"
#include "filter_edit.h"
#include "icons.h"
#include "netsentry/capture.hpp"
#include "theme.h"
#include <QFile>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QListWidget>
#include <QPainter>
#include <QPainterPath>
#include <QPushButton>
#include <QSettings>
#include <QStyledItemDelegate>
#include <QTextStream>
#include <QTimer>
#include <QTreeWidget>
#include <QVBoxLayout>

namespace {
constexpr int kSparkRole = Qt::UserRole + 10;
constexpr int kHistory = 60;

class SparklineDelegate : public QStyledItemDelegate {
 public:
  using QStyledItemDelegate::QStyledItemDelegate;
  QSize sizeHint(const QStyleOptionViewItem& option, const QModelIndex& index) const override {
    auto s = QStyledItemDelegate::sizeHint(option, index);
    return {std::max(s.width(), 160), std::max(s.height(), option.fontMetrics.height() + 12)};
  }
  void paint(QPainter* p, const QStyleOptionViewItem& option, const QModelIndex& index) const override {
    QStyleOptionViewItem opt(option);
    initStyleOption(&opt, index);
    opt.text.clear();
    opt.widget->style()->drawControl(QStyle::CE_ItemViewItem, &opt, p, opt.widget);
    const auto values = index.data(kSparkRole).toList();
    if (values.size() < 2) return;
    double maxv = 1;
    for (const auto& v : values) maxv = std::max(maxv, v.toDouble());
    const QRectF r = QRectF(option.rect).adjusted(4, 5, -4, -5);
    QPainterPath path;
    for (int i = 0; i < values.size(); ++i) {
      const double x = r.left() + r.width() * i / (kHistory - 1.0) + r.width() * (kHistory - values.size()) / (kHistory - 1.0);
      const double y = r.bottom() - values[i].toDouble() / maxv * r.height();
      if (i == 0) path.moveTo(x, y);
      else path.lineTo(x, y);
    }
    p->save();
    p->setRenderHint(QPainter::Antialiasing);
    const bool selected = option.state & QStyle::State_Selected;
    p->setPen(QPen(selected ? ui::colors().accentText : ui::colors().accent, 1.4));
    p->drawPath(path);
    p->restore();
  }
};

QHash<QString, quint64> readProcNetDev() {
  QHash<QString, quint64> out;
  QFile f("/proc/net/dev");
  if (!f.open(QIODevice::ReadOnly)) return out;
  QTextStream in(&f);
  in.readLine();
  in.readLine();
  while (!in.atEnd()) {
    const auto line = in.readLine();
    const int colon = line.indexOf(':');
    if (colon < 0) continue;
    const auto name = line.left(colon).trimmed();
    const auto parts = line.mid(colon + 1).split(' ', Qt::SkipEmptyParts);
    if (parts.size() < 10) continue;
    out.insert(name, parts[1].toULongLong() + parts[9].toULongLong());  // rx + tx packets
  }
  return out;
}
}  // namespace

WelcomePage::WelcomePage(QWidget* parent) : QWidget(parent) {
  auto* outer = new QHBoxLayout(this);
  outer->setContentsMargins(36, 28, 36, 28);
  outer->setSpacing(28);

  // Left: capture
  auto* left = new QVBoxLayout;
  left->setSpacing(10);
  auto* title = new QLabel(tr("Capture"));
  title->setProperty("role", "heading");
  left->addWidget(title);
  auto* intro = new QLabel(tr("Pick an interface to watch its traffic live. Double-click to start; NetSentry decodes every packet and flags suspicious behaviour as it arrives. "
                              "Not sure which one? Wi-Fi is usually named wl…, a cable connection en… or eth…, and the busiest line in the Traffic column is the one in use."));
  intro->setWordWrap(true);
  intro->setProperty("role", "muted");
  intro->setMaximumWidth(720);
  left->addWidget(intro);

  auto* filterRow = new QHBoxLayout;
  auto* using_ = new QLabel(tr("…using this capture filter:"));
  filterRow->addWidget(using_);
  filter_ = new CaptureFilterEdit;
  filterRow->addWidget(filter_, 1);
  left->addLayout(filterRow);

  interfaces_ = new QTreeWidget;
  interfaces_->setColumnCount(3);
  interfaces_->setHeaderLabels({tr("Interface"), tr("Traffic"), tr("Addresses")});
  interfaces_->setRootIsDecorated(false);
  interfaces_->setUniformRowHeights(true);
  interfaces_->setItemDelegateForColumn(1, new SparklineDelegate(interfaces_));
  interfaces_->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
  interfaces_->header()->resizeSection(1, 180);
  interfaces_->header()->setStretchLastSection(true);
  interfaces_->setAlternatingRowColors(false);
  left->addWidget(interfaces_, 1);
  connect(interfaces_, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem* item) {
    if (!filter_->isValidFilter()) return;
    emit startCaptureRequested(item->data(0, Qt::UserRole).toString(), filter_->text().trimmed());
  });

  auto* actions = new QHBoxLayout;
  start_ = new QPushButton(tr("Start capture"));
  start_->setProperty("primary", true);
  connect(start_, &QPushButton::clicked, this, [this] {
    const auto iface = selectedInterface();
    if (!iface.isEmpty() && filter_->isValidFilter()) emit startCaptureRequested(iface, filter_->text().trimmed());
  });
  auto* options = new QPushButton(ui::icon("options"), tr("Capture options…"));
  connect(options, &QPushButton::clicked, this, &WelcomePage::captureOptionsRequested);
  auto* refresh = new QPushButton(ui::icon("reload"), tr("Refresh interfaces"));
  connect(refresh, &QPushButton::clicked, this, &WelcomePage::reloadInterfaces);
  actions->addWidget(start_);
  actions->addWidget(options);
  actions->addWidget(refresh);
  actions->addStretch();
  left->addLayout(actions);

  permission_ = new QLabel;
  permission_->setWordWrap(true);
  permission_->setTextFormat(Qt::RichText);
  permission_->setProperty("role", "muted");
  connect(permission_, &QLabel::linkActivated, this, [this] { emit permissionHelpRequested(); });
  left->addWidget(permission_);
  outer->addLayout(left, 3);

  // Right: open
  auto* right = new QVBoxLayout;
  right->setSpacing(10);
  auto* guide = new QFrame;
  guide->setProperty("role", "card");
  auto* gl = new QVBoxLayout(guide);
  gl->setContentsMargins(16, 14, 16, 14);
  gl->setSpacing(8);
  auto* guideTitle = new QLabel(tr("New to packet analysis?"));
  guideTitle->setProperty("role", "subheading");
  gl->addWidget(guideTitle);
  auto* guideText = new QLabel(tr("Practise on a ready-made recording of a small office network. It contains a few planted problems for you to find: "
                                  "a port scan, an impersonated router, a password sent in plain text and some lost packets.<br><br>"
                                  "NetSentry opens with a <b>Summary</b> that explains what happened in plain words, and every finding links straight to the packets behind it."));
  guideText->setWordWrap(true);
  guideText->setTextFormat(Qt::RichText);
  guideText->setProperty("role", "muted");
  gl->addWidget(guideText);
  auto* guideButtons = new QHBoxLayout;
  const QString sample = sampleCapturePath();
  auto* sampleButton = new QPushButton(tr("Open the practice capture"));
  sampleButton->setProperty("primary", true);
  sampleButton->setEnabled(!sample.isEmpty());
  if (sample.isEmpty()) sampleButton->setToolTip(tr("The practice capture is created when NetSentry is built with Python 3 available."));
  connect(sampleButton, &QPushButton::clicked, this, [this, sample] { emit openFileRequested(sample); });
  auto* tourButton = new QPushButton(tr("Take the tour"));
  tourButton->setToolTip(tr("A two-minute walk through the main window. Opens the practice capture if nothing is loaded."));
  connect(tourButton, &QPushButton::clicked, this, &WelcomePage::tourRequested);
  auto* termsButton = new QPushButton(tr("Terms explained"));
  connect(termsButton, &QPushButton::clicked, this, &WelcomePage::glossaryRequested);
  guideButtons->addWidget(sampleButton);
  guideButtons->addWidget(tourButton);
  guideButtons->addWidget(termsButton);
  guideButtons->addStretch();
  gl->addLayout(guideButtons);
  right->addWidget(guide);
  right->addSpacing(10);
  auto* openTitle = new QLabel(tr("Open"));
  openTitle->setProperty("role", "heading");
  right->addWidget(openTitle);
  auto* openIntro = new QLabel(tr("Analyse a saved PCAP or PCAPNG file. You can also drop a file anywhere on this window."));
  openIntro->setWordWrap(true);
  openIntro->setProperty("role", "muted");
  right->addWidget(openIntro);
  auto* openButton = new QPushButton(ui::icon("open"), tr("Open a capture file…"));
  connect(openButton, &QPushButton::clicked, this, &WelcomePage::openDialogRequested);
  right->addWidget(openButton, 0, Qt::AlignLeft);
  auto* recentLabel = new QLabel(tr("Recent files"));
  recentLabel->setProperty("role", "subheading");
  right->addSpacing(8);
  right->addWidget(recentLabel);
  recent_ = new QListWidget;
  connect(recent_, &QListWidget::itemActivated, this, [this](QListWidgetItem* item) { emit openFileRequested(item->data(Qt::UserRole).toString()); });
  connect(recent_, &QListWidget::itemClicked, this, [this](QListWidgetItem* item) { emit openFileRequested(item->data(Qt::UserRole).toString()); });
  right->addWidget(recent_, 1);
  outer->addLayout(right, 2);

  timer_ = new QTimer(this);
  timer_->setInterval(1000);
  connect(timer_, &QTimer::timeout, this, &WelcomePage::sampleTraffic);
  timer_->start();
  reloadInterfaces();
  reloadRecent();
}

QString WelcomePage::sampleCapturePath() {
  const QString dir = QCoreApplication::applicationDirPath();
  for (const auto& candidate : {dir + "/samples/netsentry-practice.pcapng", dir + "/../share/netsentry/netsentry-practice.pcapng"}) {
    if (QFileInfo::exists(candidate)) return QFileInfo(candidate).canonicalFilePath();
  }
  return {};
}

void WelcomePage::reloadInterfaces() {
  const QString previous = selectedInterface();
  interfaces_->clear();
  std::string error;
  const auto list = netsentry::list_interfaces(&error);
  for (const auto& i : list) {
    auto* item = new QTreeWidgetItem(interfaces_);
    QString label = QString::fromStdString(i.name);
    if (!i.description.empty()) label += QStringLiteral("  (%1)").arg(QString::fromStdString(i.description));
    item->setText(0, label);
    item->setData(0, Qt::UserRole, QString::fromStdString(i.name));
    QStringList addrs;
    for (const auto& a : i.addresses) addrs << QString::fromStdString(a);
    item->setText(2, addrs.join(", "));
    QString state = i.loopback ? tr("loopback") : i.wireless ? tr("wireless") : QString();
    if (!(i.up && i.running) && i.name != "any") {
      item->setForeground(0, ui::colors().muted);
      state += (state.isEmpty() ? "" : ", ") + tr("down");
    }
    item->setToolTip(0, state.isEmpty() ? label : label + " — " + state);
    if (QString::fromStdString(i.name) == previous) interfaces_->setCurrentItem(item);
  }
  if (!interfaces_->currentItem() && interfaces_->topLevelItemCount()) interfaces_->setCurrentItem(interfaces_->topLevelItem(0));
  if (list.empty()) {
    auto* item = new QTreeWidgetItem(interfaces_);
    item->setText(0, error.empty() ? tr("No capture interfaces found") : QString::fromStdString(error));
    item->setFlags(Qt::NoItemFlags);
  }
  start_->setEnabled(!list.empty() && netsentry::live_capture_available());
  updatePermissionHint();
  sampleTraffic();
}

void WelcomePage::updatePermissionHint() {
  if (!netsentry::live_capture_available()) {
    permission_->setText(tr("Live capture is not available in this build (libpcap missing). You can still open capture files."));
  } else if (!hasCapturePrivileges()) {
    permission_->setText(tr("Live capture needs packet-capture permission on this system. <a href=\"fix\">Show how to grant it</a>"));
  } else {
    permission_->setText(tr("Ready to capture. Tip: the capture filter limits what is recorded; display filters can be changed afterwards."));
  }
}

void WelcomePage::reloadRecent() {
  recent_->clear();
  const auto files = QSettings().value("recentFiles").toStringList();
  for (const auto& path : files) {
    QFileInfo info(path);
    if (!info.exists()) continue;
    auto* item = new QListWidgetItem(QStringLiteral("%1\n%2 · %3").arg(info.fileName(), info.absolutePath(), ui::formatBytes(static_cast<quint64>(info.size()))));
    item->setData(Qt::UserRole, info.absoluteFilePath());
    item->setToolTip(info.absoluteFilePath());
    recent_->addItem(item);
  }
  if (recent_->count() == 0) {
    auto* item = new QListWidgetItem(tr("Files you open will be listed here."));
    item->setFlags(Qt::NoItemFlags);
    recent_->addItem(item);
  }
}

QString WelcomePage::selectedInterface() const {
  auto* item = interfaces_->currentItem();
  return item ? item->data(0, Qt::UserRole).toString() : QString();
}
QString WelcomePage::captureFilter() const { return filter_->text().trimmed(); }
void WelcomePage::setCaptureFilter(const QString& text) { filter_->setText(text); }

void WelcomePage::sampleTraffic() {
  if (!isVisible() && !lastCounters_.isEmpty()) return;
  const auto now = readProcNetDev();
  for (int i = 0; i < interfaces_->topLevelItemCount(); ++i) {
    auto* item = interfaces_->topLevelItem(i);
    const auto name = item->data(0, Qt::UserRole).toString();
    quint64 value = 0;
    if (name == "any") for (auto v : now) value += v;
    else value = now.value(name);
    const auto previous = lastCounters_.value(name, value);
    auto& h = history_[name];
    h.push_back(static_cast<double>(value >= previous ? value - previous : 0));
    while (h.size() > kHistory) h.pop_front();
    lastCounters_[name] = value;
    QVariantList list;
    for (double v : h) list << v;
    item->setData(1, kSparkRole, list);
    item->setToolTip(1, tr("%1 packets in the last second").arg(h.empty() ? 0 : static_cast<qulonglong>(h.back())));
  }
}
