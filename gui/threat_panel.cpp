#include "threat_panel.h"
#include "help_text.h"
#include <QSignalBlocker>
#include "icons.h"
#include "theme.h"
#include <QDateTime>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMap>
#include <QPainter>
#include <QPointer>
#include <QPushButton>
#include <QSplitter>
#include <QTabWidget>
#include <QTextBrowser>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <map>
#include <thread>

namespace {
QIcon dot(const QColor& color) {
  QPixmap pm(12, 12);
  pm.fill(Qt::transparent);
  QPainter p(&pm);
  p.setRenderHint(QPainter::Antialiasing);
  p.setPen(Qt::NoPen);
  p.setBrush(color);
  p.drawEllipse(QRectF(2, 2, 8, 8));
  return QIcon(pm);
}
constexpr int kFrameRole = Qt::UserRole + 1;
constexpr int kIndexRole = Qt::UserRole + 2;
}  // namespace

ThreatPanel::ThreatPanel(QWidget* parent) : QWidget(parent), expertGeneration_(std::make_shared<std::atomic<int>>(0)) {
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  tabs_ = new QTabWidget;
  tabs_->setDocumentMode(true);
  layout->addWidget(tabs_);

  // ---- Threats tab
  auto* threatPage = new QWidget;
  auto* tl = new QVBoxLayout(threatPage);
  tl->setContentsMargins(8, 8, 8, 8);
  tl->setSpacing(6);
  counts_ = new QLabel;
  counts_->setTextFormat(Qt::RichText);
  tl->addWidget(counts_);
  search_ = new QLineEdit;
  search_->setPlaceholderText(tr("Search findings by rule, address or evidence"));
  search_->setClearButtonEnabled(true);
  connect(search_, &QLineEdit::textChanged, this, &ThreatPanel::applySearch);
  tl->addWidget(search_);
  auto* split = new QSplitter(Qt::Vertical);
  threats_ = new QTreeWidget;
  threats_->setColumnCount(4);
  threats_->setHeaderLabels({tr("Severity"), tr("Finding"), tr("Source"), tr("Frame")});
  threats_->setRootIsDecorated(false);
  threats_->setUniformRowHeights(true);
  threats_->setSortingEnabled(true);
  threats_->sortByColumn(3, Qt::AscendingOrder);
  threats_->header()->setSectionResizeMode(QHeaderView::ResizeToContents);
  threats_->header()->setSectionResizeMode(1, QHeaderView::Stretch);
  threats_->header()->setStretchLastSection(false);
  connect(threats_, &QTreeWidget::currentItemChanged, this, [this](QTreeWidgetItem* item) { showDetails(item); });
  connect(threats_, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem* item) { emit goToFrame(item->data(0, kFrameRole).toULongLong()); });
  split->addWidget(threats_);
  auto* detailBox = new QWidget;
  auto* dl = new QVBoxLayout(detailBox);
  dl->setContentsMargins(0, 0, 0, 0);
  details_ = new QTextBrowser;
  details_->setOpenLinks(false);
  dl->addWidget(details_);
  auto* buttons = new QHBoxLayout;
  goButton_ = new QPushButton(ui::icon("goto"), tr("Go to packet"));
  sourceButton_ = new QPushButton(ui::icon("apply"), tr("Filter source"));
  ruleButton_ = new QPushButton(ui::icon("apply"), tr("Filter finding"));
  for (auto* b : {goButton_, sourceButton_, ruleButton_}) { b->setEnabled(false); buttons->addWidget(b); }
  buttons->addStretch();
  dl->addLayout(buttons);
  connect(goButton_, &QPushButton::clicked, this, [this] {
    if (auto* i = threats_->currentItem()) emit goToFrame(i->data(0, kFrameRole).toULongLong());
  });
  connect(sourceButton_, &QPushButton::clicked, this, [this] {
    auto* i = threats_->currentItem();
    if (!i) return;
    const auto src = i->text(2);
    emit applyFilter(src.contains(':') ? QStringLiteral("ipv6.addr == %1").arg(src) : QStringLiteral("ip.addr == %1").arg(src));
  });
  connect(ruleButton_, &QPushButton::clicked, this, [this] {
    if (auto* i = threats_->currentItem()) emit applyFilter(QStringLiteral("netsentry.alert.rule == \"%1\"").arg(i->data(1, Qt::UserRole).toString()));
  });
  split->addWidget(detailBox);
  split->setStretchFactor(0, 3);
  split->setStretchFactor(1, 2);
  tl->addWidget(split, 1);
  tabs_->addTab(threatPage, ui::icon("threat"), tr("Threats"));
  threatPage_ = threatPage;

  // ---- Expert info tab
  auto* expertPage = new QWidget;
  auto* el = new QVBoxLayout(expertPage);
  el->setContentsMargins(8, 8, 8, 8);
  auto* er = new QHBoxLayout;
  expertStatus_ = new QLabel(tr("Expert information summarises protocol problems found while decoding."));
  expertStatus_->setWordWrap(true);
  expertStatus_->setProperty("role", "muted");
  er->addWidget(expertStatus_, 1);
  auto* refreshButton = new QPushButton(ui::icon("reload"), tr("Refresh"));
  connect(refreshButton, &QPushButton::clicked, this, &ThreatPanel::refreshExpert);
  er->addWidget(refreshButton);
  el->addLayout(er);
  expert_ = new QTreeWidget;
  expert_->setColumnCount(3);
  expert_->setHeaderLabels({tr("Summary"), tr("Group"), tr("Count")});
  expert_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
  expert_->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
  expert_->header()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
  connect(expert_, &QTreeWidget::itemActivated, this, [this](QTreeWidgetItem* item, int) {
    const auto frame = item->data(0, kFrameRole).toULongLong();
    if (frame) emit goToFrame(frame);
  });
  connect(expert_, &QTreeWidget::itemClicked, this, [this](QTreeWidgetItem* item, int) {
    const auto frame = item->data(0, kFrameRole).toULongLong();
    if (frame) emit goToFrame(frame);
  });
  el->addWidget(expert_, 1);
  tabs_->addTab(expertPage, ui::icon("expert"), tr("Expert info"));
  expertPage_ = expertPage;
  connect(tabs_, &QTabWidget::currentChanged, this, [this](int index) {
    if (tabs_->widget(index) == expertPage_ && expert_->topLevelItemCount() == 0) refreshExpert();
  });
  updateCounts();
  showDetails(nullptr);
}

void ThreatPanel::setSession(std::shared_ptr<netsentry::CaptureSession> session) {
  session_ = std::move(session);
  threats_->clear();
  expert_->clear();
  seen_ = 0;
  high_ = medium_ = low_ = 0;
  expertGeneration_->fetch_add(1);
  updateCounts();
  showDetails(nullptr);
}

void ThreatPanel::refresh() {
  if (!session_) return;
  const auto alerts = session_->alerts(seen_);
  if (alerts.empty()) return;
  threats_->setSortingEnabled(false);
  for (std::size_t k = 0; k < alerts.size(); ++k) {
    const auto& a = alerts[k];
    auto* item = new QTreeWidgetItem(threats_);
    item->setIcon(0, dot(ui::severityColor(a.severity)));
    item->setText(0, ui::severityLabel(a.severity));
    const auto ruleId = QString::fromStdString(a.finding.rule);
    item->setText(1, help::rule(ruleId).title);
    item->setData(1, Qt::UserRole, ruleId);
    item->setText(2, QString::fromStdString(a.finding.src));
    item->setToolTip(2, tr("%1 → %2").arg(QString::fromStdString(a.finding.src), QString::fromStdString(a.finding.dst)));
    item->setData(3, Qt::DisplayRole, static_cast<qulonglong>(a.frame));
    item->setTextAlignment(3, Qt::AlignRight | Qt::AlignVCenter);
    item->setData(0, kFrameRole, static_cast<qulonglong>(a.frame));
    item->setData(0, kIndexRole, static_cast<qulonglong>(seen_ + k));
    item->setToolTip(1, QStringLiteral("%1 (%2)\n%3").arg(help::rule(ruleId).title, ruleId, QString::fromStdString(a.finding.evidence)));
    if (a.severity == netsentry::Severity::error) ++high_;
    else if (a.severity == netsentry::Severity::warn) ++medium_;
    else ++low_;
  }
  seen_ += alerts.size();
  threats_->setSortingEnabled(true);
  applySearch();
  updateCounts();
  if (!threats_->currentItem() && threats_->topLevelItemCount()) threats_->setCurrentItem(threats_->topLevelItem(0));
}

void ThreatPanel::updateCounts() {
  const auto& c = ui::colors();
  if (seen_ == 0) {
    counts_->setText(QStringLiteral("<span style='color:%1'>%2</span>").arg(c.muted.name(), tr("No threats detected yet. Findings appear here as NetSentry analyses traffic.")));
  } else {
    counts_->setText(QStringLiteral("<span style='color:%1'>●</span> <b>%2</b> high &nbsp;&nbsp; <span style='color:%3'>●</span> <b>%4</b> medium &nbsp;&nbsp; <span style='color:%5'>●</span> <b>%6</b> low")
                         .arg(c.danger.name()).arg(high_).arg(c.warn.name()).arg(medium_).arg(c.accent.name()).arg(low_));
  }
  emit countsChanged(high_, medium_, low_);
}

void ThreatPanel::applySearch() {
  const auto needle = search_->text().trimmed();
  for (int i = 0; i < threats_->topLevelItemCount(); ++i) {
    auto* item = threats_->topLevelItem(i);
    bool show = needle.isEmpty();
    for (int col = 0; !show && col < 4; ++col) show = item->text(col).contains(needle, Qt::CaseInsensitive);
    if (!show) show = item->toolTip(1).contains(needle, Qt::CaseInsensitive);
    item->setHidden(!show);
  }
}

void ThreatPanel::showDetails(QTreeWidgetItem* item) {
  for (auto* b : {goButton_, sourceButton_, ruleButton_}) b->setEnabled(item != nullptr);
  if (!item || !session_) {
    details_->setHtml(QStringLiteral("<p style='color:%1'>%2</p>").arg(ui::colors().muted.name(),
        tr("Select a finding to see the evidence and what to check next. Findings are indicators that deserve a look, not proof of an attack.")));
    return;
  }
  const auto index = item->data(0, kIndexRole).toULongLong();
  const auto list = session_->alerts(static_cast<std::size_t>(index));
  if (list.empty()) return;
  const auto& a = list.front();
  const auto& f = a.finding;
  const auto& c = ui::colors();
  QString when;
  if (a.frame && a.frame <= session_->size()) {
    const auto ts = session_->entry(a.frame - 1).timestamp_us;
    when = QDateTime::fromMSecsSinceEpoch(static_cast<qint64>(ts / 1000)).toString("yyyy-MM-dd HH:mm:ss.zzz");
  }
  const auto name = session_->resolve(f.src);
  const auto info = help::rule(QString::fromStdString(f.rule));
  QString plain;
  if (!info.meaning.isEmpty())
    plain = QStringLiteral("<p style='margin:8px 0 2px 0'><b>%1</b><br>%2</p>").arg(tr("What this means"), info.meaning.toHtmlEscaped());
  details_->setHtml(QStringLiteral(
      "<p style='margin:0'><span style='color:%1;font-weight:600'>%2</span> &nbsp; <b>%3</b></p>"
      "<p style='margin:6px 0 2px 0;color:%4'>%5 → %6%7 &nbsp; frame %8 &nbsp; %9</p>%16"
      "<p style='margin:8px 0 2px 0'><b>%10</b><br>%11</p>"
      "<p style='margin:8px 0 2px 0'><b>%12</b><br>%13</p>"
      "<p style='margin:8px 0 0 0;color:%4'>%14 %15%</p>")
                        .arg(ui::severityColor(a.severity).name(), ui::severityLabel(a.severity), info.title.toHtmlEscaped(), c.muted.name(),
                             QString::fromStdString(f.src).toHtmlEscaped(), QString::fromStdString(f.dst).toHtmlEscaped(),
                             name.empty() ? QString() : QStringLiteral(" (%1)").arg(QString::fromStdString(name).toHtmlEscaped()))
                        .arg(a.frame)
                        .arg(when, tr("What was seen"), QString::fromStdString(f.evidence).toHtmlEscaped(), tr("What to check"), QString::fromStdString(f.recommendation).toHtmlEscaped(),
                             tr("Confidence"), QString::number(static_cast<int>(f.confidence * 100)), plain));
}

void ThreatPanel::showExpertTab() { tabs_->setCurrentWidget(expertPage_); }
void ThreatPanel::showThreatTab() { tabs_->setCurrentWidget(threatPage_); }
void ThreatPanel::showTab(QWidget* page) { tabs_->setCurrentWidget(page); }
void ThreatPanel::addLeadingTab(QWidget* page, const QIcon& icon, const QString& title) {
  const QSignalBlocker block(tabs_);
  tabs_->insertTab(0, page, icon, title);
  tabs_->setCurrentIndex(0);
}

void ThreatPanel::refreshExpert() {
  if (!session_) return;
  const int generation = expertGeneration_->fetch_add(1) + 1;
  auto session = session_;
  auto gen = expertGeneration_;
  expertStatus_->setText(tr("Collecting expert information…"));
  QPointer<ThreatPanel> self(this);
  std::thread([self, session, gen, generation] {
    struct Group { int severity; std::string group; std::uint64_t count{0}; std::vector<std::uint64_t> frames; };
    std::map<std::pair<int, std::string>, Group> groups;
    const std::size_t total = session->size();
    for (std::size_t i = 0; i < total; ++i) {
      if ((i & 8191U) == 0 && gen->load() != generation) return;
      const auto& e = session->entry(i);
      if (e.expert == netsentry::Severity::none && e.alert == netsentry::Severity::none) continue;
      const auto d = session->dissect(i, false);
      for (const auto& x : d.expert) {
        auto& g = groups[{-static_cast<int>(x.severity), x.message}];
        g.severity = static_cast<int>(x.severity);
        g.group = x.group;
        ++g.count;
        if (g.frames.size() < 500) g.frames.push_back(i + 1);
      }
    }
    QMetaObject::invokeMethod(self.data(), [self, gen, generation, groups = std::move(groups)] {
      if (!self || gen->load() != generation) return;
      self->expert_->clear();
      std::map<int, QTreeWidgetItem*> severityItems;
      std::map<int, std::uint64_t> severityCounts;
      for (const auto& [key, g] : groups) {
        auto& parent = severityItems[g.severity];
        const auto sev = static_cast<netsentry::Severity>(g.severity);
        if (!parent) {
          parent = new QTreeWidgetItem(self->expert_);
          parent->setIcon(0, dot(ui::severityColor(sev)));
          parent->setFirstColumnSpanned(false);
        }
        severityCounts[g.severity] += g.count;
        parent->setText(0, QString::fromLatin1(netsentry::severity_name(sev)));
        parent->setText(2, ui::formatCount(severityCounts[g.severity]));
        auto* item = new QTreeWidgetItem(parent);
        item->setText(0, QString::fromStdString(key.second));
        item->setToolTip(0, QString::fromStdString(key.second));
        item->setText(1, QString::fromStdString(g.group));
        item->setText(2, ui::formatCount(g.count));
        item->setData(0, kFrameRole, static_cast<qulonglong>(g.frames.empty() ? 0 : g.frames.front()));
        for (auto f : g.frames) {
          auto* child = new QTreeWidgetItem(item);
          child->setText(0, QObject::tr("Frame %1").arg(f));
          child->setData(0, kFrameRole, static_cast<qulonglong>(f));
        }
      }
      for (auto& [s, item] : severityItems) item->setExpanded(s >= static_cast<int>(netsentry::Severity::warn));
      std::uint64_t total = 0;
      for (auto& [s, n] : severityCounts) total += n;
      self->expertStatus_->setText(total ? QObject::tr("%1 expert items across the capture. Click an item to jump to its packet.").arg(ui::formatCount(total))
                                         : QObject::tr("No expert items: decoding found no protocol problems."));
    }, Qt::QueuedConnection);
  }).detach();
}
