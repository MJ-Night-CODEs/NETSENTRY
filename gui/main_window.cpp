#include "main_window.h"
#include "help_text.h"
#include "overview_panel.h"
#include "tour.h"
#include <QShowEvent>
#include <QResizeEvent>
#include "dialogs.h"
#include "filter_edit.h"
#include "hex_view.h"
#include "icons.h"
#include "io_graph.h"
#include "netsentry/capture.hpp"
#include "netsentry/config.hpp"
#include "packet_model.h"
#include "pulse_widget.h"
#include "theme.h"
#include "threat_panel.h"
#include "welcome_page.h"
#include <QActionGroup>
#include <QApplication>
#include <QClipboard>
#include <QCloseEvent>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QDateTime>
#include <QDir>
#include <QDockWidget>
#include <QDragEnterEvent>
#include <QFileDialog>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMenuBar>
#include <QMessageBox>
#include <QMimeData>
#include <QPainter>
#include <QProgressBar>
#include <QPushButton>
#include <QRegularExpression>
#include <QSaveFile>
#include <QScreen>
#include <QScrollBar>
#include <QSettings>
#include <QSplitter>
#include <QStackedWidget>
#include <QStatusBar>
#include <QTableView>
#include <QTextStream>
#include <QTimer>
#include <QScrollArea>
#include <QToolBar>
#include <QToolButton>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <functional>

namespace {
constexpr int kOffsetRole = Qt::UserRole + 1;
constexpr int kLengthRole = Qt::UserRole + 2;
constexpr int kFilterRole = Qt::UserRole + 3;
constexpr int kKeyRole = Qt::UserRole + 4;

QIcon severityDot(netsentry::Severity s) {
  QPixmap pm(12, 12);
  pm.fill(Qt::transparent);
  QPainter p(&pm);
  p.setRenderHint(QPainter::Antialiasing);
  p.setPen(Qt::NoPen);
  p.setBrush(ui::severityColor(s));
  p.drawEllipse(QRectF(2, 2, 8, 8));
  return QIcon(pm);
}

netsentry::CaptureSession::Options sessionOptions(QWidget* parent) {
  QSettings s;
  netsentry::CaptureSession::Options o;
  o.validate_checksums = s.value("analysis/checksums", true).toBool();
  o.detection_enabled = s.value("analysis/detection", true).toBool();
  const auto config = s.value("analysis/config").toString();
  if (!config.isEmpty()) {
    try {
      const auto app = netsentry::load_config(config.toStdString());
      o.detection = app.detection;
      o.max_flows = app.max_flows;
      o.flow_idle_timeout_us = app.flow_idle_timeout_us;
    } catch (const std::exception& e) {
      QMessageBox::warning(parent, QObject::tr("Detection thresholds not loaded"),
                           QObject::tr("The configuration file %1 could not be used: %2\nBuilt-in thresholds are used instead.").arg(config, QString::fromUtf8(e.what())));
    }
  }
  return o;
}

// Row of quick-view buttons. Buttons that do not fit move into a "More" menu,
// so the row never forces the window wider than the screen.
class QuickViewBar : public QWidget {
 public:
  QuickViewBar() {
    setObjectName("quickViews");
    setAttribute(Qt::WA_StyledBackground);
    row_ = new QHBoxLayout(this);
    row_->setContentsMargins(8, 4, 8, 4);
    row_->setSpacing(4);
    row_->setSizeConstraint(QLayout::SetNoConstraint);
    label_ = new QLabel(QObject::tr("Quick views:"));
    label_->setProperty("role", "muted");
    row_->addWidget(label_);
    more_ = new QToolButton;
    more_->setText(QObject::tr("More"));
    more_->setPopupMode(QToolButton::InstantPopup);
    more_->setMenu(new QMenu(more_));
    row_->addStretch();
    row_->addWidget(more_);
  }
  void addView(const QString& name, const QString& tip, std::function<void()> fn) {
    auto* b = new QToolButton;
    b->setText(name);
    b->setToolTip(tip);
    QObject::connect(b, &QToolButton::clicked, b, [fn] { fn(); });
    row_->insertWidget(static_cast<int>(buttons_.size()) + 1, b);
    buttons_.push_back({b, name, tip, std::move(fn)});
  }
  QSize minimumSizeHint() const override { return {label_->sizeHint().width() + more_->sizeHint().width() + 40, QWidget::sizeHint().height()}; }
  QSize sizeHint() const override { return {minimumSizeHint().width(), QWidget::sizeHint().height()}; }

 protected:
  void resizeEvent(QResizeEvent* event) override {
    QWidget::resizeEvent(event);
    relayout();
  }
  void showEvent(QShowEvent* event) override {
    QWidget::showEvent(event);
    relayout();
  }

 private:
  struct Entry { QToolButton* button; QString name, tip; std::function<void()> fn; };
  void relayout() {
    const int spacing = row_->spacing();
    int available = width() - 16 - label_->sizeHint().width() - spacing;
    int needed = 0;
    for (const auto& e : buttons_) needed += e.button->sizeHint().width() + spacing;
    const bool overflow = needed > available;
    if (overflow) available -= more_->sizeHint().width() + spacing;
    auto* menu = more_->menu();
    menu->clear();
    int used = 0;
    for (const auto& e : buttons_) {
      used += e.button->sizeHint().width() + spacing;
      const bool fits = !overflow || used <= available;
      e.button->setVisible(fits);
      if (!fits) {
        auto* a = menu->addAction(e.name);
        a->setToolTip(e.tip);
        auto fn = e.fn;
        QObject::connect(a, &QAction::triggered, more_, [fn] { fn(); });
      }
    }
    menu->setToolTipsVisible(true);
    more_->setVisible(overflow);
  }
  QHBoxLayout* row_;
  QLabel* label_;
  QToolButton* more_;
  std::vector<Entry> buttons_;
};
}  // namespace

MainWindow::MainWindow(QWidget* parent) : QMainWindow(parent) {
  setWindowTitle(tr("NetSentry"));
  setWindowIcon(ui::icon("app"));
  setAcceptDrops(true);
  model_ = new PacketModel(this);
  buildActions();
  buildCentral();
  buildMenus();
  buildToolbars();
  buildStatusBar();
  timer_ = new QTimer(this);
  timer_->setInterval(150);
  connect(timer_, &QTimer::timeout, this, &MainWindow::onTick);
  timer_->start();
  QSettings s;
  if (!restoreGeometry(s.value("window/geometry").toByteArray())) {
    const auto avail = QApplication::primaryScreen() ? QApplication::primaryScreen()->availableGeometry() : QRect(0, 0, 1400, 900);
    resize(std::min(1500, avail.width() * 9 / 10), std::min(940, avail.height() * 9 / 10));
  }
  restoreState(s.value("window/state").toByteArray());
  threatDock_->hide();  // shown again when a capture has findings
  if (!s.value("window/splitter").toByteArray().isEmpty()) splitter_->restoreState(s.value("window/splitter").toByteArray());
  const auto keys = s.value("details/expanded").toStringList();
  expanded_ = QSet<QString>(keys.begin(), keys.end());
  model_->setResolveNames(s.value("analysis/resolveNames", false).toBool());
  actResolve_->setChecked(model_->resolveNames());
  applyPacketFont();
  updateActions();
  updateStatus();
}

MainWindow::~MainWindow() {
  if (worker_) {
    worker_->requestStop();
    worker_->wait();
  }
}

// ---------------------------------------------------------------------------
// Construction
// ---------------------------------------------------------------------------
void MainWindow::buildActions() {
  auto make = [this](const QString& text, const QString& icon, const QKeySequence& key, std::function<void()> fn) {
    auto* a = new QAction(text, this);
    if (!icon.isEmpty()) {
      a->setIcon(ui::icon(icon));
      iconNames_.insert(a, icon);
    }
    if (!key.isEmpty()) a->setShortcut(key);
    connect(a, &QAction::triggered, this, [fn] { fn(); });
    addAction(a);
    return a;
  };
  actOpen_ = make(tr("&Open…"), "open", QKeySequence::Open, [this] { openFileDialog(); });
  actSave_ = make(tr("Save &As…"), "save", QKeySequence("Ctrl+Shift+S"), [this] { savePackets(0); });
  actClose_ = make(tr("&Close"), "close", QKeySequence("Ctrl+W"), [this] { if (confirmDiscard()) closeCapture(); });
  actReload_ = make(tr("&Reload"), "reload", QKeySequence("Ctrl+Shift+R"), [this] { if (!lastSource_.live()) openFile(lastSource_.file); });
  actExportPackets_ = make(tr("Export Specified Packets…"), "", {}, [this] {
    bool ok = false;
    const auto choice = QInputDialog::getItem(this, tr("Export specified packets"), tr("Packets to export:"), {tr("All captured packets"), tr("Displayed packets"), tr("Marked packets")}, 1, false, &ok);
    if (!ok) return;
    savePackets(choice == tr("All captured packets") ? 0 : choice == tr("Displayed packets") ? 1 : 2);
  });
  actExportText_ = make(tr("Export Packet Dissections as Text…"), "", {}, [this] { exportDissections(); });
  actExportJson_ = make(tr("Export Threat Report (JSON)…"), "", {}, [this] { exportReport(); });
  actExportCsv_ = make(tr("Export Flows (CSV)…"), "", {}, [this] { exportFlows(); });
  actProperties_ = make(tr("Capture File &Properties"), "", QKeySequence("Ctrl+Alt+Shift+C"), [this] { openProperties(); });
  actQuit_ = make(tr("&Quit"), "", QKeySequence::Quit, [this] { close(); });

  actStart_ = make(tr("&Start"), "start", QKeySequence("Ctrl+E"), [this] {
    CaptureWorker::Source src = lastSource_.live() && !lastSource_.interfaceName.isEmpty() ? lastSource_ : CaptureWorker::Source{};
    if (src.interfaceName.isEmpty()) {
      src.interfaceName = welcome_->selectedInterface();
      src.captureFilter = welcome_->captureFilter();
    }
    if (src.interfaceName.isEmpty()) { openCaptureOptions(); return; }
    startCapture(src);
  });
  actStop_ = make(tr("S&top"), "stop", QKeySequence("Ctrl+E"), [this] { stopCapture(); });
  actRestart_ = make(tr("&Restart"), "restart", QKeySequence("Ctrl+R"), [this] { if (lastSource_.live()) startCapture(lastSource_); });
  actOptions_ = make(tr("&Options…"), "options", QKeySequence("Ctrl+K"), [this] { openCaptureOptions(); });
  actRefreshIfaces_ = make(tr("Refresh Interfaces"), "", QKeySequence("F5"), [this] { welcome_->reloadInterfaces(); });

  actFind_ = make(tr("&Find Packet…"), "find", QKeySequence::Find, [this] {
    findBar_->setVisible(true);
    findText_->setFocus();
    findText_->selectAll();
  });
  actFindNext_ = make(tr("Find Ne&xt"), "", QKeySequence("Ctrl+N"), [this] { findPacket(false); });
  actFindPrev_ = make(tr("Find Pre&vious"), "", QKeySequence("Ctrl+B"), [this] { findPacket(true); });
  actMark_ = make(tr("&Mark/Unmark Packet"), "", QKeySequence("Ctrl+M"), [this] { toggleMark(); });
  actNextMark_ = make(tr("Next Mark"), "", QKeySequence("Ctrl+Shift+N"), [this] { navigateMarked(1); });
  actPrevMark_ = make(tr("Previous Mark"), "", QKeySequence("Ctrl+Shift+B"), [this] { navigateMarked(-1); });
  actUnmarkAll_ = make(tr("Unmark All Displayed"), "", QKeySequence("Ctrl+Alt+M"), [this] {
    if (!session_) return;
    for (std::size_t r = 0; r < model_->displayedCount(); ++r) session_->set_marked(model_->frameAt(static_cast<int>(r)), false);
    model_->themeChanged();
  });
  actCopySummary_ = make(tr("Copy Packet Summary"), "", QKeySequence("Ctrl+Shift+C"), [this] {
    if (!hasCurrentFrame()) return;
    const auto& e = session_->entry(currentFrame());
    QApplication::clipboard()->setText(QStringLiteral("%1\t%2\t%3\t%4\t%5\t%6\t%7").arg(currentFrame() + 1).arg(model_->timeText(currentFrame(), packetView_->currentIndex().row()),
        QString::fromStdString(e.src), QString::fromStdString(e.dst), QString::fromStdString(e.protocol)).arg(e.original).arg(QString::fromStdString(e.info)));
  });
  actCopyValue_ = make(tr("Copy Field Text"), "", QKeySequence("Ctrl+Shift+V"), [this] {
    if (auto* item = tree_->currentItem()) QApplication::clipboard()->setText(item->text(0));
  });
  actCopyFilter_ = make(tr("Copy Field as Filter"), "", QKeySequence("Ctrl+Shift+F"), [this] {
    const auto f = selectedFieldFilter();
    if (!f.isEmpty()) QApplication::clipboard()->setText(f);
  });
  actPrefs_ = make(tr("&Preferences…"), "options", QKeySequence("Ctrl+Shift+P"), [this] { openPreferences(); });

  actGoto_ = make(tr("&Go to Packet…"), "goto", QKeySequence("Ctrl+G"), [this] {
    if (!session_) return;
    bool ok = false;
    const int n = QInputDialog::getInt(this, tr("Go to packet"), tr("Packet number:"), static_cast<int>(hasCurrentFrame() ? currentFrame() + 1 : 1), 1,
                                       static_cast<int>(std::max<std::size_t>(1, session_->size())), 1, &ok);
    if (ok) goToFrame(static_cast<std::uint64_t>(n));
  });
  actPrev_ = make(tr("Previous Packet"), "prev", QKeySequence("Ctrl+Up"), [this] { navigate(-1); });
  actNext_ = make(tr("Next Packet"), "next", QKeySequence("Ctrl+Down"), [this] { navigate(1); });
  actFirst_ = make(tr("First Packet"), "first", QKeySequence("Ctrl+Home"), [this] { selectRow(0); });
  actLast_ = make(tr("Last Packet"), "last", QKeySequence("Ctrl+End"), [this] { selectRow(static_cast<int>(model_->displayedCount()) - 1); });
  actPrevConv_ = make(tr("Previous Packet in Conversation"), "", QKeySequence("Ctrl+,"), [this] { navigateConversation(-1); });
  actNextConv_ = make(tr("Next Packet in Conversation"), "", QKeySequence("Ctrl+."), [this] { navigateConversation(1); });
  actNextThreat_ = make(tr("Next Threat Finding"), "threat", QKeySequence("F8"), [this] { navigateThreat(1); });
  actPrevThreat_ = make(tr("Previous Threat Finding"), "", QKeySequence("Shift+F8"), [this] { navigateThreat(-1); });

  actAutoScroll_ = make(tr("&Auto Scroll in Live Capture"), "autoscroll", {}, [] {});
  actAutoScroll_->setCheckable(true);
  actAutoScroll_->setChecked(true);
  actColorize_ = make(tr("&Colorize Packet List"), "colorize", {}, [this] { model_->setColorize(actColorize_->isChecked()); });
  actColorize_->setCheckable(true);
  actColorize_->setChecked(true);
  actResolve_ = make(tr("Show &Learned Host Names"), "", QKeySequence("Ctrl+Alt+N"), [this] {
    model_->setResolveNames(actResolve_->isChecked());
    QSettings().setValue("analysis/resolveNames", actResolve_->isChecked());
  });
  actResolve_->setCheckable(true);
  actZoomIn_ = make(tr("Zoom &In"), "zoomin", QKeySequence::ZoomIn, [this] { zoom(1); });
  actZoomOut_ = make(tr("Zoom &Out"), "zoomout", QKeySequence::ZoomOut, [this] { zoom(-1); });
  actZoomReset_ = make(tr("&Normal Size"), "zoomreset", QKeySequence("Ctrl+0"), [this] { zoom(0); });
  actResize_ = make(tr("Resize Columns"), "resize", QKeySequence("Ctrl+Shift+W"), [this] {
    for (int c = 0; c < PacketModel::Info; ++c) packetView_->resizeColumnToContents(c);
  });
  actExpandAll_ = make(tr("Expand All"), "", QKeySequence("Ctrl+Right"), [this] { tree_->expandAll(); });
  actCollapseAll_ = make(tr("Collapse All"), "", QKeySequence("Ctrl+Left"), [this] { tree_->collapseAll(); });
  actShowPulse_ = make(tr("Traffic Pulse"), "", {}, [this] { pulse_->setVisible(actShowPulse_->isChecked()); });
  actShowPulse_->setCheckable(true);
  actShowPulse_->setChecked(true);
  actShowDetails_ = make(tr("Packet Details"), "", {}, [this] { insight_->parentWidget()->setVisible(actShowDetails_->isChecked()); });
  actShowDetails_->setCheckable(true);
  actShowDetails_->setChecked(true);
  actShowBytes_ = make(tr("Packet Bytes"), "", {}, [this] { hex_->setVisible(actShowBytes_->isChecked()); });
  actShowBytes_->setCheckable(true);
  actShowBytes_->setChecked(true);
  actDark_ = make(tr("Dark Theme"), "", QKeySequence("Ctrl+Shift+T"), [this] { setTheme(actDark_->isChecked()); });
  actDark_->setCheckable(true);
  actDark_->setChecked(ui::colors().dark);
  actFullScreen_ = make(tr("Full Screen"), "", QKeySequence::FullScreen, [this] { isFullScreen() ? showNormal() : showFullScreen(); });

  actFollowTcp_ = make(tr("Follow &TCP Stream"), "follow", QKeySequence("Ctrl+Alt+Shift+T"), [this] { followStream(true); });
  actFollowUdp_ = make(tr("Follow &UDP Stream"), "", QKeySequence("Ctrl+Alt+Shift+U"), [this] { followStream(false); });
  actApplyFilter_ = make(tr("Apply as Filter: Selected"), "apply", QKeySequence("Ctrl+Shift+A"), [this] { applySelectedAsFilter("", false); });
  actPrepareFilter_ = make(tr("Prepare as Filter: Selected"), "", {}, [this] { applySelectedAsFilter("", true); });
  actConversations_ = make(tr("&Conversations"), "", {}, [this] { openConversations(); });
  actEndpoints_ = make(tr("&Endpoints and Risk"), "", {}, [this] { openEndpoints(); });
  actHierarchy_ = make(tr("Protocol &Hierarchy"), "", {}, [this] { openHierarchy(); });
  actIoGraph_ = make(tr("&I/O Graph"), "graph", {}, [this] { openIoGraph(); });
  actExpert_ = make(tr("E&xpert Information"), "expert", {}, [this] {
    threatDock_->show();
    threatDock_->raise();
    threats_->showExpertTab();
    threats_->refreshExpert();
  });
  actThreats_ = make(tr("&Threat Findings"), "threat", QKeySequence("Ctrl+Shift+E"), [this] {
    threatDock_->show();
    threatDock_->raise();
    threats_->showThreatTab();
  });
  actFilterRef_ = make(tr("Display Filter &Reference"), "", QKeySequence("F1"), [this] { openFilterReference(); });
  actAbout_ = make(tr("&About NetSentry"), "app", {}, [this] {
    QMessageBox::about(this, tr("About NetSentry"),
                       tr("<h3>NetSentry %1</h3><p>Passive network traffic analyser with Wireshark-style decoding, TCP sequence analysis and built-in threat detection.</p>"
                          "<p>Live capture: %2<br>Fields known to the display filter: %3</p>"
                          "<p>Findings are investigation indicators, not proof of an attack. Capture only on networks you are authorised to monitor.</p>")
                           .arg(QApplication::applicationVersion(), netsentry::live_capture_available() ? tr("available (libpcap)") : tr("not built"))
                           .arg(netsentry::field_registry().size()));
  });
  make(tr("Go to Display Filter"), "", QKeySequence("Ctrl+/"), [this] {
    filterEdit_->setFocus(Qt::ShortcutFocusReason);
    filterEdit_->selectAll();
  });
  actSummary_ = make(tr("Capture &Summary"), "expert", QKeySequence("Ctrl+Shift+Y"), [this] { showSummary(); });
  actSummary_->setIconText(tr("Summary"));
  actSummary_->setToolTip(tr("Plain-language summary of the capture: what happened, what to look at first (Ctrl+Shift+Y)"));
  actTour_ = make(tr("Getting Started &Tour"), "", {}, [this] { startTour(); });
  actGlossary_ = make(tr("Networking &Terms Explained"), "", {}, [this] { openGlossary(); });
  actPractice_ = make(tr("Open &Practice Capture"), "", {}, [this] { openPracticeCapture(); });
  actPractice_->setEnabled(!WelcomePage::sampleCapturePath().isEmpty());
  QSettings helpSettings;
  actExplainFields_ = make(tr("&Explain Selected Field"), "", {}, [this] {
    QSettings().setValue("ui/explainFields", actExplainFields_->isChecked());
    updateFieldHelp(tree_->currentItem());
  });
  actExplainFields_->setCheckable(true);
  actExplainFields_->setChecked(helpSettings.value("ui/explainFields", true).toBool());
  actQuickViews_ = make(tr("&Quick Views Bar"), "", {}, [this] {
    QSettings().setValue("ui/quickViews", actQuickViews_->isChecked());
    if (quickBar_) quickBar_->setVisible(actQuickViews_->isChecked());
  });
  actQuickViews_->setCheckable(true);
  actQuickViews_->setChecked(helpSettings.value("ui/quickViews", true).toBool());
  timeGroup_ = new QActionGroup(this);
  const QStringList formats = {tr("Seconds Since Beginning of Capture"), tr("Seconds Since Previous Captured Packet"), tr("Seconds Since Previous Displayed Packet"),
                               tr("Time of Day"), tr("Date and Time of Day"), tr("UTC Date and Time of Day"), tr("UNIX Epoch (seconds)")};
  for (int i = 0; i < formats.size(); ++i) {
    auto* a = timeGroup_->addAction(formats[i]);
    a->setCheckable(true);
    a->setShortcut(QKeySequence(QStringLiteral("Ctrl+Alt+%1").arg(i + 1)));
    a->setChecked(i == 0);
    connect(a, &QAction::triggered, this, [this, i] { model_->setTimeFormat(static_cast<PacketModel::TimeFormat>(i)); });
  }
  addActions(timeGroup_->actions());
}

void MainWindow::buildMenus() {
  auto* file = menuBar()->addMenu(tr("&File"));
  file->addAction(actOpen_);
  recentMenu_ = file->addMenu(tr("Open &Recent"));
  connect(recentMenu_, &QMenu::aboutToShow, this, &MainWindow::rebuildRecentMenu);
  file->addAction(actClose_);
  file->addAction(actReload_);
  file->addSeparator();
  file->addAction(actSave_);
  file->addAction(actExportPackets_);
  file->addAction(actExportText_);
  file->addSeparator();
  file->addAction(actExportJson_);
  file->addAction(actExportCsv_);
  file->addSeparator();
  file->addAction(actProperties_);
  file->addSeparator();
  file->addAction(actQuit_);

  auto* edit = menuBar()->addMenu(tr("&Edit"));
  auto* copy = edit->addMenu(tr("Copy"));
  copy->addAction(actCopySummary_);
  copy->addAction(actCopyValue_);
  copy->addAction(actCopyFilter_);
  edit->addSeparator();
  edit->addAction(actFind_);
  edit->addAction(actFindNext_);
  edit->addAction(actFindPrev_);
  edit->addSeparator();
  edit->addAction(actMark_);
  edit->addAction(actNextMark_);
  edit->addAction(actPrevMark_);
  edit->addAction(actUnmarkAll_);
  edit->addSeparator();
  edit->addAction(actPrefs_);

  auto* view = menuBar()->addMenu(tr("&View"));
  view->addAction(actShowPulse_);
  view->addAction(actShowDetails_);
  view->addAction(actShowBytes_);
  view->addAction(threatDock_->toggleViewAction());
  view->addAction(actQuickViews_);
  view->addAction(actExplainFields_);
  view->addSeparator();
  auto* time = view->addMenu(tr("Time Display &Format"));
  time->addActions(timeGroup_->actions());
  view->addAction(actResolve_);
  view->addSeparator();
  view->addAction(actColorize_);
  view->addAction(actAutoScroll_);
  view->addSeparator();
  view->addAction(actZoomIn_);
  view->addAction(actZoomOut_);
  view->addAction(actZoomReset_);
  view->addAction(actResize_);
  view->addSeparator();
  view->addAction(actExpandAll_);
  view->addAction(actCollapseAll_);
  view->addSeparator();
  view->addAction(actDark_);
  view->addAction(actFullScreen_);

  auto* go = menuBar()->addMenu(tr("&Go"));
  go->addAction(actGoto_);
  go->addAction(actPrev_);
  go->addAction(actNext_);
  go->addAction(actFirst_);
  go->addAction(actLast_);
  go->addSeparator();
  go->addAction(actPrevConv_);
  go->addAction(actNextConv_);
  go->addSeparator();
  go->addAction(actNextThreat_);
  go->addAction(actPrevThreat_);

  auto* capture = menuBar()->addMenu(tr("&Capture"));
  capture->addAction(actOptions_);
  capture->addAction(actStart_);
  capture->addAction(actStop_);
  capture->addAction(actRestart_);
  capture->addSeparator();
  capture->addAction(actRefreshIfaces_);
  capture->addAction(tr("Capture Permission Help…"), this, [this] { showPermissionHelp({}); });

  auto* analyze = menuBar()->addMenu(tr("&Analyze"));
  analyze->addAction(actApplyFilter_);
  analyze->addAction(actPrepareFilter_);
  analyze->addSeparator();
  auto* follow = analyze->addMenu(tr("&Follow"));
  follow->addAction(actFollowTcp_);
  follow->addAction(actFollowUdp_);
  analyze->addSeparator();
  analyze->addAction(actThreats_);
  analyze->addAction(actExpert_);
  analyze->addAction(actNextThreat_);

  auto* stats = menuBar()->addMenu(tr("&Statistics"));
  stats->addAction(actSummary_);
  stats->addSeparator();
  stats->addAction(actProperties_);
  stats->addAction(actHierarchy_);
  stats->addAction(actConversations_);
  stats->addAction(actEndpoints_);
  stats->addAction(actIoGraph_);

  auto* help = menuBar()->addMenu(tr("&Help"));
  help->addAction(actTour_);
  help->addAction(actPractice_);
  help->addAction(actGlossary_);
  help->addSeparator();
  help->addAction(actFilterRef_);
  help->addAction(actAbout_);
}

void MainWindow::buildToolbars() {
  auto* main = addToolBar(tr("Main Toolbar"));
  main->setObjectName("mainToolbar");
  main->setMovable(false);
  main->setIconSize(QSize(20, 20));
  main->addActions({actStart_, actStop_, actRestart_, actOptions_});
  main->addSeparator();
  main->addActions({actOpen_, actSave_, actClose_, actReload_});
  main->addSeparator();
  main->addActions({actFind_, actPrev_, actNext_, actGoto_, actFirst_, actLast_});
  main->addSeparator();
  main->addActions({actAutoScroll_, actColorize_});
  main->addSeparator();
  main->addActions({actZoomIn_, actZoomOut_, actZoomReset_, actResize_});
  main->addSeparator();
  main->addActions({actFollowTcp_, actIoGraph_});
  auto* spacer = new QWidget;
  spacer->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
  main->addWidget(spacer);
  auto* summaryButton = new QToolButton;
  summaryButton->setDefaultAction(actSummary_);
  summaryButton->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
  main->addWidget(summaryButton);
  threatButton_ = new QToolButton;
  threatButton_->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
  threatButton_->setIcon(ui::icon("threat"));
  threatButton_->setText(tr("No threats"));
  threatButton_->setToolTip(tr("Show threat findings (Ctrl+Shift+E)"));
  connect(threatButton_, &QToolButton::clicked, actThreats_, &QAction::trigger);
  main->addWidget(threatButton_);

  addToolBarBreak();
  auto* filterBar = addToolBar(tr("Display Filter Toolbar"));
  filterBar->setObjectName("filterToolbar");
  filterBar->setMovable(false);
  filterBar->addWidget(filterEdit_->bookmarkButton());
  filterBar->addWidget(filterEdit_);
  auto* apply = filterBar->addAction(ui::icon("apply"), tr("Apply display filter"));
  iconNames_.insert(apply, "apply");
  connect(apply, &QAction::triggered, this, [this] { if (filterEdit_->isValidFilter()) applyDisplayFilter(filterEdit_->text().trimmed()); });
  auto* clear = filterBar->addAction(ui::icon("clear"), tr("Clear display filter"));
  iconNames_.insert(clear, "clear");
  connect(clear, &QAction::triggered, this, [this] {
    filterEdit_->clear();
    applyDisplayFilter({});
  });
}

void MainWindow::buildCentral() {
  stack_ = new QStackedWidget;
  welcome_ = new WelcomePage;
  connect(welcome_, &WelcomePage::startCaptureRequested, this, [this](const QString& iface, const QString& filter) {
    CaptureWorker::Source s;
    s.interfaceName = iface;
    s.captureFilter = filter;
    startCapture(s);
  });
  connect(welcome_, &WelcomePage::openFileRequested, this, &MainWindow::openFile);
  connect(welcome_, &WelcomePage::openDialogRequested, this, &MainWindow::openFileDialog);
  connect(welcome_, &WelcomePage::captureOptionsRequested, this, &MainWindow::openCaptureOptions);
  connect(welcome_, &WelcomePage::permissionHelpRequested, this, [this] { showPermissionHelp({}); });
  connect(welcome_, &WelcomePage::tourRequested, this, [this] { startTour(); });
  connect(welcome_, &WelcomePage::glossaryRequested, this, [this] { openGlossary(); });
  auto* welcomeScroll = new QScrollArea;
  welcomeScroll_ = welcomeScroll;
  welcomeScroll->setWidget(welcome_);
  welcomeScroll->setWidgetResizable(true);
  welcomeScroll->setFrameShape(QFrame::NoFrame);
  stack_->addWidget(welcomeScroll_);

  filterEdit_ = new DisplayFilterEdit;
  connect(filterEdit_, &DisplayFilterEdit::applyRequested, this, &MainWindow::applyDisplayFilter);
  connect(filterEdit_, &DisplayFilterEdit::validityChanged, this, [this](bool valid, const QString& error) {
    if (!error.isEmpty() && !filterEdit_->text().trimmed().isEmpty()) statusBar()->showMessage(error, valid ? 10000 : 6000);
    else statusBar()->clearMessage();
  });

  captureView_ = new QWidget;
  auto* cv = new QVBoxLayout(captureView_);
  cv->setContentsMargins(0, 0, 0, 0);
  cv->setSpacing(0);

  findBar_ = new QWidget;
  auto* fb = new QHBoxLayout(findBar_);
  fb->setContentsMargins(8, 4, 8, 4);
  findMode_ = new QComboBox;
  findMode_->addItems({tr("Display filter"), tr("String in packet list"), tr("String in packet bytes"), tr("Hex value")});
  findText_ = new QLineEdit;
  findText_->setPlaceholderText(tr("What to find"));
  auto* findNext = new QPushButton(tr("Find"));
  auto* findClose = new QPushButton(tr("Cancel"));
  fb->addWidget(new QLabel(tr("Find by")));
  fb->addWidget(findMode_);
  fb->addWidget(findText_, 1);
  fb->addWidget(findNext);
  fb->addWidget(findClose);
  findBar_->hide();
  connect(findText_, &QLineEdit::returnPressed, this, [this] { findPacket(false); });
  connect(findNext, &QPushButton::clicked, this, [this] { findPacket(false); });
  connect(findClose, &QPushButton::clicked, findBar_, &QWidget::hide);
  cv->addWidget(findBar_);

  buildQuickViews();
  cv->addWidget(quickBar_);

  pulse_ = new PulseWidget;
  connect(pulse_, &PulseWidget::timeClicked, this, &MainWindow::jumpToTime);
  connect(pulse_, &PulseWidget::frameClicked, this, &MainWindow::goToFrame);
  cv->addWidget(pulse_);

  splitter_ = new QSplitter(Qt::Vertical);
  splitter_->setChildrenCollapsible(false);
  packetView_ = new QTableView;
  packetView_->setModel(model_);
  packetView_->setSelectionBehavior(QAbstractItemView::SelectRows);
  packetView_->setSelectionMode(QAbstractItemView::SingleSelection);
  packetView_->setShowGrid(false);
  packetView_->setWordWrap(false);
  packetView_->verticalHeader()->hide();
  packetView_->horizontalHeader()->setStretchLastSection(true);
  packetView_->horizontalHeader()->setHighlightSections(false);
  packetView_->horizontalHeader()->setSectionsMovable(true);
  packetView_->setSortingEnabled(true);
  packetView_->sortByColumn(0, Qt::AscendingOrder);
  packetView_->setContextMenuPolicy(Qt::CustomContextMenu);
  packetView_->setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);
  const int widths[] = {64, 96, 150, 150, 76, 62};
  for (int i = 0; i < 6; ++i) packetView_->setColumnWidth(i, widths[i]);
  connect(packetView_, &QTableView::customContextMenuRequested, this, &MainWindow::packetContextMenu);
  connect(packetView_->selectionModel(), &QItemSelectionModel::currentRowChanged, this, [this](const QModelIndex& current) {
    if (!current.isValid()) { clearDetails(); return; }
    showFrame(model_->frameAt(current.row()));
  });
  connect(packetView_, &QTableView::doubleClicked, this, [this] {
    if (hasCurrentFrame() && session_->entry(currentFrame()).tcp.stream != UINT32_MAX) followStream(true);
  });
  connect(model_, &PacketModel::filterProgress, this, [this](int pct) {
    progress_->setVisible(true);
    progress_->setValue(pct);
  });
  connect(model_, &PacketModel::filterFinished, this, [this](qint64 ms) {
    filterMs_ = ms;
    progress_->setVisible(false);
    if (shownFrame_ != SIZE_MAX) {
      const int row = model_->rowOfFrame(shownFrame_);
      if (row >= 0) {
        selectRow(row);
      } else {
        clearDetails();
      }
    }
    updateStatus();
  });
  emptyList_ = new QLabel(packetView_->viewport());
  emptyList_->setProperty("role", "muted");
  emptyList_->setAlignment(Qt::AlignCenter);
  emptyList_->setWordWrap(true);
  emptyList_->hide();
  splitter_->addWidget(packetView_);

  auto* detailsBox = new QWidget;
  auto* db = new QVBoxLayout(detailsBox);
  db->setContentsMargins(0, 0, 0, 0);
  db->setSpacing(0);
  insight_ = new QFrame;
  insight_->setProperty("role", "insight");
  auto* il = new QHBoxLayout(insight_);
  il->setContentsMargins(10, 6, 10, 6);
  insightText_ = new QLabel;
  insightText_->setWordWrap(true);
  insightText_->setTextInteractionFlags(Qt::TextSelectableByMouse);
  il->addWidget(insightText_, 1);
  insight_->hide();
  db->addWidget(insight_);
  tree_ = new QTreeWidget;
  tree_->setHeaderHidden(true);
  tree_->setColumnCount(1);
  tree_->setUniformRowHeights(true);
  tree_->setContextMenuPolicy(Qt::CustomContextMenu);
  tree_->setExpandsOnDoubleClick(true);
  connect(tree_, &QTreeWidget::itemSelectionChanged, this, &MainWindow::onTreeSelection);
  connect(tree_, &QTreeWidget::customContextMenuRequested, this, &MainWindow::treeContextMenu);
  connect(tree_, &QTreeWidget::itemExpanded, this, [this](QTreeWidgetItem* item) { expanded_.insert(item->data(0, kKeyRole).toString()); });
  connect(tree_, &QTreeWidget::itemCollapsed, this, [this](QTreeWidgetItem* item) { expanded_.remove(item->data(0, kKeyRole).toString()); });
  db->addWidget(tree_, 1);
  fieldHelp_ = new QLabel;
  fieldHelp_->setProperty("role", "fieldHelp");
  fieldHelp_->setWordWrap(true);
  fieldHelp_->setTextFormat(Qt::RichText);
  fieldHelp_->setContentsMargins(10, 6, 10, 6);
  fieldHelp_->hide();
  db->addWidget(fieldHelp_);
  splitter_->addWidget(detailsBox);
  hex_ = new HexView;
  connect(hex_, &HexView::byteClicked, this, &MainWindow::onHexClicked);
  splitter_->addWidget(hex_);
  splitter_->setStretchFactor(0, 5);
  splitter_->setStretchFactor(1, 4);
  splitter_->setStretchFactor(2, 2);
  splitter_->setSizes({420, 300, 160});
  cv->addWidget(splitter_, 1);
  stack_->addWidget(captureView_);
  setCentralWidget(stack_);

  threats_ = new ThreatPanel;
  connect(threats_, &ThreatPanel::goToFrame, this, &MainWindow::goToFrame);
  connect(threats_, &ThreatPanel::applyFilter, this, [this](const QString& f) {
    filterEdit_->setText(f);
    applyDisplayFilter(f);
  });
  connect(threats_, &ThreatPanel::countsChanged, this, [this](int high, int medium, int low) {
    const int total = high + medium + low;
    threatButton_->setText(total == 0 ? tr("No threats") : total == 1 ? tr("1 threat finding") : tr("%1 threat findings").arg(total));
    QPalette pal = threatButton_->palette();
    pal.setColor(QPalette::ButtonText, high ? ui::colors().danger : medium ? ui::colors().warn : ui::colors().text);
    threatButton_->setPalette(pal);
  });
  overview_ = new OverviewPanel;
  threats_->addLeadingTab(overview_, ui::icon("expert"), tr("Summary"));
  connect(overview_, &OverviewPanel::goToFrame, this, &MainWindow::goToFrame);
  connect(overview_, &OverviewPanel::applyFilter, this, [this](const QString& f) {
    filterEdit_->setText(f);
    applyDisplayFilter(f);
  });
  connect(overview_, &OverviewPanel::openTool, this, [this](const QString& tool) {
    if (tool == "endpoints") openEndpoints();
    else if (tool == "conversations") openConversations();
    else if (tool == "iograph") openIoGraph();
    else if (tool == "threats") actThreats_->trigger();
    else if (tool == "expert") actExpert_->trigger();
    else if (tool == "glossary") openGlossary();
    else if (tool == "tour") startTour();
  });
  threatDock_ = new QDockWidget(tr("Summary and threats"), this);
  threatDock_->setObjectName("threatDock");
  threatDock_->setWidget(threats_);
  threatDock_->setFeatures(QDockWidget::DockWidgetClosable | QDockWidget::DockWidgetMovable | QDockWidget::DockWidgetFloatable);
  addDockWidget(Qt::RightDockWidgetArea, threatDock_);
  resizeDocks({threatDock_}, {380}, Qt::Horizontal);
  threatDock_->hide();
}

void MainWindow::buildStatusBar() {
  expertButton_ = new QToolButton;
  expertButton_->setAutoRaise(true);
  expertButton_->setIcon(severityDot(netsentry::Severity::none));
  expertButton_->setToolTip(tr("Expert information"));
  connect(expertButton_, &QToolButton::clicked, actExpert_, &QAction::trigger);
  statusBar()->addWidget(expertButton_);
  sourceStatus_ = new QLabel(tr("Ready to load or capture"));
  statusBar()->addWidget(sourceStatus_);
  fieldStatus_ = new QLabel;
  statusBar()->addWidget(fieldStatus_, 1);
  progress_ = new QProgressBar;
  progress_->setFixedWidth(160);
  progress_->setRange(0, 100);
  progress_->hide();
  statusBar()->addPermanentWidget(progress_);
  countsStatus_ = new QLabel;
  statusBar()->addPermanentWidget(countsStatus_);
}

// ---------------------------------------------------------------------------
// Capture lifecycle
// ---------------------------------------------------------------------------
void MainWindow::startup(const StartupOptions& options) {
  pending_ = options;
  startupApplied_ = false;
  if (!options.displayFilter.isEmpty()) filterEdit_->setText(options.displayFilter);
  if (!options.captureFilter.isEmpty()) welcome_->setCaptureFilter(options.captureFilter);
  if (!options.file.isEmpty()) {
    openFile(options.file);
  } else if (!options.interfaceName.isEmpty() && options.startCapture) {
    CaptureWorker::Source s;
    s.interfaceName = options.interfaceName;
    s.captureFilter = options.captureFilter;
    startCapture(s);
  } else if (!options.screenshot.isEmpty()) {
    QTimer::singleShot(600, this, &MainWindow::takeScreenshot);
  }
}

void MainWindow::openFileDialog() {
  QSettings s;
  const auto dir = s.value("lastDir", QDir::homePath()).toString();
  const auto path = QFileDialog::getOpenFileName(this, tr("Open capture file"), dir, tr("Capture files (*.pcap *.pcapng *.cap *.dmp);;All files (*)"));
  if (!path.isEmpty()) openFile(path);
}

void MainWindow::openFile(const QString& path) {
  if (!confirmDiscard()) return;
  QFileInfo info(path);
  if (!info.exists()) {
    QMessageBox::warning(this, tr("File not found"), tr("%1 does not exist.").arg(path));
    return;
  }
  QSettings().setValue("lastDir", info.absolutePath());
  CaptureWorker::Source s;
  s.file = info.absoluteFilePath();
  beginSession(s);
  addRecentFile(s.file);
}

void MainWindow::startCapture(const CaptureWorker::Source& source) {
  if (!netsentry::live_capture_available()) {
    QMessageBox::information(this, tr("Live capture unavailable"), tr("This build of NetSentry was compiled without libpcap. Install libpcap-dev and rebuild to capture live traffic."));
    return;
  }
  if (!confirmDiscard()) return;
  beginSession(source);
}

void MainWindow::beginSession(const CaptureWorker::Source& source) {
  if (worker_) {
    worker_->requestStop();
    worker_->wait();
    worker_->deleteLater();
  }
  session_ = std::make_shared<netsentry::CaptureSession>(sessionOptions(this));
  lastSource_ = source;
  sourceLabel_ = source.live() ? source.interfaceName : source.file;
  captureFormat_.clear();
  unsaved_ = false;
  shownFrame_ = SIZE_MAX;
  lastDrops_ = 0;
  filterMs_ = -1;
  model_->setSession(session_);
  pulse_->setSession(session_);
  threats_->setSession(session_);
  overview_->setSession(session_, source.live() ? source.interfaceName : QFileInfo(source.file).fileName());
  clearDetails();
  stack_->setCurrentWidget(captureView_);
  const auto filterText = filterEdit_->text().trimmed();
  if (filterEdit_->isValidFilter() && !filterText.isEmpty()) model_->applyFilter(netsentry::DisplayFilter::compile(filterText.toStdString()));
  else model_->applyFilter(netsentry::DisplayFilter{});
  worker_ = new CaptureWorker(session_, source, this);
  connect(worker_, &QThread::finished, this, &MainWindow::onWorkerFinished);
  connect(worker_, &CaptureWorker::failed, this, &MainWindow::onWorkerFailed);
  connect(worker_, &CaptureWorker::message, this, [this](const QString& m) { statusBar()->showMessage(m, 4000); });
  capturing_ = true;
  worker_->start();
  if (source.live()) {
    setWindowTitle(tr("Capturing from %1 — NetSentry").arg(source.interfaceName));
    progress_->hide();
  } else {
    setWindowTitle(tr("%1 — NetSentry").arg(QFileInfo(source.file).fileName()));
    progress_->setValue(0);
    progress_->show();
  }
  updateActions();
  updateStatus();
}

void MainWindow::stopCapture() {
  if (worker_) worker_->requestStop();
}

void MainWindow::onWorkerFailed(const QString& message, bool permission) {
  if (permission) {
    showPermissionHelp(message);
  } else if (session_ && session_->size() > 0) {
    statusBar()->showMessage(message, 15000);
    QMessageBox::warning(this, tr("Capture problem"), message);
  } else {
    QMessageBox::warning(this, tr("Could not read packets"), message);
  }
}

void MainWindow::onWorkerFinished() {
  capturing_ = false;
  if (worker_) captureFormat_ = worker_->format();
  if (worker_) lastDrops_ = worker_->captureDrops();
  progress_->hide();
  onTick();
  if (session_ && session_->size() == 0) {
    if (lastSource_.live()) statusBar()->showMessage(tr("Capture stopped. No packets were captured."), 8000);
    else {
      closeCapture();
      return;
    }
  }
  if (lastSource_.live()) {
    unsaved_ = session_ && session_->size() > 0;
    setWindowTitle(tr("%1 (stopped) — NetSentry").arg(lastSource_.interfaceName));
  }
  if (threats_->isVisible()) threats_->refreshExpert();
  overview_->refresh();
  // Open the summary automatically when there is room for it beside the packet list.
  QSettings settings;
  const bool screenshotRun = !pending_.screenshot.isEmpty();
  if (session_ && session_->size() > 0 && !threatDock_->isVisible() && width() >= 1180 && settings.value("ui/autoSummary", true).toBool() && !screenshotRun) {
    threatDock_->show();
    threats_->showTab(overview_);
  }
  // First visit: offer the guided tour once the first capture is on screen.
  if (session_ && session_->size() > 0 && !screenshotRun && (tourPending_ || !settings.value("ui/tourSeen", false).toBool())) {
    tourPending_ = false;
    QTimer::singleShot(400, this, &MainWindow::startTour);
  }
  updateActions();
  updateStatus();
  if (!startupApplied_) {
    startupApplied_ = true;
    if (pending_.selectFrame > 0) QTimer::singleShot(200, this, [this] { goToFrame(static_cast<std::uint64_t>(pending_.selectFrame)); });
    if (!pending_.screenshot.isEmpty()) QTimer::singleShot(900, this, &MainWindow::takeScreenshot);
  }
}

bool MainWindow::confirmDiscard() {
  if (capturing_ && worker_ && lastSource_.live()) {
    worker_->requestStop();
    worker_->wait();
    onWorkerFinished();
  }
  if (!unsaved_ || !session_ || session_->size() == 0) return true;
  const auto choice = QMessageBox::question(this, tr("Unsaved packets"),
                                            tr("You captured %1 packets that are not saved yet. Save them before continuing?").arg(ui::formatCount(session_->size())),
                                            QMessageBox::Save | QMessageBox::Discard | QMessageBox::Cancel, QMessageBox::Save);
  if (choice == QMessageBox::Cancel) return false;
  if (choice == QMessageBox::Save) {
    savePackets(0);
    return !unsaved_;
  }
  unsaved_ = false;
  return true;
}

void MainWindow::closeCapture() {
  if (worker_) {
    worker_->requestStop();
    worker_->wait();
  }
  capturing_ = false;
  unsaved_ = false;
  session_.reset();
  model_->setSession(nullptr);
  pulse_->setSession(nullptr);
  threats_->setSession(nullptr);
  overview_->setSession(nullptr, {});
  clearDetails();
  stack_->setCurrentWidget(welcomeScroll_);
  threatDock_->hide();
  welcome_->reloadRecent();
  setWindowTitle(tr("NetSentry"));
  updateActions();
  updateStatus();
}

void MainWindow::onTick() {
  if (!session_) return;
  ++tick_;
  const auto before = model_->displayedCount();
  model_->refresh();
  if (worker_ && !lastSource_.live()) {
    const int pct = worker_->progress();
    if (pct >= 0 && pct < 100) progress_->setValue(pct);
  }
  if (lastSource_.live() && capturing_ && actAutoScroll_->isChecked() && model_->displayedCount() != before) packetView_->scrollToBottom();
  if (capturing_ && lastSource_.live() && tick_ % 40 == 0 && overview_->isVisible()) overview_->refresh();
  if (tick_ % 3 == 0 || !capturing_) {
    pulse_->refresh();
    threats_->refresh();
    if (worker_) lastDrops_ = worker_->captureDrops();
    updateStatus();
    if (capturing_ && lastSource_.live()) unsaved_ = session_->size() > 0;
  }
}

// ---------------------------------------------------------------------------
// Status and actions
// ---------------------------------------------------------------------------
void MainWindow::updateActions() {
  const bool have = session_ != nullptr;
  actSummary_->setEnabled(have);
  const bool live = lastSource_.live() && !lastSource_.interfaceName.isEmpty();
  actStart_->setVisible(!capturing_ || !live);
  actStart_->setEnabled(!capturing_ && netsentry::live_capture_available());
  actStop_->setVisible(capturing_ && live);
  actStop_->setEnabled(capturing_);
  actRestart_->setEnabled(have && live);
  for (auto* a : {actSave_, actClose_, actExportPackets_, actExportText_, actExportJson_, actExportCsv_, actProperties_, actGoto_, actFirst_, actLast_, actPrev_, actNext_,
                  actConversations_, actEndpoints_, actHierarchy_, actIoGraph_, actFind_, actFollowTcp_, actFollowUdp_, actMark_})
    a->setEnabled(have);
  actSave_->setEnabled(have && !capturing_);
  actExportPackets_->setEnabled(have && !capturing_);
  actReload_->setEnabled(have && !lastSource_.live() && !capturing_);
  threatButton_->setEnabled(have);
}

void MainWindow::updateStatus() {
  if (!session_) {
    sourceStatus_->setText(tr("Ready to load or capture"));
    countsStatus_->clear();
    expertButton_->setIcon(severityDot(netsentry::Severity::none));
    return;
  }
  const auto t = session_->totals();
  QString src = lastSource_.live() ? tr("%1: %2").arg(capturing_ ? tr("Capturing on") : tr("Captured on"), lastSource_.interfaceName)
                                   : QFileInfo(lastSource_.file).fileName();
  if (!lastSource_.live() && capturing_) src = tr("Loading %1…").arg(src);
  sourceStatus_->setText(src);
  const auto shown = model_->displayedCount();
  QString counts = tr("Packets: %1").arg(ui::formatCount(t.packets));
  if (!model_->filter().empty() || model_->filtering()) {
    counts += model_->filtering() ? tr(" · Filtering…") : tr(" · Displayed: %1 (%2%)").arg(ui::formatCount(shown)).arg(t.packets ? 100.0 * static_cast<double>(shown) / static_cast<double>(t.packets) : 0.0, 0, 'f', 1);
    if (filterMs_ >= 0 && !model_->filtering()) counts += tr(" · %1 ms").arg(filterMs_);
  }
  if (lastSource_.live()) counts += tr(" · Dropped: %1").arg(ui::formatCount(lastDrops_));
  if (t.tcp_problems) counts += tr(" · TCP problems: %1").arg(ui::formatCount(t.tcp_problems));
  countsStatus_->setText(counts);
  // Explain an empty list instead of leaving a blank pane.
  QString empty;
  if (shown == 0 && !model_->filtering()) {
    if (t.packets > 0) empty = tr("No packets match this display filter.\nClear the filter (Esc in the filter bar) to see all %1 packets.").arg(ui::formatCount(t.packets));
    else if (capturing_ && lastSource_.live()) empty = tr("Waiting for packets on %1…").arg(lastSource_.interfaceName);
  }
  emptyList_->setText(empty);
  emptyList_->setVisible(!empty.isEmpty());
  if (!empty.isEmpty()) emptyList_->setGeometry(packetView_->viewport()->rect().adjusted(20, 20, -20, -20));
  netsentry::Severity worst = netsentry::Severity::none;
  for (int s = 4; s >= 1; --s) if (t.expert[static_cast<std::size_t>(s)]) { worst = static_cast<netsentry::Severity>(s); break; }
  expertButton_->setIcon(severityDot(worst));
  expertButton_->setToolTip(tr("Expert information: %1 errors, %2 warnings, %3 notes").arg(t.expert[4]).arg(t.expert[3]).arg(t.expert[2]));
}

// ---------------------------------------------------------------------------
// Packet details
// ---------------------------------------------------------------------------
std::size_t MainWindow::currentFrame() const {
  const auto idx = packetView_->currentIndex();
  return idx.isValid() ? model_->frameAt(idx.row()) : SIZE_MAX;
}
bool MainWindow::hasCurrentFrame() const { return session_ && packetView_->currentIndex().isValid(); }

void MainWindow::selectRow(int row) {
  if (row < 0 || row >= static_cast<int>(model_->displayedCount())) return;
  const auto idx = model_->index(row, 0);
  packetView_->setCurrentIndex(idx);
  packetView_->scrollTo(idx, QAbstractItemView::PositionAtCenter);
}

void MainWindow::goToFrame(std::uint64_t frameNumber) {
  if (!session_ || frameNumber == 0 || frameNumber > session_->size()) return;
  stack_->setCurrentWidget(captureView_);
  const int row = model_->rowOfFrame(frameNumber - 1);
  if (row >= 0) {
    selectRow(row);
    packetView_->setFocus();
  } else {
    statusBar()->showMessage(tr("Packet %1 is hidden by the display filter. Clear the filter to see it.").arg(frameNumber), 6000);
  }
}

void MainWindow::jumpToTime(double seconds) {
  if (!session_ || session_->size() == 0) return;
  const auto first = session_->entry(0).timestamp_us;
  const auto target = first + static_cast<std::uint64_t>(seconds * 1e6);
  std::size_t lo = 0, hi = session_->size();
  while (lo < hi) {
    const auto mid = (lo + hi) / 2;
    if (session_->entry(mid).timestamp_us < target) lo = mid + 1;
    else hi = mid;
  }
  selectRow(model_->nearestRowOfFrame(std::min(lo, session_->size() - 1)));
}

void MainWindow::clearDetails() {
  shownFrame_ = SIZE_MAX;
  tree_->clear();
  hex_->clear();
  insight_->hide();
  fieldStatus_->clear();
  fieldHelp_->hide();
}

QString MainWindow::nodeKey(const QString& parentKey, const QString& label) const {
  QString head = label.section(':', 0, 0);
  if (head.size() > 48) head = head.left(48);
  // Strip per-packet numbers from the head so expansion state carries over.
  head.remove(QRegularExpression(QStringLiteral("\\d+")));
  return parentKey + "/" + head;
}

void MainWindow::fillTree(QTreeWidgetItem* parent, const netsentry::ProtoNode& node, const QString& parentKey) {
  auto* item = parent ? new QTreeWidgetItem(parent) : new QTreeWidgetItem(tree_);
  item->setText(0, QString::fromStdString(node.label));
  item->setData(0, kOffsetRole, node.length ? static_cast<int>(node.offset) : -1);
  item->setData(0, kLengthRole, static_cast<int>(node.length));
  item->setData(0, kFilterRole, QString::fromStdString(node.filter));
  const auto key = nodeKey(parentKey, item->text(0));
  item->setData(0, kKeyRole, key);
  if (node.expert != netsentry::Severity::none) {
    item->setIcon(0, severityDot(node.expert));
    if (node.label.rfind("[Expert Info", 0) == 0 || node.label.rfind("NetSentry Threat", 0) == 0) item->setForeground(0, ui::severityColor(node.expert));
  }
  if (!node.filter.empty()) {
    const auto filter = QString::fromStdString(node.filter);
    const auto explanation = help::field(help::fieldOfFilter(filter));
    item->setToolTip(0, explanation.isEmpty() ? filter : QStringLiteral("<p>%1</p><p><i>%2</i></p>").arg(explanation.toHtmlEscaped(), filter.toHtmlEscaped()));
  }
  for (const auto& child : node.children) fillTree(item, child, key);
  // Open remembered nodes, the threat node, and any branch leading to a warning or error.
  if (!node.children.empty() && (expanded_.contains(key) || node.expert >= netsentry::Severity::warn || node.label.rfind("NetSentry Threat", 0) == 0)) item->setExpanded(true);
}

void MainWindow::showFrame(std::size_t frame) {
  if (!session_ || frame >= session_->size()) return;
  shownFrame_ = frame;
  const auto d = session_->dissect(frame, true);
  const auto& e = session_->entry(frame);
  tree_->setUpdatesEnabled(false);
  QSignalBlocker block(tree_);
  tree_->clear();
  for (const auto& node : d.tree) fillTree(nullptr, node, QString());
  tree_->setUpdatesEnabled(true);
  hex_->setBytes(QByteArray(reinterpret_cast<const char*>(e.data), static_cast<int>(e.captured)));
  insightText_->setText(QString::fromStdString(d.insight));
  const char* sev = d.max_expert >= netsentry::Severity::error || e.alert != netsentry::Severity::none ? "error" : d.max_expert >= netsentry::Severity::warn ? "warn" : "";
  insight_->setProperty("severity", sev);
  insight_->style()->unpolish(insight_);
  insight_->style()->polish(insight_);
  insight_->show();
  const auto first = session_->entry(0).timestamp_us;
  pulse_->setCursorTime(static_cast<double>(static_cast<std::int64_t>(e.timestamp_us - first)) / 1e6);
  fieldStatus_->clear();
  updateFieldHelp(nullptr);
}

void MainWindow::onTreeSelection() {
  auto* item = tree_->currentItem();
  if (!item) return;
  const int off = item->data(0, kOffsetRole).toInt();
  const int len = item->data(0, kLengthRole).toInt();
  hex_->setHighlight(off, len);
  // Highlight the enclosing protocol layer faintly.
  auto* top = item;
  while (top->parent()) top = top->parent();
  if (top != item) hex_->setSecondaryHighlight(top->data(0, kOffsetRole).toInt(), top->data(0, kLengthRole).toInt());
  else hex_->setSecondaryHighlight(-1, 0);
  const auto filter = item->data(0, kFilterRole).toString();
  fieldStatus_->setText(filter.isEmpty() ? QString() : filter + (len == 1 ? tr("  (1 byte)") : len > 1 ? tr("  (%1 bytes)").arg(len) : QString()));
  updateFieldHelp(item);
}

void MainWindow::onHexClicked(int offset) {
  QTreeWidgetItem* best = nullptr;
  int bestLen = INT32_MAX;
  std::function<void(QTreeWidgetItem*)> visit = [&](QTreeWidgetItem* item) {
    const int off = item->data(0, kOffsetRole).toInt();
    const int len = item->data(0, kLengthRole).toInt();
    if (off >= 0 && len > 0 && offset >= off && offset < off + len && len <= bestLen) {
      best = item;
      bestLen = len;
    }
    for (int i = 0; i < item->childCount(); ++i) visit(item->child(i));
  };
  for (int i = 0; i < tree_->topLevelItemCount(); ++i) visit(tree_->topLevelItem(i));
  if (!best) return;
  for (auto* p = best->parent(); p; p = p->parent()) p->setExpanded(true);
  tree_->setCurrentItem(best);
  tree_->scrollToItem(best);
}

QString MainWindow::selectedFieldFilter() const {
  auto* item = tree_->currentItem();
  return item ? item->data(0, kFilterRole).toString() : QString();
}

void MainWindow::applySelectedAsFilter(const QString& op, bool prepareOnly) {
  QString f = selectedFieldFilter();
  if (f.isEmpty()) {
    statusBar()->showMessage(tr("Select a field in the packet details that has a filter (shown in its tooltip)."), 5000);
    return;
  }
  const QString current = filterEdit_->text().trimmed();
  QString result;
  if (op.isEmpty() || current.isEmpty()) result = op == "!" ? "!(" + f + ")" : f;
  else if (op == "&&") result = QStringLiteral("(%1) && (%2)").arg(current, f);
  else if (op == "||") result = QStringLiteral("(%1) || (%2)").arg(current, f);
  else if (op == "&& !") result = QStringLiteral("(%1) && !(%2)").arg(current, f);
  else if (op == "|| !") result = QStringLiteral("(%1) || !(%2)").arg(current, f);
  else if (op == "!") result = "!(" + f + ")";
  filterEdit_->setText(result);
  if (!prepareOnly) applyDisplayFilter(result);
  else filterEdit_->setFocus();
}

void MainWindow::applyDisplayFilter(const QString& text) {
  std::string error;
  const auto f = netsentry::DisplayFilter::compile(text.toStdString(), &error);
  if (!f.valid()) {
    statusBar()->showMessage(QString::fromStdString(error), 8000);
    return;
  }
  if (filterEdit_->text().trimmed() != text) filterEdit_->setText(text);
  filterEdit_->rememberApplied(text);
  if (!session_) return;
  model_->applyFilter(f);
  updateStatus();
}

// ---------------------------------------------------------------------------
// Context menus
// ---------------------------------------------------------------------------
void MainWindow::packetContextMenu(const QPoint& pos) {
  const auto idx = packetView_->indexAt(pos);
  if (!idx.isValid() || !session_) return;
  packetView_->setCurrentIndex(idx);
  const auto& e = session_->entry(model_->frameAt(idx.row()));
  QMenu menu;
  menu.addAction(actMark_);
  menu.addSeparator();
  auto* filterMenu = menu.addMenu(ui::icon("apply"), tr("Apply as Filter"));
  auto addFilter = [&](QMenu* m, const QString& label, const QString& filter) {
    m->addAction(label + ":  " + filter, this, [this, filter] { applyDisplayFilter(filter); });
  };
  const auto src = QString::fromStdString(e.net_src.empty() ? e.src : e.net_src);
  const auto dst = QString::fromStdString(e.net_dst.empty() ? e.dst : e.net_dst);
  if (!e.net_src.empty()) {
    addFilter(filterMenu, tr("Source"), addressFilter(src));
    addFilter(filterMenu, tr("Destination"), addressFilter(dst));
    const QString ipf = src.contains(':') ? "ipv6.addr" : "ip.addr";
    addFilter(filterMenu, tr("Conversation"), QStringLiteral("%1 == %2 && %1 == %3").arg(ipf, src, dst));
  }
  if (e.tcp.stream != UINT32_MAX) addFilter(filterMenu, tr("TCP stream"), QStringLiteral("tcp.stream == %1").arg(e.tcp.stream));
  if (e.udp_stream != UINT32_MAX) addFilter(filterMenu, tr("UDP stream"), QStringLiteral("udp.stream == %1").arg(e.udp_stream));
  addFilter(filterMenu, tr("Protocol"), QString::fromStdString(e.protocol).toLower().replace("tlsv1.3", "tls").replace("tlsv1.2", "tls").replace("tlsv1", "tls").replace("sshv2", "ssh"));
  if (e.alert != netsentry::Severity::none) addFilter(filterMenu, tr("Threat findings"), QStringLiteral("netsentry.alert"));
  auto* follow = menu.addMenu(ui::icon("follow"), tr("Follow"));
  follow->addAction(actFollowTcp_);
  follow->addAction(actFollowUdp_);
  actFollowTcp_->setEnabled(e.tcp.stream != UINT32_MAX);
  actFollowUdp_->setEnabled(e.udp_stream != UINT32_MAX);
  menu.addSeparator();
  menu.addAction(actCopySummary_);
  menu.exec(packetView_->viewport()->mapToGlobal(pos));
  actFollowTcp_->setEnabled(true);
  actFollowUdp_->setEnabled(true);
}

void MainWindow::treeContextMenu(const QPoint& pos) {
  auto* item = tree_->itemAt(pos);
  if (!item) return;
  tree_->setCurrentItem(item);
  const bool hasFilter = !selectedFieldFilter().isEmpty();
  QMenu menu;
  auto* apply = menu.addMenu(ui::icon("apply"), tr("Apply as Filter"));
  auto* prepare = menu.addMenu(tr("Prepare as Filter"));
  const QList<QPair<QString, QString>> ops = {{tr("Selected"), ""}, {tr("Not Selected"), "!"}, {tr("…and Selected"), "&&"}, {tr("…or Selected"), "||"}, {tr("…and not Selected"), "&& !"}, {tr("…or not Selected"), "|| !"}};
  for (const auto& [label, op] : ops) {
    apply->addAction(label, this, [this, op] { applySelectedAsFilter(op, false); });
    prepare->addAction(label, this, [this, op] { applySelectedAsFilter(op, true); });
  }
  apply->setEnabled(hasFilter);
  prepare->setEnabled(hasFilter);
  menu.addSeparator();
  menu.addAction(actCopyValue_);
  menu.addAction(actCopyFilter_);
  menu.addSeparator();
  menu.addAction(tr("Expand Subtrees"), this, [item] {
    std::function<void(QTreeWidgetItem*)> expand = [&](QTreeWidgetItem* i) { i->setExpanded(true); for (int k = 0; k < i->childCount(); ++k) expand(i->child(k)); };
    expand(item);
  });
  menu.addAction(tr("Collapse Subtrees"), this, [item] {
    std::function<void(QTreeWidgetItem*)> collapse = [&](QTreeWidgetItem* i) { for (int k = 0; k < i->childCount(); ++k) collapse(i->child(k)); i->setExpanded(false); };
    collapse(item);
  });
  menu.addAction(actExpandAll_);
  menu.addAction(actCollapseAll_);
  menu.exec(tree_->viewport()->mapToGlobal(pos));
}

// ---------------------------------------------------------------------------
// Navigation and search
// ---------------------------------------------------------------------------
void MainWindow::navigate(int delta) {
  const auto idx = packetView_->currentIndex();
  selectRow(idx.isValid() ? idx.row() + delta : 0);
}

void MainWindow::navigateConversation(int delta) {
  if (!hasCurrentFrame()) return;
  const auto& cur = session_->entry(currentFrame());
  const int count = static_cast<int>(model_->displayedCount());
  for (int r = packetView_->currentIndex().row() + delta; r >= 0 && r < count; r += delta) {
    const auto& e = session_->entry(model_->frameAt(r));
    const bool same = (cur.tcp.stream != UINT32_MAX && e.tcp.stream == cur.tcp.stream) || (cur.udp_stream != UINT32_MAX && e.udp_stream == cur.udp_stream) ||
                      (cur.tcp.stream == UINT32_MAX && cur.udp_stream == UINT32_MAX && ((e.src == cur.src && e.dst == cur.dst) || (e.src == cur.dst && e.dst == cur.src)));
    if (same) { selectRow(r); return; }
  }
  statusBar()->showMessage(tr("No more packets in this conversation."), 3000);
}

void MainWindow::navigateThreat(int delta) {
  if (!session_) return;
  const int count = static_cast<int>(model_->displayedCount());
  const int start = packetView_->currentIndex().isValid() ? packetView_->currentIndex().row() + delta : (delta > 0 ? 0 : count - 1);
  for (int r = start; r >= 0 && r < count; r += delta)
    if (session_->entry(model_->frameAt(r)).alert != netsentry::Severity::none) { selectRow(r); return; }
  statusBar()->showMessage(session_->alert_count() ? tr("No more threat findings in that direction.") : tr("No threat findings in this capture."), 3000);
}

void MainWindow::navigateMarked(int delta) {
  if (!session_) return;
  const int count = static_cast<int>(model_->displayedCount());
  for (int r = packetView_->currentIndex().row() + delta; r >= 0 && r < count; r += delta)
    if (session_->entry(model_->frameAt(r)).marked.load()) { selectRow(r); return; }
  statusBar()->showMessage(tr("No more marked packets."), 3000);
}

void MainWindow::toggleMark() {
  if (!hasCurrentFrame()) return;
  const auto f = currentFrame();
  session_->set_marked(f, !session_->entry(f).marked.load());
  const int row = packetView_->currentIndex().row();
  emit model_->dataChanged(model_->index(row, 0), model_->index(row, PacketModel::ColumnCount - 1));
  navigate(1);
}

void MainWindow::findPacket(bool backwards) {
  if (!session_) return;
  findBar_->setVisible(true);
  const auto needle = findText_->text();
  if (needle.isEmpty()) { findText_->setFocus(); return; }
  const int mode = findMode_->currentIndex();
  netsentry::DisplayFilter filter;
  QByteArray bytesNeedle;
  if (mode == 0) {
    std::string error;
    filter = netsentry::DisplayFilter::compile(needle.toStdString(), &error);
    if (!filter.valid()) { statusBar()->showMessage(QString::fromStdString(error), 6000); return; }
  } else if (mode == 2) {
    bytesNeedle = needle.toUtf8();
  } else if (mode == 3) {
    QString hex = needle;
    hex.remove(QRegularExpression("[^0-9A-Fa-f]"));
    bytesNeedle = QByteArray::fromHex(hex.toLatin1());
    if (bytesNeedle.isEmpty()) { statusBar()->showMessage(tr("Enter hex bytes such as 47 45 54 or de:ad:be:ef."), 5000); return; }
  }
  const int count = static_cast<int>(model_->displayedCount());
  if (count == 0) return;
  const int start = packetView_->currentIndex().isValid() ? packetView_->currentIndex().row() : (backwards ? 0 : -1);
  const int step = backwards ? -1 : 1;
  for (int i = 1; i <= count; ++i) {
    const int r = ((start + step * i) % count + count) % count;
    const auto frame = model_->frameAt(r);
    const auto& e = session_->entry(frame);
    bool hit = false;
    if (mode == 0) hit = session_->matches(frame, filter);
    else if (mode == 1) {
      for (const auto* s : {&e.src, &e.dst, &e.protocol, &e.info})
        if (QString::fromStdString(*s).contains(needle, Qt::CaseInsensitive)) { hit = true; break; }
    } else {
      hit = QByteArray::fromRawData(reinterpret_cast<const char*>(e.data), static_cast<int>(e.captured)).contains(bytesNeedle);
    }
    if (hit) {
      selectRow(r);
      if ((!backwards && r <= start) || (backwards && r >= start)) statusBar()->showMessage(tr("Search wrapped around."), 3000);
      return;
    }
  }
  statusBar()->showMessage(tr("No packet matches \"%1\".").arg(needle), 5000);
}

// ---------------------------------------------------------------------------
// Files and exports
// ---------------------------------------------------------------------------
void MainWindow::savePackets(int scope) {
  if (!session_) return;
  QSettings s;
  const QString base = lastSource_.live() ? QStringLiteral("capture-%1.pcapng").arg(QDateTime::currentDateTime().toString("yyyyMMdd-HHmmss"))
                                          : QFileInfo(lastSource_.file).completeBaseName() + (scope ? "-export" : "-copy") + ".pcapng";
  QString selected;
  const auto path = QFileDialog::getSaveFileName(this, scope == 0 ? tr("Save capture as") : tr("Export specified packets"),
                                                 s.value("lastDir", QDir::homePath()).toString() + "/" + base,
                                                 tr("PCAPNG (*.pcapng);;PCAP (*.pcap)"), &selected);
  if (path.isEmpty()) return;
  std::vector<std::size_t> frames;
  if (scope == 0) {
    for (std::size_t i = 0; i < session_->size(); ++i) frames.push_back(i);
  } else {
    for (std::size_t r = 0; r < model_->displayedCount(); ++r) {
      const auto f = model_->frameAt(static_cast<int>(r));
      if (scope == 1 || session_->entry(f).marked.load()) frames.push_back(f);
    }
    std::sort(frames.begin(), frames.end());
  }
  if (frames.empty()) {
    QMessageBox::information(this, tr("Nothing to save"), tr("There are no packets in that selection."));
    return;
  }
  const bool pcap = path.endsWith(".pcap", Qt::CaseInsensitive) || selected.startsWith("PCAP (");
  bool ok = true;
  QString error;
  if (pcap) {
    const auto link = session_->entry(frames.front()).link_type;
    for (auto f : frames) if (session_->entry(f).link_type != link) { ok = false; error = tr("The packets use several link types; PCAP supports only one. Save as PCAPNG instead."); break; }
    if (ok) {
      netsentry::PcapWriter w(path.toStdString(), link);
      ok = w.ok();
      for (auto f : frames) {
        const auto& e = session_->entry(f);
        if (!ok) break;
        ok = w.write(e.data, e.captured, e.original, e.timestamp_us);
      }
      ok = w.close() && ok;
      if (!ok && error.isEmpty()) error = tr("Writing %1 failed. Check the disk space and folder permissions.").arg(path);
    }
  } else {
    netsentry::PcapngWriter w(path.toStdString(), "NetSentry " + QApplication::applicationVersion().toStdString());
    ok = w.ok();
    for (auto f : frames) {
      const auto& e = session_->entry(f);
      if (!ok) break;
      ok = w.write(e.data, e.captured, e.original, e.link_type, e.timestamp_us);
    }
    ok = w.close() && ok;
    if (!ok) error = w.error().empty() ? tr("Writing %1 failed. Check the disk space and folder permissions.").arg(path) : QString::fromStdString(w.error());
  }
  if (!ok) {
    QMessageBox::warning(this, tr("Not saved"), error);
    return;
  }
  s.setValue("lastDir", QFileInfo(path).absolutePath());
  if (scope == 0) unsaved_ = false;
  addRecentFile(path);
  statusBar()->showMessage(tr("Saved %1 packets to %2").arg(ui::formatCount(frames.size()), path), 6000);
}

void MainWindow::exportDissections() {
  if (!session_) return;
  const auto choice = QMessageBox::question(this, tr("Export packet dissections"), tr("Include the full protocol details for each displayed packet? Choose No for one summary line per packet."),
                                            QMessageBox::Yes | QMessageBox::No | QMessageBox::Cancel, QMessageBox::No);
  if (choice == QMessageBox::Cancel) return;
  const auto path = QFileDialog::getSaveFileName(this, tr("Export packet dissections"), QDir::homePath() + "/netsentry-packets.txt", tr("Text (*.txt)"));
  if (path.isEmpty()) return;
  QSaveFile file(path);
  if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
    QMessageBox::warning(this, tr("Not exported"), tr("Cannot write %1.").arg(path));
    return;
  }
  QApplication::setOverrideCursor(Qt::WaitCursor);
  QTextStream out(&file);
  std::function<void(const netsentry::ProtoNode&, int)> dump = [&](const netsentry::ProtoNode& n, int depth) {
    out << QString(depth * 4, ' ') << QString::fromStdString(n.label) << '\n';
    for (const auto& c : n.children) dump(c, depth + 1);
  };
  for (std::size_t r = 0; r < model_->displayedCount(); ++r) {
    const auto f = model_->frameAt(static_cast<int>(r));
    const auto& e = session_->entry(f);
    out << QStringLiteral("%1\t%2\t%3\t%4\t%5\t%6\t%7\n").arg(f + 1).arg(model_->timeText(f, static_cast<int>(r)), QString::fromStdString(e.src), QString::fromStdString(e.dst), QString::fromStdString(e.protocol)).arg(e.original).arg(QString::fromStdString(e.info));
    if (choice == QMessageBox::Yes) {
      const auto d = session_->dissect(f, true);
      for (const auto& n : d.tree) dump(n, 1);
      out << '\n';
    }
  }
  out.flush();
  file.commit();
  QApplication::restoreOverrideCursor();
  statusBar()->showMessage(tr("Exported %1 packets to %2").arg(ui::formatCount(model_->displayedCount()), path), 6000);
}

void MainWindow::exportReport() {
  if (!session_) return;
  const auto path = QFileDialog::getSaveFileName(this, tr("Export threat report"), QDir::homePath() + "/netsentry-report.json", tr("JSON (*.json)"));
  if (path.isEmpty()) return;
  try {
    session_->write_json_report(path.toStdString(), sourceLabel_.toStdString());
    statusBar()->showMessage(tr("Report written to %1").arg(path), 6000);
  } catch (const std::exception& e) {
    QMessageBox::warning(this, tr("Report not written"), QString::fromUtf8(e.what()));
  }
}

void MainWindow::exportFlows() {
  if (!session_) return;
  const auto path = QFileDialog::getSaveFileName(this, tr("Export flows"), QDir::homePath() + "/netsentry-flows.csv", tr("CSV (*.csv)"));
  if (path.isEmpty()) return;
  try {
    session_->write_csv_report(path.toStdString());
    statusBar()->showMessage(tr("Flows written to %1").arg(path), 6000);
  } catch (const std::exception& e) {
    QMessageBox::warning(this, tr("Flows not written"), QString::fromUtf8(e.what()));
  }
}

void MainWindow::addRecentFile(const QString& path) {
  QSettings s;
  auto list = s.value("recentFiles").toStringList();
  list.removeAll(path);
  list.prepend(path);
  while (list.size() > 12) list.removeLast();
  s.setValue("recentFiles", list);
  welcome_->reloadRecent();
}

void MainWindow::rebuildRecentMenu() {
  recentMenu_->clear();
  const auto list = QSettings().value("recentFiles").toStringList();
  for (const auto& p : list) recentMenu_->addAction(p, this, [this, p] { openFile(p); });
  if (list.isEmpty()) recentMenu_->addAction(tr("No recent files"))->setEnabled(false);
  else {
    recentMenu_->addSeparator();
    recentMenu_->addAction(tr("Clear Menu"), this, [this] {
      QSettings().remove("recentFiles");
      welcome_->reloadRecent();
    });
  }
}

// ---------------------------------------------------------------------------
// Analysis windows
// ---------------------------------------------------------------------------
void MainWindow::followStream(bool tcp) {
  if (!hasCurrentFrame()) return;
  const auto& e = session_->entry(currentFrame());
  const auto stream = tcp ? e.tcp.stream : e.udp_stream;
  if (stream == UINT32_MAX) {
    statusBar()->showMessage(tcp ? tr("The selected packet is not part of a TCP stream.") : tr("The selected packet is not part of a UDP stream."), 4000);
    return;
  }
  followStreamIndex(tcp, stream);
}

void MainWindow::followStreamIndex(bool tcp, std::uint32_t stream) {
  auto* dlg = new FollowStreamDialog(session_, tcp, stream, this);
  connect(dlg, &FollowStreamDialog::filterRequested, this, &MainWindow::applyDisplayFilter);
  dlg->show();
  applyDisplayFilter(QStringLiteral("%1.stream == %2").arg(tcp ? "tcp" : "udp").arg(stream));
}

void MainWindow::openConversations() {
  if (!session_) return;
  auto* dlg = new ConversationsDialog(session_, this);
  connect(dlg, &ConversationsDialog::filterRequested, this, &MainWindow::applyDisplayFilter);
  connect(dlg, &ConversationsDialog::followRequested, this, &MainWindow::followStreamIndex);
  dlg->show();
}

void MainWindow::openEndpoints() {
  if (!session_) return;
  auto* dlg = new EndpointsDialog(session_, this);
  connect(dlg, &EndpointsDialog::filterRequested, this, &MainWindow::applyDisplayFilter);
  dlg->show();
}

void MainWindow::openHierarchy() {
  if (!session_) return;
  auto* dlg = new ProtocolHierarchyDialog(session_, this);
  connect(dlg, &ProtocolHierarchyDialog::filterRequested, this, &MainWindow::applyDisplayFilter);
  dlg->show();
}

void MainWindow::openIoGraph() {
  if (!session_) return;
  auto* dlg = new IoGraphDialog(session_, this);
  connect(dlg, &IoGraphDialog::timeClicked, this, &MainWindow::jumpToTime);
  dlg->show();
}

void MainWindow::openProperties() {
  if (!session_) return;
  (new CapturePropertiesDialog(session_, sourceLabel_, captureFormat_.isEmpty() && worker_ ? worker_->format() : captureFormat_, lastDrops_, this))->show();
}

void MainWindow::openPreferences() {
  PreferencesDialog dlg(this);
  if (dlg.exec() != QDialog::Accepted) return;
  QSettings s;
  setTheme(s.value("ui/theme", "dark").toString() != "light");
  applyPacketFont();
  actResolve_->setChecked(s.value("analysis/resolveNames", false).toBool());
  model_->setResolveNames(actResolve_->isChecked());
}

void MainWindow::openCaptureOptions() {
  if (!netsentry::live_capture_available()) {
    QMessageBox::information(this, tr("Live capture unavailable"), tr("This build of NetSentry was compiled without libpcap."));
    return;
  }
  CaptureOptionsDialog dlg(this);
  dlg.setInterface(welcome_->selectedInterface());
  dlg.setCaptureFilter(welcome_->captureFilter());
  if (dlg.exec() == QDialog::Accepted) startCapture(dlg.source());
}

void MainWindow::showPermissionHelp(const QString& problem) {
  PermissionDialog dlg(problem, this);
  dlg.exec();
  if (session_ && session_->size() == 0 && !capturing_) closeCapture();
}

void MainWindow::openFilterReference() {
  QDialog dlg(this);
  dlg.setWindowTitle(tr("Display filter reference"));
  dlg.resize(820, 600);
  auto* layout = new QVBoxLayout(&dlg);
  auto* intro = new QLabel(tr("Combine tests with && (and), || (or) and ! (not). Compare with == != > < >= <=, contains, matches (regular expression) or in {80 443 8000..8080}. "
                              "Addresses accept CIDR notation, e.g. ip.addr == 10.0.0.0/8. Double-click a field to insert it."));
  intro->setWordWrap(true);
  intro->setProperty("role", "muted");
  layout->addWidget(intro);
  auto* search = new QLineEdit;
  search->setPlaceholderText(tr("Search fields"));
  search->setClearButtonEnabled(true);
  layout->addWidget(search);
  auto* tree = new QTreeWidget;
  tree->setRootIsDecorated(false);
  tree->setHeaderLabels({tr("Field"), tr("Type"), tr("Description")});
  static const char* kinds[] = {"Protocol", "Boolean", "Unsigned integer", "Decimal", "IPv4 address", "IPv6 address", "Ethernet address", "Text", "Bytes"};
  for (const auto& f : netsentry::field_registry()) {
    auto* item = new QTreeWidgetItem(tree);
    item->setText(0, QString::fromLatin1(f.name));
    item->setText(1, QString::fromLatin1(kinds[static_cast<int>(f.kind)]));
    item->setText(2, QString::fromLatin1(f.description));
    item->setFont(0, ui::monoFont());
  }
  tree->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
  tree->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
  layout->addWidget(tree, 1);
  connect(search, &QLineEdit::textChanged, tree, [tree](const QString& t) {
    for (int i = 0; i < tree->topLevelItemCount(); ++i) {
      auto* item = tree->topLevelItem(i);
      item->setHidden(!t.isEmpty() && !item->text(0).contains(t, Qt::CaseInsensitive) && !item->text(2).contains(t, Qt::CaseInsensitive));
    }
  });
  connect(tree, &QTreeWidget::itemDoubleClicked, &dlg, [this, &dlg](QTreeWidgetItem* item) {
    const auto cur = filterEdit_->text().trimmed();
    filterEdit_->setText(cur.isEmpty() ? item->text(0) : cur + " && " + item->text(0));
    filterEdit_->setFocus();
    dlg.accept();
  });
  auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close);
  connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
  layout->addWidget(buttons);
  dlg.exec();
}

// ---------------------------------------------------------------------------
// Appearance
// ---------------------------------------------------------------------------
void MainWindow::setTheme(bool dark) {
  QSettings().setValue("ui/theme", dark ? "dark" : "light");
  ui::applyTheme(*qApp, dark);
  ui::clearIconCache();
  refreshIcons();
  actDark_->setChecked(dark);
  model_->themeChanged();
  pulse_->update();
  hex_->viewport()->update();
  welcome_->reloadInterfaces();
  if (shownFrame_ != SIZE_MAX) showFrame(shownFrame_);
  updateStatus();
}

void MainWindow::refreshIcons() {
  for (auto it = iconNames_.begin(); it != iconNames_.end(); ++it) it.key()->setIcon(ui::icon(it.value()));
  threatButton_->setIcon(ui::icon("threat"));
  filterEdit_->bookmarkButton()->setIcon(ui::icon("bookmark"));
  setWindowIcon(ui::icon("app"));
}

void MainWindow::applyPacketFont() {
  QFont f = QApplication::font();
  const int size = QSettings().value("ui/packetFontSize", f.pointSize()).toInt();
  f.setPointSize(size);
  packetView_->setFont(f);
  packetView_->verticalHeader()->setDefaultSectionSize(QFontMetrics(f).height() + 5);
  tree_->setFont(f);
}

void MainWindow::zoom(int delta) {
  QSettings s;
  const int base = QApplication::font().pointSize();
  const int size = delta == 0 ? base : std::clamp(s.value("ui/packetFontSize", base).toInt() + delta, 7, 28);
  s.setValue("ui/packetFontSize", size);
  applyPacketFont();
  hex_->zoom(delta == 0 ? base - hex_->font().pointSize() : delta);
}

// ---------------------------------------------------------------------------
// Window events
// ---------------------------------------------------------------------------
void MainWindow::closeEvent(QCloseEvent* event) {
  if (!confirmDiscard()) {
    event->ignore();
    return;
  }
  QSettings s;
  s.setValue("window/geometry", saveGeometry());
  s.setValue("window/state", saveState());
  s.setValue("window/splitter", splitter_->saveState());
  s.setValue("details/expanded", QStringList(expanded_.begin(), expanded_.end()));
  if (worker_) {
    worker_->requestStop();
    worker_->wait();
  }
  event->accept();
}

void MainWindow::dragEnterEvent(QDragEnterEvent* event) {
  if (event->mimeData()->hasUrls()) event->acceptProposedAction();
}

void MainWindow::dropEvent(QDropEvent* event) {
  const auto urls = event->mimeData()->urls();
  if (!urls.isEmpty() && urls.first().isLocalFile()) openFile(urls.first().toLocalFile());
}

void MainWindow::takeScreenshot() {
  const auto path = pending_.screenshot;
  if (path.isEmpty()) return;
  QWidget* target = this;
  if (!pending_.screenshotDialog.isEmpty() && session_) {
    const auto name = pending_.screenshotDialog;
    if (name == "conversations") openConversations();
    else if (name == "endpoints") openEndpoints();
    else if (name == "hierarchy") openHierarchy();
    else if (name == "iograph") openIoGraph();
    else if (name == "follow") followStream(true);
    else if (name == "properties") openProperties();
    else if (name == "expert") { actExpert_->trigger(); }
    else if (name == "summary") showSummary();
    else if (name == "glossary") openGlossary();
    else if (name.startsWith("tour:")) {
      startTour();
      QApplication::processEvents();
      if (auto* tour = findChild<TourOverlay*>()) tour->start(name.mid(5).toInt());
    }
    QApplication::processEvents();
    for (auto* w : QApplication::topLevelWidgets())
      if (w != this && w->isVisible() && qobject_cast<QDialog*>(w)) target = w;
  }
  const bool slow = pending_.screenshotDialog == "expert" || pending_.screenshotDialog == "summary";
  QTimer::singleShot(slow ? 1500 : 500, this, [target, path] {
    QApplication::processEvents();
    target->grab().save(path);
    QApplication::quit();
  });
}

// ---------------------------------------------------------------------------
// First-time-user help
// ---------------------------------------------------------------------------
void MainWindow::buildQuickViews() {
  auto* bar = new QuickViewBar;
  quickBar_ = bar;
  struct View { QString name, filter, explanation; };
  const QList<View> views = {
      {tr("All packets"), QString(), tr("Show every packet (clears the display filter).")},
      {tr("Problems"), QStringLiteral("(tcp.analysis.flags && !tcp.analysis.window_update && !tcp.analysis.keep_alive && !tcp.analysis.keep_alive_ack) || netsentry.alert || _ws.malformed"),
       tr("Everything that looks wrong: threat findings, lost or repeated data, and damaged packets. Start here when something is broken or suspicious.")},
      {tr("Threats"), QStringLiteral("netsentry.alert"), tr("Packets that triggered a NetSentry security rule, such as a port scan or ARP spoofing.")},
      {tr("Slow or lost data"), QStringLiteral("tcp.analysis.retransmission || tcp.analysis.lost_segment || tcp.analysis.duplicate_ack || tcp.analysis.zero_window"),
       tr("Signs of a slow or unreliable network: data sent twice, missing data, and receivers that cannot keep up.")},
      {tr("Websites"), QStringLiteral("tls.handshake.type == 1 || http.request"), tr("The start of every web connection: the site name (even for HTTPS) and every unencrypted page request.")},
      {tr("Name lookups"), QStringLiteral("dns.flags.response == 0"), tr("DNS questions: which names devices tried to reach.")},
      {tr("New connections"), QStringLiteral("tcp.flags.syn == 1 && tcp.flags.ack == 0"), tr("The first packet of every TCP connection: who started talking to whom, and on which port.")},
      {tr("Unencrypted logins"), QStringLiteral("http.authorization"), tr("Passwords or tokens sent over plain HTTP, readable by anyone on the network path.")},
      {tr("Device discovery"), QStringLiteral("arp || mdns || ssdp || dhcp"), tr("Local housekeeping: devices finding each other, announcing themselves, and getting addresses.")},
  };
  auto addButton = [bar](const QString& name, const QString& tip, std::function<void()> fn) { bar->addView(name, tip, std::move(fn)); };
  for (const auto& v : views) {
    const auto tip = v.filter.isEmpty() ? v.explanation : QStringLiteral("<p>%1</p><p>%2 <code>%3</code></p>").arg(v.explanation.toHtmlEscaped(), tr("Filter:"), v.filter.toHtmlEscaped());
    addButton(v.name, tip, [this, f = v.filter] {
      filterEdit_->setText(f);
      applyDisplayFilter(f);
    });
  }
  addButton(tr("Selected host"), tr("Everything sent or received by the source address of the selected packet."), [this] {
    if (!hasCurrentFrame()) {
      statusBar()->showMessage(tr("Select a packet first; this view shows all traffic of its sender."), 5000);
      return;
    }
    const auto f = addressFilter(QString::fromStdString(session_->entry(currentFrame()).src));
    filterEdit_->setText(f);
    applyDisplayFilter(f);
  });
  quickBar_->setVisible(actQuickViews_->isChecked());
}

void MainWindow::updateFieldHelp(QTreeWidgetItem* item) {
  if (!fieldHelp_) return;
  if (!item || !actExplainFields_->isChecked()) {
    fieldHelp_->hide();
    return;
  }
  const auto filter = item->data(0, kFilterRole).toString();
  const auto field = help::fieldOfFilter(filter);
  const auto text = help::field(field);
  if (text.isEmpty()) {
    fieldHelp_->hide();
    return;
  }
  fieldHelp_->setText(QStringLiteral("<b>%1</b> &nbsp;%2").arg(field.toHtmlEscaped(), text.toHtmlEscaped()));
  fieldHelp_->show();
}

void MainWindow::showSummary() {
  threatDock_->show();
  threatDock_->raise();
  threats_->showTab(overview_);
  if (session_) overview_->refresh();
}

void MainWindow::openGlossary() {
  auto* dialog = new GlossaryDialog(this);
  dialog->setAttribute(Qt::WA_DeleteOnClose);
  dialog->show();
}

void MainWindow::openPracticeCapture() {
  const auto path = WelcomePage::sampleCapturePath();
  if (path.isEmpty()) {
    QMessageBox::information(this, tr("Practice capture not installed"),
                             tr("The practice capture is created when NetSentry is built with Python 3 available. "
                                "You can also create it yourself with: python3 samples/generate_demo.py"));
    return;
  }
  openFile(path);
}

void MainWindow::startTour() {
  if (findChild<TourOverlay*>()) return;
  if (!session_ || stack_->currentWidget() != captureView_) {
    // The tour explains the capture view, so load something to look at first.
    const auto path = WelcomePage::sampleCapturePath();
    if (path.isEmpty()) {
      QMessageBox::information(this, tr("Open a capture first"), tr("The tour walks through a loaded capture. Open a capture file or start a capture, then choose Help › Getting Started Tour."));
      return;
    }
    tourPending_ = true;
    openFile(path);
    return;
  }
  if (capturing_ && !lastSource_.live()) {  // still reading: start once loaded
    tourPending_ = true;
    return;
  }
  if (!hasCurrentFrame() && model_->displayedCount() > 0) selectRow(0);
  QSettings().setValue("ui/tourSeen", true);
  const auto ensureDock = [this] {
    threatDock_->show();
    threats_->showTab(overview_);
    overview_->refresh();
  };
  QVector<TourOverlay::Step> steps = {
      {nullptr, tr("Welcome to NetSentry"),
       tr("NetSentry records and explains network traffic. This tour shows the six areas you need, in about two minutes.<br><br>"
          "Use <b>Next</b> or the arrow keys. Press <b>Esc</b> to leave at any time; the tour is in the Help menu if you want it again."), {}},
      {threatDock_, tr("Start with the summary"),
       tr("The <b>Summary</b> tells you in plain words what happened in this capture: how healthy the connections were, "
          "what looks suspicious, and which devices were busiest.<br><br>Every blue link applies a filter or jumps to the packet behind it."),
       ensureDock},
      {packetView_, tr("The packet list"),
       tr("Every row is one packet, in the order it was recorded. Hover over a column title to see what it means.<br><br>"
          "Row colours help you scan: <span style='color:#E5484D'>red</span> for threats and errors, amber for TCP problems such as lost data. "
          "Click a row to inspect it below; double-click a TCP packet to read the whole conversation."), {}},
      {filterEdit_, tr("Filter to what matters"),
       tr("Type a filter to show only the packets you care about, then press Enter. "
          "The box turns <b>green</b> when the filter is valid and <b>red</b> when it is not, and suggests field names as you type.<br><br>"
          "Examples: <code>dns</code>, <code>ip.addr == 192.168.1.20</code>, <code>tcp.port == 443</code>. Press Esc to clear it."), {}},
      {quickBar_, tr("Quick views"),
       tr("Not sure what to type? These buttons answer the common questions: what went wrong, which websites were visited, "
          "who opened connections. Hover over one to see the filter it uses, so you learn the syntax as you go."),
       [this] { quickBar_->setVisible(true); }},
      {insight_, tr("Plain-language explanation"),
       tr("This line explains the selected packet in one sentence: who is talking to whom, and what it means if something went wrong."), {}},
      {tree_, tr("Packet details"),
       tr("The layers of the packet, from the cable up to the application. Click the arrows to open a layer.<br><br>"
          "Select any line and NetSentry explains that field in a short note below. Right-click it to filter on its value."),
       [this] { if (tree_->topLevelItemCount()) tree_->setCurrentItem(tree_->topLevelItem(tree_->topLevelItemCount() > 2 ? 2 : 0)); }},
      {hex_, tr("Raw bytes"),
       tr("The packet exactly as it travelled, in hexadecimal and text. The bytes of the selected field are highlighted. "
          "Readable text, such as unencrypted web pages, shows up on the right."), {}},
      {pulse_, tr("Traffic over time"),
       tr("The traffic pulse shows the whole capture as a timeline. Peaks are busy moments; red and amber marks are threats and problems. "
          "Click anywhere to jump to that moment."), {}},
      {threatButton_, tr("Threat findings"),
       tr("The number of security findings. Click it to see each one with its evidence, what it means, and what to check next.<br><br>"
          "Findings are leads to investigate, not proof of an attack."), {}},
      {nullptr, tr("You're ready"),
       tr("A good first investigation: open the <b>Summary</b>, click the first item under \"Look at these first\", then read the packets it shows.<br><br>"
          "Unfamiliar word? <b>Help › Networking Terms Explained</b>. Want to see this again? <b>Help › Getting Started Tour</b>."), {}},
  };
  auto* tour = new TourOverlay(this, steps);
  tour->start();
}
