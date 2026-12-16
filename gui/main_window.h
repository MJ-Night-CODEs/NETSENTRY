#pragma once
#include "capture_worker.h"
#include "netsentry/session.hpp"
#include <QHash>
#include <QMainWindow>
#include <QPointer>
#include <QSet>
#include <memory>

class DisplayFilterEdit;
class HexView;
class PacketModel;
class PulseWidget;
class QAction;
class QActionGroup;
class QComboBox;
class QDockWidget;
class QFrame;
class QLabel;
class QLineEdit;
class QMenu;
class QProgressBar;
class QSplitter;
class QStackedWidget;
class QTableView;
class QTimer;
class QToolButton;
class QTreeWidget;
class QTreeWidgetItem;
class OverviewPanel;
class ThreatPanel;
class WelcomePage;

struct StartupOptions {
  QString file;
  QString interfaceName;
  QString captureFilter;
  QString displayFilter;
  bool startCapture{false};
  QString screenshot;
  QString screenshotDialog;
  qint64 selectFrame{0};
};

class MainWindow : public QMainWindow {
  Q_OBJECT
 public:
  explicit MainWindow(QWidget* parent = nullptr);
  ~MainWindow() override;
  void startup(const StartupOptions& options);

 public slots:
  void openFile(const QString& path);
  void openFileDialog();
  void startCapture(const CaptureWorker::Source& source);
  void stopCapture();
  void applyDisplayFilter(const QString& text);
  void goToFrame(std::uint64_t frameNumber);

 protected:
  void closeEvent(QCloseEvent* event) override;
  void dragEnterEvent(QDragEnterEvent* event) override;
  void dropEvent(QDropEvent* event) override;

 private:
  void buildActions();
  void buildMenus();
  void buildToolbars();
  void buildCentral();
  void buildStatusBar();
  void beginSession(const CaptureWorker::Source& source);
  void closeCapture();
  bool confirmDiscard();
  void onTick();
  void onWorkerFinished();
  void onWorkerFailed(const QString& message, bool permission);
  void updateActions();
  void updateStatus();
  void showFrame(std::size_t frame);
  void clearDetails();
  void fillTree(QTreeWidgetItem* parent, const netsentry::ProtoNode& node, const QString& parentKey);
  QString nodeKey(const QString& parentKey, const QString& label) const;
  void onTreeSelection();
  void onHexClicked(int offset);
  void packetContextMenu(const QPoint& pos);
  void treeContextMenu(const QPoint& pos);
  std::size_t currentFrame() const;
  bool hasCurrentFrame() const;
  void selectRow(int row);
  void jumpToTime(double seconds);
  void navigate(int delta);
  void navigateConversation(int delta);
  void navigateThreat(int delta);
  void navigateMarked(int delta);
  void toggleMark();
  void findPacket(bool backwards);
  void savePackets(int scope);  // 0 all, 1 displayed, 2 marked
  void exportDissections();
  void exportReport();
  void exportFlows();
  void followStream(bool tcp);
  void followStreamIndex(bool tcp, std::uint32_t stream);
  void openConversations();
  void openEndpoints();
  void openHierarchy();
  void openIoGraph();
  void openProperties();
  void openPreferences();
  void openFilterReference();
  void openCaptureOptions();
  void showPermissionHelp(const QString& problem);
  void applySelectedAsFilter(const QString& op, bool prepareOnly);
  void setTheme(bool dark);
  void refreshIcons();
  void applyPacketFont();
  void addRecentFile(const QString& path);
  void rebuildRecentMenu();
  void zoom(int delta);
  void takeScreenshot();
  QString selectedFieldFilter() const;
  // First-time-user help
  void buildQuickViews();
  void updateFieldHelp(QTreeWidgetItem* item);
  void showSummary();
  void startTour();
  void openGlossary();
  void openPracticeCapture();

  // state
  std::shared_ptr<netsentry::CaptureSession> session_;
  QPointer<CaptureWorker> worker_;
  CaptureWorker::Source lastSource_;
  QString sourceLabel_;
  QString captureFormat_;
  bool unsaved_{false};
  bool capturing_{false};
  std::size_t shownFrame_{SIZE_MAX};
  QSet<QString> expanded_;
  int tick_{0};
  quint64 lastDrops_{0};
  qint64 filterMs_{-1};
  StartupOptions pending_;
  bool startupApplied_{true};
  bool tourPending_{false};

  // widgets
  QStackedWidget* stack_{};
  WelcomePage* welcome_{};
  QWidget* welcomeScroll_{};
  QWidget* captureView_{};
  PulseWidget* pulse_{};
  QTableView* packetView_{};
  QLabel* emptyList_{};
  PacketModel* model_{};
  QSplitter* splitter_{};
  QFrame* insight_{};
  QLabel* insightText_{};
  QTreeWidget* tree_{};
  HexView* hex_{};
  DisplayFilterEdit* filterEdit_{};
  QWidget* findBar_{};
  QComboBox* findMode_{};
  QLineEdit* findText_{};
  ThreatPanel* threats_{};
  OverviewPanel* overview_{};
  QWidget* quickBar_{};
  QLabel* fieldHelp_{};
  QDockWidget* threatDock_{};
  QLabel* sourceStatus_{};
  QLabel* countsStatus_{};
  QLabel* fieldStatus_{};
  QToolButton* expertButton_{};
  QToolButton* threatButton_{};
  QProgressBar* progress_{};
  QTimer* timer_{};
  QMenu* recentMenu_{};

  // actions
  QHash<QAction*, QString> iconNames_;
  QAction *actOpen_{}, *actSave_{}, *actClose_{}, *actReload_{}, *actExportPackets_{}, *actExportText_{}, *actExportJson_{}, *actExportCsv_{}, *actProperties_{}, *actQuit_{};
  QAction *actStart_{}, *actStop_{}, *actRestart_{}, *actOptions_{}, *actRefreshIfaces_{};
  QAction *actFind_{}, *actFindNext_{}, *actFindPrev_{}, *actMark_{}, *actNextMark_{}, *actPrevMark_{}, *actUnmarkAll_{}, *actCopySummary_{}, *actCopyValue_{}, *actCopyFilter_{}, *actPrefs_{};
  QAction *actGoto_{}, *actPrev_{}, *actNext_{}, *actFirst_{}, *actLast_{}, *actPrevConv_{}, *actNextConv_{}, *actNextThreat_{}, *actPrevThreat_{};
  QAction *actAutoScroll_{}, *actColorize_{}, *actResolve_{}, *actZoomIn_{}, *actZoomOut_{}, *actZoomReset_{}, *actResize_{}, *actExpandAll_{}, *actCollapseAll_{}, *actShowPulse_{}, *actShowDetails_{}, *actShowBytes_{}, *actDark_{}, *actFullScreen_{};
  QAction *actFollowTcp_{}, *actFollowUdp_{}, *actApplyFilter_{}, *actPrepareFilter_{}, *actConversations_{}, *actEndpoints_{}, *actHierarchy_{}, *actIoGraph_{}, *actExpert_{}, *actThreats_{}, *actFilterRef_{}, *actAbout_{};
  QAction *actSummary_{}, *actTour_{}, *actGlossary_{}, *actPractice_{}, *actExplainFields_{}, *actQuickViews_{};
  QActionGroup* timeGroup_{};
};
