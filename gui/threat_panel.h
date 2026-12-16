#pragma once
#include "netsentry/session.hpp"
#include <QWidget>
#include <atomic>
#include <memory>

class QIcon;
class QLabel;
class QLineEdit;
class QPushButton;
class QTabWidget;
class QTextBrowser;
class QTreeWidget;
class QTreeWidgetItem;

// Right-hand dock: capture summary, NetSentry threat findings (live) and Expert Info.
class ThreatPanel : public QWidget {
  Q_OBJECT
 public:
  explicit ThreatPanel(QWidget* parent = nullptr);
  void setSession(std::shared_ptr<netsentry::CaptureSession> session);
  void refresh();               // pulls new findings
  void refreshExpert();         // rebuilds Expert Info in the background
  void showExpertTab();
  void showThreatTab();
  void addLeadingTab(QWidget* page, const QIcon& icon, const QString& title);  // e.g. the capture summary
  void showTab(QWidget* page);
  std::size_t threatCount() const { return seen_; }

 signals:
  void goToFrame(std::uint64_t frameNumber);
  void applyFilter(const QString& filter);
  void countsChanged(int high, int medium, int low);

 private:
  void showDetails(QTreeWidgetItem* item);
  void applySearch();
  void updateCounts();

  std::shared_ptr<netsentry::CaptureSession> session_;
  QTabWidget* tabs_;
  QWidget* threatPage_{};
  QWidget* expertPage_{};
  QLabel* counts_;
  QLineEdit* search_;
  QTreeWidget* threats_;
  QTextBrowser* details_;
  QPushButton* goButton_;
  QPushButton* sourceButton_;
  QPushButton* ruleButton_;
  QTreeWidget* expert_;
  QLabel* expertStatus_;
  std::size_t seen_{0};
  int high_{0}, medium_{0}, low_{0};
  std::shared_ptr<std::atomic<int>> expertGeneration_;
};
