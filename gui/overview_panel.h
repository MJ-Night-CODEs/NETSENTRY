#pragma once
#include "netsentry/session.hpp"
#include <QWidget>
#include <atomic>
#include <memory>

class QTextBrowser;
class QUrl;

// "What happened in this capture?" — a plain-language summary for people
// who are new to packet analysis, with links that apply filters, jump to
// packets or open the relevant window.
class OverviewPanel : public QWidget {
  Q_OBJECT
 public:
  explicit OverviewPanel(QWidget* parent = nullptr);
  void setSession(std::shared_ptr<netsentry::CaptureSession> session, const QString& sourceName);
  void refresh();  // recomputes in the background

 signals:
  void applyFilter(const QString& filter);
  void goToFrame(std::uint64_t frameNumber);
  void openTool(const QString& name);  // threats, conversations, endpoints, iograph, expert, glossary, tour

 private:
  struct Data;
  void render(const Data& data);
  void onLink(const QUrl& url);

  std::shared_ptr<netsentry::CaptureSession> session_;
  QString source_;
  QTextBrowser* view_;
  std::shared_ptr<std::atomic<int>> generation_;
};
