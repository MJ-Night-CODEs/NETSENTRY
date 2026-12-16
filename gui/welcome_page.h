#pragma once
#include <QHash>
#include <QWidget>
#include <deque>

class CaptureFilterEdit;
class QLabel;
class QListWidget;
class QPushButton;
class QTreeWidget;
class QTimer;

class WelcomePage : public QWidget {
  Q_OBJECT
 public:
  explicit WelcomePage(QWidget* parent = nullptr);
  void reloadInterfaces();
  void reloadRecent();
  QString selectedInterface() const;
  QString captureFilter() const;
  void setCaptureFilter(const QString& text);
  void updatePermissionHint();
  // Bundled practice capture, or an empty string when it is not installed.
  static QString sampleCapturePath();

 signals:
  void startCaptureRequested(const QString& interfaceName, const QString& captureFilter);
  void openFileRequested(const QString& path);
  void openDialogRequested();
  void captureOptionsRequested();
  void permissionHelpRequested();
  void tourRequested();
  void glossaryRequested();

 private:
  void sampleTraffic();

  QTreeWidget* interfaces_;
  QListWidget* recent_;
  CaptureFilterEdit* filter_;
  QLabel* permission_;
  QPushButton* start_;
  QTimer* timer_;
  QHash<QString, quint64> lastCounters_;
  QHash<QString, std::deque<double>> history_;
};
