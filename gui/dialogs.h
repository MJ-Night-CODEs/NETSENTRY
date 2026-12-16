#pragma once
#include "capture_worker.h"
#include "netsentry/session.hpp"
#include <QDialog>
#include <memory>

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QSpinBox;
class QTabWidget;
class QTextEdit;
class QTreeWidget;
class CaptureFilterEdit;

using SessionPtr = std::shared_ptr<netsentry::CaptureSession>;

class FollowStreamDialog : public QDialog {
  Q_OBJECT
 public:
  FollowStreamDialog(SessionPtr session, bool tcp, std::uint32_t stream, QWidget* parent = nullptr);
 signals:
  void filterRequested(const QString& filter);
  void goToFrame(std::uint64_t frame);
 private:
  void load();
  void render();
  SessionPtr session_;
  bool tcp_;
  std::uint32_t stream_;
  netsentry::FollowResult result_;
  QTextEdit* view_;
  QComboBox* direction_;
  QComboBox* format_;
  QSpinBox* streamBox_;
  QLabel* summary_;
  QLineEdit* find_;
};

class ConversationsDialog : public QDialog {
  Q_OBJECT
 public:
  ConversationsDialog(SessionPtr session, QWidget* parent = nullptr);
  void refresh();
 signals:
  void filterRequested(const QString& filter);
  void followRequested(bool tcp, std::uint32_t stream);
 private:
  SessionPtr session_;
  QTabWidget* tabs_;
  QTreeWidget* ip_;
  QTreeWidget* tcp_;
  QTreeWidget* udp_;
  QCheckBox* resolve_;
};

class EndpointsDialog : public QDialog {
  Q_OBJECT
 public:
  EndpointsDialog(SessionPtr session, QWidget* parent = nullptr);
  void refresh();
 signals:
  void filterRequested(const QString& filter);
 private:
  SessionPtr session_;
  QTreeWidget* tree_;
  QLabel* summary_;
};

class ProtocolHierarchyDialog : public QDialog {
  Q_OBJECT
 public:
  ProtocolHierarchyDialog(SessionPtr session, QWidget* parent = nullptr);
  void refresh();
 signals:
  void filterRequested(const QString& filter);
 private:
  SessionPtr session_;
  QTreeWidget* tree_;
};

class CapturePropertiesDialog : public QDialog {
  Q_OBJECT
 public:
  CapturePropertiesDialog(SessionPtr session, const QString& source, const QString& format, quint64 drops, QWidget* parent = nullptr);
};

class CaptureOptionsDialog : public QDialog {
  Q_OBJECT
 public:
  explicit CaptureOptionsDialog(QWidget* parent = nullptr);
  CaptureWorker::Source source() const;
  void setInterface(const QString& name);
  void setCaptureFilter(const QString& filter);
 private:
  QTreeWidget* interfaces_;
  CaptureFilterEdit* filter_;
  QCheckBox* promiscuous_;
  QSpinBox* snaplen_;
  QSpinBox* buffer_;
  QSpinBox* stopPackets_;
  QSpinBox* stopSeconds_;
  QSpinBox* stopMegabytes_;
};

class PreferencesDialog : public QDialog {
  Q_OBJECT
 public:
  explicit PreferencesDialog(QWidget* parent = nullptr);
  void accept() override;
 private:
  QComboBox* theme_;
  QSpinBox* fontSize_;
  QCheckBox* checksums_;
  QCheckBox* detection_;
  QCheckBox* resolve_;
  QLineEdit* config_;
};

class PermissionDialog : public QDialog {
  Q_OBJECT
 public:
  PermissionDialog(const QString& problem, QWidget* parent = nullptr);
};

// Searchable plain-language glossary of networking terms.
class GlossaryDialog : public QDialog {
  Q_OBJECT
 public:
  explicit GlossaryDialog(QWidget* parent = nullptr);
};

QString conversationFilter(const netsentry::Conversation& c);
QString addressFilter(const QString& address);
