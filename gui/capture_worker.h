#pragma once
#include "netsentry/session.hpp"
#include <QMutex>
#include <QString>
#include <QThread>
#include <atomic>
#include <memory>

// Reads a capture file or a live interface into a CaptureSession on a
// background thread. The GUI polls the session for new frames.
class CaptureWorker : public QThread {
  Q_OBJECT
 public:
  struct Source {
    QString file;
    QString interfaceName;
    QString captureFilter;
    bool promiscuous{true};
    int snaplen{262144};
    int bufferMiB{16};
    qint64 stopPackets{0};
    qint64 stopSeconds{0};
    qint64 stopBytes{0};
    bool live() const { return file.isEmpty(); }
  };

  CaptureWorker(std::shared_ptr<netsentry::CaptureSession> session, Source source, QObject* parent = nullptr);
  ~CaptureWorker() override;
  void requestStop() { stop_.store(true); }
  const Source& source() const { return source_; }
  // Progress for file loads (0-100); -1 for live captures.
  int progress() const { return progress_.load(); }
  quint64 captureDrops() const { return drops_.load(); }
  QString format() const;

 signals:
  void failed(const QString& message, bool permissionProblem);
  void message(const QString& text);

 protected:
  void run() override;

 private:
  std::shared_ptr<netsentry::CaptureSession> session_;
  Source source_;
  std::atomic<bool> stop_{false};
  std::atomic<int> progress_{0};
  std::atomic<quint64> drops_{0};
  mutable QMutex formatMutex_;
  QString format_;
};

// True when this process can open live capture handles (root or CAP_NET_RAW).
bool hasCapturePrivileges();
