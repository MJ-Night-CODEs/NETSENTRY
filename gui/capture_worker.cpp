#include "capture_worker.h"
#include "netsentry/capture.hpp"
#include <QFile>
#include <QFileInfo>
#include <chrono>
#include <fstream>
#include <unistd.h>

CaptureWorker::CaptureWorker(std::shared_ptr<netsentry::CaptureSession> session, Source source, QObject* parent)
    : QThread(parent), session_(std::move(session)), source_(std::move(source)) {
  progress_.store(source_.live() ? -1 : 0);
}

CaptureWorker::~CaptureWorker() {
  requestStop();
  wait();
}

QString CaptureWorker::format() const {
  QMutexLocker lock(&formatMutex_);
  return format_;
}

void CaptureWorker::run() {
  const auto begin = std::chrono::steady_clock::now();
  netsentry::PacketRecord record;
  if (!source_.live()) {
    netsentry::CaptureReader reader(source_.file.toStdString());
    if (!reader.error().empty()) {
      emit failed(QString::fromStdString(reader.error()), false);
      return;
    }
    {
      QMutexLocker lock(&formatMutex_);
      format_ = QString::fromStdString(reader.format());
    }
    const auto total = std::max<qint64>(1, QFileInfo(source_.file).size());
    qint64 consumed = 0;
    std::size_t count = 0;
    while (!stop_.load(std::memory_order_relaxed) && reader.next(record)) {
      session_->add(record);
      consumed += static_cast<qint64>(record.bytes.size()) + 16;
      if ((++count & 1023U) == 0) progress_.store(static_cast<int>(std::min<qint64>(99, consumed * 100 / total)));
    }
    progress_.store(100);
    if (!reader.error().empty() && !stop_.load())
      emit failed(QStringLiteral("The capture file appears to be damaged or cut short: %1. Frames read before the problem are shown.")
                      .arg(QString::fromStdString(reader.error())),
                  false);
    return;
  }

  netsentry::LiveCaptureOptions options;
  options.interface = source_.interfaceName.toStdString();
  options.filter = source_.captureFilter.toStdString();
  options.promiscuous = source_.promiscuous;
  options.snapshot_length = source_.snaplen;
  options.buffer_size = source_.bufferMiB * 1024 * 1024;
  options.timeout_ms = 100;
  options.immediate = true;
  std::unique_ptr<netsentry::LiveCapture> live;
  try {
    live = std::make_unique<netsentry::LiveCapture>(options);
  } catch (const std::exception& e) {
    const QString text = QString::fromUtf8(e.what());
    // libpcap words this differently across versions ("permission denied",
    // "Operation not permitted", "... CAP_NET_RAW may be required").
    const bool permission = source_.live() &&
                            (text.contains("permission", Qt::CaseInsensitive) || text.contains("not permitted", Qt::CaseInsensitive) ||
                             text.contains("CAP_NET_RAW", Qt::CaseInsensitive) || text.contains("packet socket", Qt::CaseInsensitive) ||
                             (!hasCapturePrivileges() && text.contains("activate", Qt::CaseInsensitive)));
    emit failed(text, permission);
    return;
  }
  {
    QMutexLocker lock(&formatMutex_);
    format_ = QStringLiteral("live");
  }
  emit message(QStringLiteral("Capturing on %1").arg(source_.interfaceName));
  qint64 packets = 0, bytes = 0;
  auto lastStats = begin;
  while (!stop_.load(std::memory_order_relaxed)) {
    const auto now = std::chrono::steady_clock::now();
    if (source_.stopSeconds > 0 && now - begin >= std::chrono::seconds(source_.stopSeconds)) break;
    const auto result = live->next(record);
    if (result == netsentry::LiveReadResult::packet) {
      session_->add(record);
      ++packets;
      bytes += record.original_length;
      if (source_.stopPackets > 0 && packets >= source_.stopPackets) break;
      if (source_.stopBytes > 0 && bytes >= source_.stopBytes) break;
    } else if (result == netsentry::LiveReadResult::error) {
      emit failed(QStringLiteral("Capture stopped: %1").arg(QString::fromStdString(live->error())), false);
      break;
    } else if (result == netsentry::LiveReadResult::end) {
      break;
    }
    if (now - lastStats > std::chrono::milliseconds(500)) {
      drops_.store(live->stats().dropped + live->stats().interface_dropped);
      lastStats = now;
    }
  }
  drops_.store(live->stats().dropped + live->stats().interface_dropped);
}

bool hasCapturePrivileges() {
  if (::geteuid() == 0) return true;
  // CAP_NET_RAW is capability bit 13 in the effective set.
  std::ifstream status("/proc/self/status");
  std::string line;
  while (std::getline(status, line)) {
    if (line.rfind("CapEff:", 0) == 0) {
      const auto caps = std::stoull(line.substr(7), nullptr, 16);
      return (caps & (1ULL << 13U)) != 0;
    }
  }
  return false;
}
