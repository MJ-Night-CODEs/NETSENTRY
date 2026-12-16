#include "packet_model.h"
#include "help_text.h"
#include "theme.h"
#include <QDateTime>
#include <QElapsedTimer>
#include <QPointer>
#include <QTimeZone>
#include <algorithm>
#include <thread>

PacketModel::PacketModel(QObject* parent) : QAbstractTableModel(parent), generation_(std::make_shared<std::atomic<int>>(0)) {}

void PacketModel::setSession(std::shared_ptr<netsentry::CaptureSession> session) {
  beginResetModel();
  generation_->fetch_add(1);
  session_ = std::move(session);
  rows_.clear();
  scanned_ = 0;
  filtering_ = false;
  endResetModel();
  if (session_ && !filter_.empty()) applyFilter(filter_);
}

void PacketModel::refresh() {
  if (!session_ || filtering_) return;
  const std::size_t total = session_->size();
  if (total <= scanned_) return;
  // Bound the work done on the GUI thread per tick.
  const std::size_t end = filter_.empty() ? total : std::min(total, scanned_ + 20000);
  std::vector<std::uint32_t> added;
  added.reserve(end - scanned_);
  for (std::size_t i = scanned_; i < end; ++i)
    if (filter_.empty() || session_->matches(i, filter_)) added.push_back(static_cast<std::uint32_t>(i));
  scanned_ = end;
  if (added.empty()) return;
  if (sortColumn_ > 0 || (sortColumn_ == 0 && sortOrder_ == Qt::DescendingOrder)) {
    beginResetModel();
    rows_.insert(rows_.end(), added.begin(), added.end());
    const int col = sortColumn_;
    const auto order = sortOrder_;
    std::stable_sort(rows_.begin(), rows_.end(), [&](std::uint32_t a, std::uint32_t b) { return order == Qt::AscendingOrder ? lessThan(a, b, col) : lessThan(b, a, col); });
    endResetModel();
  } else {
    const int first = static_cast<int>(rows_.size());
    beginInsertRows({}, first, first + static_cast<int>(added.size()) - 1);
    rows_.insert(rows_.end(), added.begin(), added.end());
    endInsertRows();
  }
  emit rowsAdded();
}

void PacketModel::applyFilter(const netsentry::DisplayFilter& filter) {
  filter_ = filter;
  const int generation = generation_->fetch_add(1) + 1;
  if (!session_) return;
  if (filter_.empty()) {
    beginResetModel();
    const std::size_t total = session_->size();
    rows_.resize(total);
    for (std::size_t i = 0; i < total; ++i) rows_[i] = static_cast<std::uint32_t>(i);
    scanned_ = total;
    filtering_ = false;
    if (sortColumn_ >= 0) {
      const int col = sortColumn_;
      const auto order = sortOrder_;
      std::stable_sort(rows_.begin(), rows_.end(), [&](std::uint32_t a, std::uint32_t b) { return order == Qt::AscendingOrder ? lessThan(a, b, col) : lessThan(b, a, col); });
    }
    endResetModel();
    emit filterFinished(0);
    return;
  }
  filtering_ = true;
  auto session = session_;
  auto gen = generation_;
  const std::size_t total = session->size();
  QPointer<PacketModel> self(this);
  std::thread([self, session, gen, generation, total, filter]() {
    QElapsedTimer timer;
    timer.start();
    const unsigned workers = std::max(1U, std::min(16U, std::thread::hardware_concurrency()));
    std::vector<std::vector<std::uint32_t>> parts(workers);
    std::atomic<std::size_t> done{0};
    std::vector<std::thread> pool;
    const std::size_t chunk = (total + workers - 1) / std::max<unsigned>(1, workers);
    for (unsigned w = 0; w < workers; ++w) {
      pool.emplace_back([&, w] {
        const std::size_t from = w * chunk, to = std::min(total, from + chunk);
        for (std::size_t i = from; i < to; ++i) {
          if ((i & 4095U) == 0 && gen->load() != generation) return;
          if (session->matches(i, filter)) parts[w].push_back(static_cast<std::uint32_t>(i));
          if ((done.fetch_add(1) & 16383U) == 0 && total > 50000) {
            const int pct = static_cast<int>(done.load() * 100 / std::max<std::size_t>(1, total));
            QMetaObject::invokeMethod(self.data(), [self, pct] { if (self) emit self->filterProgress(pct); }, Qt::QueuedConnection);
          }
        }
      });
    }
    for (auto& t : pool) t.join();
    if (gen->load() != generation) return;
    std::vector<std::uint32_t> rows;
    for (auto& p : parts) rows.insert(rows.end(), p.begin(), p.end());
    const qint64 ms = timer.elapsed();
    QMetaObject::invokeMethod(self.data(), [self, generation, rows = std::move(rows), total, ms]() mutable {
      if (self) self->finishFilter(generation, std::move(rows), total, ms);
    }, Qt::QueuedConnection);
  }).detach();
}

void PacketModel::finishFilter(int generation, std::vector<std::uint32_t> rows, std::size_t scanned, qint64 ms) {
  if (generation != generation_->load()) return;
  beginResetModel();
  rows_ = std::move(rows);
  scanned_ = scanned;
  filtering_ = false;
  if (sortColumn_ >= 0) {
    const int col = sortColumn_;
    const auto order = sortOrder_;
    std::stable_sort(rows_.begin(), rows_.end(), [&](std::uint32_t a, std::uint32_t b) { return order == Qt::AscendingOrder ? lessThan(a, b, col) : lessThan(b, a, col); });
  }
  endResetModel();
  emit filterFinished(ms);
  refresh();
}

int PacketModel::rowOfFrame(std::size_t frame) const {
  if (sortColumn_ <= 0 && sortOrder_ == Qt::AscendingOrder) {
    const auto it = std::lower_bound(rows_.begin(), rows_.end(), static_cast<std::uint32_t>(frame));
    if (it != rows_.end() && *it == frame) return static_cast<int>(it - rows_.begin());
    return -1;
  }
  const auto it = std::find(rows_.begin(), rows_.end(), static_cast<std::uint32_t>(frame));
  return it == rows_.end() ? -1 : static_cast<int>(it - rows_.begin());
}

int PacketModel::nearestRowOfFrame(std::size_t frame) const {
  if (rows_.empty()) return -1;
  if (sortColumn_ <= 0 && sortOrder_ == Qt::AscendingOrder) {
    const auto it = std::lower_bound(rows_.begin(), rows_.end(), static_cast<std::uint32_t>(frame));
    if (it == rows_.end()) return static_cast<int>(rows_.size()) - 1;
    return static_cast<int>(it - rows_.begin());
  }
  const int exact = rowOfFrame(frame);
  return exact >= 0 ? exact : 0;
}

void PacketModel::setTimeFormat(TimeFormat format) {
  timeFormat_ = format;
  if (!rows_.empty()) emit dataChanged(index(0, Time), index(rowCount() - 1, Time));
}
void PacketModel::setColorize(bool on) {
  colorize_ = on;
  if (!rows_.empty()) emit dataChanged(index(0, 0), index(rowCount() - 1, ColumnCount - 1));
}
void PacketModel::setResolveNames(bool on) {
  resolveNames_ = on;
  if (!rows_.empty()) emit dataChanged(index(0, Source), index(rowCount() - 1, Destination));
}
void PacketModel::themeChanged() {
  if (!rows_.empty()) emit dataChanged(index(0, 0), index(rowCount() - 1, ColumnCount - 1));
}

int PacketModel::rowCount(const QModelIndex& parent) const { return parent.isValid() ? 0 : static_cast<int>(rows_.size()); }
int PacketModel::columnCount(const QModelIndex& parent) const { return parent.isValid() ? 0 : ColumnCount; }

QString PacketModel::timeText(std::size_t frame, int row) const {
  const auto& e = session_->entry(frame);
  const auto first = session_->entry(0).timestamp_us;
  auto seconds = [](std::int64_t us) { return QString::number(static_cast<double>(us) / 1e6, 'f', 6); };
  switch (timeFormat_) {
    case SinceStart: return seconds(static_cast<std::int64_t>(e.timestamp_us - first));
    case SincePrevious: return seconds(frame ? static_cast<std::int64_t>(e.timestamp_us - session_->entry(frame - 1).timestamp_us) : 0);
    case SincePreviousDisplayed: {
      if (row <= 0) return seconds(0);
      return seconds(static_cast<std::int64_t>(e.timestamp_us - session_->entry(rows_[static_cast<std::size_t>(row - 1)]).timestamp_us));
    }
    case TimeOfDay: return QDateTime::fromMSecsSinceEpoch(static_cast<qint64>(e.timestamp_us / 1000)).toString("HH:mm:ss.") + QString::number(e.timestamp_us % 1000000).rightJustified(6, '0');
    case DateAndTime: return QDateTime::fromMSecsSinceEpoch(static_cast<qint64>(e.timestamp_us / 1000)).toString("yyyy-MM-dd HH:mm:ss.") + QString::number(e.timestamp_us % 1000000).rightJustified(6, '0');
    case UtcDateAndTime: return QDateTime::fromMSecsSinceEpoch(static_cast<qint64>(e.timestamp_us / 1000), QTimeZone::UTC).toString("yyyy-MM-dd HH:mm:ss.") + QString::number(e.timestamp_us % 1000000).rightJustified(6, '0');
    case Epoch: return QString::number(static_cast<double>(e.timestamp_us) / 1e6, 'f', 6);
  }
  return {};
}

QVariant PacketModel::data(const QModelIndex& index, int role) const {
  if (!session_ || !index.isValid() || index.row() >= static_cast<int>(rows_.size())) return {};
  const std::size_t frame = rows_[static_cast<std::size_t>(index.row())];
  const auto& e = session_->entry(frame);
  switch (role) {
    case Qt::DisplayRole:
    case Qt::ToolTipRole:
      switch (index.column()) {
        case No: return static_cast<qulonglong>(frame + 1);
        case Time: return timeText(frame, index.row());
        case Source:
        case Destination: {
          const auto& addr = index.column() == Source ? e.src : e.dst;
          const auto& net = index.column() == Source ? e.net_src : e.net_dst;
          if (resolveNames_ && !net.empty()) {
            const auto name = session_->resolve(net);
            if (!name.empty()) return QString::fromStdString(name);
          }
          if (role == Qt::ToolTipRole && !net.empty()) {
            const auto name = session_->resolve(net);
            if (!name.empty()) return QString::fromStdString(addr + " (" + name + ")");
          }
          return QString::fromStdString(addr);
        }
        case Protocol: return QString::fromStdString(e.protocol);
        case Length: return static_cast<qulonglong>(e.original);
        case Info: return QString::fromStdString(e.info);
      }
      break;
    case Qt::TextAlignmentRole:
      if (index.column() == No || index.column() == Length) return QVariant(Qt::AlignRight | Qt::AlignVCenter);
      return QVariant(Qt::AlignLeft | Qt::AlignVCenter);
    case Qt::BackgroundRole: {
      if (e.marked.load(std::memory_order_relaxed)) return QColor(ui::colors().dark ? "#e9eef3" : "#11161c");
      if (!colorize_ || e.color_rule < 0) return {};
      const auto& rule = session_->coloring_rules()[static_cast<std::size_t>(e.color_rule)];
      return QColor::fromRgb(ui::colors().dark ? rule.bg_dark : rule.bg_light);
    }
    case Qt::ForegroundRole: {
      if (e.marked.load(std::memory_order_relaxed)) return QColor(ui::colors().dark ? "#11161c" : "#ffffff");
      if (!colorize_ || e.color_rule < 0) return {};
      const auto& rule = session_->coloring_rules()[static_cast<std::size_t>(e.color_rule)];
      return QColor::fromRgb(ui::colors().dark ? rule.fg_dark : rule.fg_light);
    }
    case Qt::DecorationRole:
      if (index.column() == No && (e.alert != netsentry::Severity::none || e.expert >= netsentry::Severity::warn)) {
        return ui::severityColor(e.alert != netsentry::Severity::none ? netsentry::Severity::error : e.expert);
      }
      break;
    case FrameRole: return static_cast<qulonglong>(frame);
    case SeverityRole: return static_cast<int>(e.alert != netsentry::Severity::none ? e.alert : e.expert);
    default: break;
  }
  return {};
}

QVariant PacketModel::headerData(int section, Qt::Orientation orientation, int role) const {
  if (orientation != Qt::Horizontal) return {};
  if (role == Qt::DisplayRole) {
    static const char* names[] = {"No.", "Time", "Source", "Destination", "Protocol", "Length", "Info"};
    return QString::fromLatin1(names[section]);
  }
  if (role == Qt::TextAlignmentRole) return QVariant(Qt::AlignLeft | Qt::AlignVCenter);
  if (role == Qt::ToolTipRole) return help::column(section);
  return {};
}

bool PacketModel::lessThan(std::uint32_t a, std::uint32_t b, int column) const {
  const auto& x = session_->entry(a);
  const auto& y = session_->entry(b);
  switch (column) {
    case No: return a < b;
    case Time: return x.timestamp_us < y.timestamp_us || (x.timestamp_us == y.timestamp_us && a < b);
    case Source: return x.src < y.src;
    case Destination: return x.dst < y.dst;
    case Protocol: return x.protocol < y.protocol;
    case Length: return x.original < y.original;
    case Info: return x.info < y.info;
  }
  return a < b;
}

void PacketModel::sort(int column, Qt::SortOrder order) {
  if (!session_) return;
  sortColumn_ = column;
  sortOrder_ = order;
  emit layoutAboutToBeChanged();
  std::stable_sort(rows_.begin(), rows_.end(), [&](std::uint32_t a, std::uint32_t b) { return order == Qt::AscendingOrder ? lessThan(a, b, column) : lessThan(b, a, column); });
  emit layoutChanged();
}
