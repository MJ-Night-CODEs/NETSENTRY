#pragma once
#include "netsentry/filter.hpp"
#include "netsentry/session.hpp"
#include <QAbstractTableModel>
#include <atomic>
#include <memory>
#include <vector>

class PacketModel : public QAbstractTableModel {
  Q_OBJECT
 public:
  enum Column { No, Time, Source, Destination, Protocol, Length, Info, ColumnCount };
  enum TimeFormat { SinceStart, SincePrevious, SincePreviousDisplayed, TimeOfDay, DateAndTime, UtcDateAndTime, Epoch };
  enum Roles { FrameRole = Qt::UserRole + 1, SeverityRole };

  explicit PacketModel(QObject* parent = nullptr);
  void setSession(std::shared_ptr<netsentry::CaptureSession> session);
  std::shared_ptr<netsentry::CaptureSession> session() const { return session_; }

  // Pulls frames appended to the session since the last call.
  void refresh();
  // Applies a compiled display filter in the background.
  void applyFilter(const netsentry::DisplayFilter& filter);
  bool filtering() const { return filtering_; }
  const netsentry::DisplayFilter& filter() const { return filter_; }

  std::size_t frameAt(int row) const { return rows_[static_cast<std::size_t>(row)]; }
  int rowOfFrame(std::size_t frame) const;          // -1 when not displayed
  int nearestRowOfFrame(std::size_t frame) const;   // closest displayed row
  std::size_t displayedCount() const { return rows_.size(); }

  void setTimeFormat(TimeFormat format);
  TimeFormat timeFormat() const { return timeFormat_; }
  void setColorize(bool on);
  bool colorize() const { return colorize_; }
  void setResolveNames(bool on);
  bool resolveNames() const { return resolveNames_; }
  void themeChanged();
  QString timeText(std::size_t frame, int row) const;

  int rowCount(const QModelIndex& parent = {}) const override;
  int columnCount(const QModelIndex& parent = {}) const override;
  QVariant data(const QModelIndex& index, int role) const override;
  QVariant headerData(int section, Qt::Orientation orientation, int role) const override;
  void sort(int column, Qt::SortOrder order) override;

 signals:
  void filterProgress(int percent);
  void filterFinished(qint64 milliseconds);
  void rowsAdded();

 private:
  void finishFilter(int generation, std::vector<std::uint32_t> rows, std::size_t scanned, qint64 ms);
  bool lessThan(std::uint32_t a, std::uint32_t b, int column) const;

  std::shared_ptr<netsentry::CaptureSession> session_;
  std::vector<std::uint32_t> rows_;
  std::size_t scanned_{0};
  netsentry::DisplayFilter filter_;
  bool filtering_{false};
  std::shared_ptr<std::atomic<int>> generation_;
  int sortColumn_{-1};
  Qt::SortOrder sortOrder_{Qt::AscendingOrder};
  TimeFormat timeFormat_{SinceStart};
  bool colorize_{true};
  bool resolveNames_{false};
};
