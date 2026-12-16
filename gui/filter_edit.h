#pragma once
#include <QLineEdit>
#include <QStringList>

class QCompleter;
class QStringListModel;
class QToolButton;

// Display-filter entry: validates as you type (green/red), completes field
// names, keeps a history and a menu of saved filters.
class DisplayFilterEdit : public QLineEdit {
  Q_OBJECT
 public:
  explicit DisplayFilterEdit(QWidget* parent = nullptr);
  bool isValidFilter() const { return valid_; }
  QString errorText() const { return error_; }
  void rememberApplied(const QString& text);
  QToolButton* bookmarkButton() const { return bookmarks_; }

 signals:
  void applyRequested(const QString& text);
  void validityChanged(bool valid, const QString& error);

 protected:
  void keyPressEvent(QKeyEvent* event) override;

 private:
  void validate();
  void updateCompletions();
  void insertCompletion(const QString& completion);
  void rebuildBookmarks();
  QString currentToken(int* start = nullptr) const;

  QCompleter* completer_;
  QStringListModel* model_;
  QToolButton* bookmarks_;
  bool valid_{true};
  QString error_;
  QStringList history_;
};

// Capture (BPF) filter entry validated with libpcap.
class CaptureFilterEdit : public QLineEdit {
  Q_OBJECT
 public:
  explicit CaptureFilterEdit(QWidget* parent = nullptr);
  bool isValidFilter() const { return valid_; }

 private:
  void validate();
  bool valid_{true};
};
