#include "theme.h"
#include <QApplication>
#include <QFontDatabase>
#include <QLocale>
#include <QPalette>
#include <QStyleFactory>

namespace ui {
namespace {
Colors g_colors;

Colors darkColors() {
  Colors c;
  c.dark = true;
  c.window = QColor("#18212b");
  c.pane = QColor("#1e2833");
  c.raised = QColor("#26323f");
  c.border = QColor("#344250");
  c.text = QColor("#dce3ea");
  c.muted = QColor("#8b9aa9");
  c.accent = QColor("#3fa7d6");
  c.accentText = QColor("#0d1b26");
  c.warn = QColor("#f2a93b");
  c.danger = QColor("#e5484d");
  c.ok = QColor("#46b17b");
  c.chat = QColor("#6c8aa6");
  return c;
}

Colors lightColors() {
  Colors c;
  c.dark = false;
  c.window = QColor("#eef1f4");
  c.pane = QColor("#ffffff");
  c.raised = QColor("#f6f8fa");
  c.border = QColor("#c9d1d9");
  c.text = QColor("#1b2430");
  c.muted = QColor("#5b6876");
  c.accent = QColor("#1f78b4");
  c.accentText = QColor("#ffffff");
  c.warn = QColor("#b86e00");
  c.danger = QColor("#c62828");
  c.ok = QColor("#2e7d4f");
  c.chat = QColor("#4f6f8f");
  return c;
}
}  // namespace

const Colors& colors() { return g_colors; }

void applyTheme(QApplication& app, bool dark) {
  g_colors = dark ? darkColors() : lightColors();
  const auto& c = g_colors;
  app.setStyle(QStyleFactory::create("Fusion"));
  QPalette p;
  p.setColor(QPalette::Window, c.window);
  p.setColor(QPalette::WindowText, c.text);
  p.setColor(QPalette::Base, c.pane);
  p.setColor(QPalette::AlternateBase, c.raised);
  p.setColor(QPalette::Text, c.text);
  p.setColor(QPalette::Button, c.raised);
  p.setColor(QPalette::ButtonText, c.text);
  p.setColor(QPalette::Highlight, c.accent);
  p.setColor(QPalette::HighlightedText, c.accentText);
  p.setColor(QPalette::ToolTipBase, c.raised);
  p.setColor(QPalette::ToolTipText, c.text);
  p.setColor(QPalette::PlaceholderText, c.muted);
  p.setColor(QPalette::Link, c.accent);
  p.setColor(QPalette::Mid, c.border);
  p.setColor(QPalette::Dark, c.border.darker(130));
  p.setColor(QPalette::Light, c.raised.lighter(120));
  p.setColor(QPalette::Disabled, QPalette::Text, c.muted);
  p.setColor(QPalette::Disabled, QPalette::WindowText, c.muted);
  p.setColor(QPalette::Disabled, QPalette::ButtonText, c.muted);
  app.setPalette(p);

  const QString css = QStringLiteral(R"(
    QMainWindow::separator { background: %1; width: 1px; height: 1px; }
    QToolBar { background: %2; border: none; border-bottom: 1px solid %1; spacing: 2px; padding: 3px 4px; }
    QToolBar QToolButton { border: 1px solid transparent; border-radius: 4px; padding: 3px; }
    QToolBar QToolButton:hover { background: %3; border-color: %1; }
    QToolBar QToolButton:checked { background: %3; border-color: %4; }
    QStatusBar { background: %2; border-top: 1px solid %1; color: %5; }
    QStatusBar QLabel { color: %5; padding: 0 6px; }
    QSplitter::handle { background: %1; }
    QSplitter::handle:vertical { height: 3px; }
    QSplitter::handle:horizontal { width: 3px; }
    QHeaderView::section { background: %3; color: %6; border: none; border-right: 1px solid %1; border-bottom: 1px solid %1; padding: 3px 6px; }
    QDockWidget { titlebar-close-icon: none; }
    QDockWidget::title { background: %2; padding: 5px 8px; border-bottom: 1px solid %1; }
    QTabWidget::pane { border: none; border-top: 1px solid %1; }
    QTabBar::tab { background: transparent; color: %5; padding: 5px 12px; border: none; border-bottom: 2px solid transparent; }
    QTabBar::tab:selected { color: %6; border-bottom: 2px solid %4; }
    QTabBar::tab:hover { color: %6; }
    QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox { background: %7; border: 1px solid %1; border-radius: 4px; padding: 3px 6px; selection-background-color: %4; }
    QLineEdit:focus, QComboBox:focus, QSpinBox:focus { border-color: %4; }
    QLineEdit[filterState="valid"] { background: %8; border-color: %9; }
    QLineEdit[filterState="invalid"] { background: %10; border-color: %11; }
    QLineEdit[filterState="warning"] { background: WARNBG; border-color: WARNCOLOR; }
    QPushButton { background: %3; border: 1px solid %1; border-radius: 4px; padding: 4px 12px; }
    QPushButton:hover { border-color: %4; }
    QPushButton:default, QPushButton[primary="true"] { background: %4; color: %12; border-color: %4; }
    QPushButton:disabled { color: %5; }
    QToolTip { background: %3; color: %6; border: 1px solid %1; padding: 4px; }
    QMenu { background: %7; border: 1px solid %1; padding: 4px 0; }
    QMenu::item { padding: 4px 24px 4px 24px; }
    QMenu::item:selected { background: %4; color: %12; }
    QMenu::separator { height: 1px; background: %1; margin: 4px 8px; }
    QMenuBar { background: %2; border-bottom: 1px solid %1; }
    QMenuBar::item:selected { background: %3; }
    QProgressBar { background: %3; border: 1px solid %1; border-radius: 3px; text-align: center; max-height: 12px; }
    QProgressBar::chunk { background: %4; border-radius: 2px; }
    QLabel[role="heading"] { font-size: 15pt; font-weight: 600; color: %6; }
    QLabel[role="subheading"] { font-weight: 600; color: %6; }
    QLabel[role="muted"] { color: %5; }
    QFrame[role="insight"] { background: %3; border: none; border-left: 3px solid %4; }
    QFrame[role="insight"][severity="warn"] { border-left-color: WARNCOLOR; }
    QFrame[role="insight"][severity="error"] { border-left-color: DANGERCOLOR; }
    QFrame[role="card"] { background: %7; border: 1px solid %1; border-radius: 6px; }
    QLabel[role="fieldHelp"] { background: %3; color: %6; border: none; border-top: 1px solid %1; }
    QWidget#quickViews { background: %2; border-bottom: 1px solid %1; }
    QWidget#quickViews QToolButton { background: transparent; border: 1px solid %1; border-radius: 11px; padding: 2px 10px; }
    QWidget#quickViews QToolButton:hover { border-color: %4; color: %4; }
  )")
                          .arg(c.border.name(), c.window.name(), c.raised.name(), c.accent.name(), c.muted.name(), c.text.name(), c.pane.name())
                          .arg(c.dark ? QColor("#1f3a2c").name() : QColor("#e3f6e8").name(), c.ok.name(),
                               c.dark ? QColor("#46242a").name() : QColor("#fde3e3").name(), c.danger.name(), c.accentText.name());
  app.setStyleSheet(QString(css)
                        .replace(QStringLiteral("WARNBG"), c.dark ? QStringLiteral("#3d3220") : QStringLiteral("#fdf1dc"))
                        .replace(QStringLiteral("WARNCOLOR"), c.warn.name())
                        .replace(QStringLiteral("DANGERCOLOR"), c.danger.name()));
}

QColor severityColor(netsentry::Severity severity) {
  const auto& c = g_colors;
  switch (severity) {
    case netsentry::Severity::error: return c.danger;
    case netsentry::Severity::warn: return c.warn;
    case netsentry::Severity::note: return c.accent;
    case netsentry::Severity::chat: return c.chat;
    default: return c.muted;
  }
}

QString severityLabel(netsentry::Severity severity) {
  switch (severity) {
    case netsentry::Severity::error: return QStringLiteral("High");
    case netsentry::Severity::warn: return QStringLiteral("Medium");
    case netsentry::Severity::note: return QStringLiteral("Low");
    case netsentry::Severity::chat: return QStringLiteral("Info");
    default: return QStringLiteral("None");
  }
}

QFont monoFont(int pointSize) {
  QFont f;
  const auto families = QFontDatabase::families();
  for (const char* name : {"Ubuntu Sans Mono", "Ubuntu Mono", "DejaVu Sans Mono", "Noto Sans Mono"}) {
    if (families.contains(QString::fromLatin1(name))) {
      f = QFont(QString::fromLatin1(name));
      break;
    }
  }
  if (f.family().isEmpty()) f = QFontDatabase::systemFont(QFontDatabase::FixedFont);
  f.setStyleHint(QFont::Monospace);
  f.setPointSize(pointSize > 0 ? pointSize : QApplication::font().pointSize());
  return f;
}

QString formatBytes(quint64 bytes) {
  return QLocale().formattedDataSize(static_cast<qint64>(bytes), 1, QLocale::DataSizeSIFormat);
}

QString formatCount(quint64 count) { return QLocale().toString(static_cast<qulonglong>(count)); }

}  // namespace ui
