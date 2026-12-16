#pragma once
#include "netsentry/dissect.hpp"
#include <QColor>
#include <QFont>
#include <QString>

class QApplication;

namespace ui {

struct Colors {
  bool dark{true};
  QColor window, pane, raised, border, text, muted, accent, accentText, warn, danger, ok, chat;
};

const Colors& colors();
void applyTheme(QApplication& app, bool dark);
QColor severityColor(netsentry::Severity severity);
QString severityLabel(netsentry::Severity severity);
QFont monoFont(int pointSize = 0);
QString formatBytes(quint64 bytes);
QString formatCount(quint64 count);

}  // namespace ui
