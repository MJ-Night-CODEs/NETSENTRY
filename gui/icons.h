#pragma once
#include <QIcon>
#include <QString>

namespace ui {
// Vector icons drawn with QPainter in the current theme colours.
// Names: start stop restart options open save close reload find prev next first last
// goto autoscroll colorize zoomin zoomout zoomreset resize threat expert apply clear
// bookmark follow stats graph app
QIcon icon(const QString& name);
void clearIconCache();
}  // namespace ui
