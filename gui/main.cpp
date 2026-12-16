#include "main_window.h"
#include "theme.h"
#include <QApplication>
#include <QCommandLineParser>
#include <QSettings>
#include <QTimer>

int main(int argc, char** argv) {
  QApplication app(argc, argv);
  QApplication::setApplicationName("NetSentry");
  QApplication::setOrganizationName("NetSentry");
  QApplication::setApplicationVersion(NETSENTRY_VERSION);
  QApplication::setDesktopFileName("netsentry-gui");

  QCommandLineParser parser;
  parser.setApplicationDescription("NetSentry — network traffic analyser with threat detection");
  parser.addHelpOption();
  parser.addVersionOption();
  parser.addPositionalArgument("file", "Capture file (PCAP or PCAPNG) to open.", "[file]");
  QCommandLineOption iface({"i", "interface"}, "Interface to capture from.", "name");
  QCommandLineOption start({"k", "start"}, "Start capturing immediately (with -i).");
  QCommandLineOption cfilter({"f", "capture-filter"}, "Capture filter (BPF syntax).", "filter");
  QCommandLineOption dfilter({"Y", "display-filter"}, "Display filter to apply.", "filter");
  QCommandLineOption theme("theme", "Colour theme: dark or light.", "theme");
  QCommandLineOption select("select", "Select this packet number after loading.", "frame");
  QCommandLineOption shot("screenshot", "Save a screenshot after loading and exit.", "png");
  QCommandLineOption shotDialog("screenshot-dialog", "Open this analysis window before the screenshot.", "name");
  shot.setFlags(QCommandLineOption::HiddenFromHelp);
  QCommandLineOption windowSize("window-size", "Initial window size, e.g. 1600x1000.", "WxH");
  shotDialog.setFlags(QCommandLineOption::HiddenFromHelp);
  windowSize.setFlags(QCommandLineOption::HiddenFromHelp);
  parser.addOptions({iface, start, cfilter, dfilter, theme, select, shot, shotDialog, windowSize});
  parser.process(app);

  QSettings settings;
  QString themeName = parser.isSet(theme) ? parser.value(theme) : settings.value("ui/theme", "dark").toString();
  ui::applyTheme(app, themeName != "light");

  MainWindow window;
  StartupOptions options;
  if (!parser.positionalArguments().isEmpty()) options.file = parser.positionalArguments().first();
  options.interfaceName = parser.value(iface);
  options.startCapture = parser.isSet(start) || (parser.isSet(iface) && options.file.isEmpty());
  options.captureFilter = parser.value(cfilter);
  options.displayFilter = parser.value(dfilter);
  options.selectFrame = parser.value(select).toLongLong();
  options.screenshot = parser.value(shot);
  options.screenshotDialog = parser.value(shotDialog);
  if (parser.isSet(windowSize)) {
    const auto parts = parser.value(windowSize).split('x');
    if (parts.size() == 2) window.resize(parts[0].toInt(), parts[1].toInt());
  }
  window.show();
  if (options.screenshotDialog == "modal" && !options.screenshot.isEmpty()) {
    // Screenshot whatever modal dialog is open (e.g. capture permission help).
    QTimer::singleShot(2500, &app, [path = options.screenshot, &window] {
      QWidget* target = QApplication::activeModalWidget();
      (target ? target : static_cast<QWidget*>(&window))->grab().save(path);
      QApplication::exit(0);
    });
    options.screenshot.clear();
  }
  window.startup(options);
  return QApplication::exec();
}
