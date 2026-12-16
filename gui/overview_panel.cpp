#include "overview_panel.h"
#include "help_text.h"
#include "theme.h"
#include <QPointer>
#include <QTextBrowser>
#include <QUrl>
#include <QVBoxLayout>
#include <algorithm>
#include <map>
#include <set>
#include <thread>

struct OverviewPanel::Data {
  struct RuleGroup {
    std::string rule;
    netsentry::Severity severity{netsentry::Severity::note};
    std::uint64_t count{0}, first_frame{0};
    std::set<std::string> sources, targets;
  };
  netsentry::SessionTotals totals;
  std::vector<netsentry::Endpoint> endpoints;
  std::vector<RuleGroup> rules;
  std::uint64_t credential_packets{0}, first_credential{0};
  std::set<std::string> credential_servers;
  std::uint64_t tcp_packets{0}, problem_packets{0}, first_problem{0};
  std::set<std::uint32_t> problem_streams, tcp_streams;
  std::map<std::string, std::uint64_t> protocols;
  std::map<std::string, std::uint64_t> sites;  // name -> number of hosts that contacted it
};

namespace {
QString esc(const std::string& s) { return QString::fromStdString(s).toHtmlEscaped(); }
QString esc(const QString& s) { return s.toHtmlEscaped(); }
QString filterLink(const QString& filter, const QString& text) {
  return QStringLiteral("<a href=\"filter:%1\">%2</a>").arg(QString::fromLatin1(QUrl::toPercentEncoding(filter)), text);
}
QString frameLink(std::uint64_t frame, const QString& text) { return QStringLiteral("<a href=\"frame:%1\">%2</a>").arg(frame).arg(text); }
QString toolLink(const QString& tool, const QString& text) { return QStringLiteral("<a href=\"tool:%1\">%2</a>").arg(tool, text); }
QString addressFilterOf(const std::string& a) {
  const auto q = QString::fromStdString(a);
  if (q.count(':') == 5 && q.size() == 17) return QStringLiteral("eth.addr == %1").arg(q);
  return q.contains(':') ? QStringLiteral("ipv6.addr == %1").arg(q) : QStringLiteral("ip.addr == %1").arg(q);
}
QString protocolFamily(const std::string& p) {
  QString q = QString::fromStdString(p);
  if (q.startsWith("TLS") || q.startsWith("SSL")) return "TLS";
  if (q.startsWith("SSH")) return "SSH";
  if (q.startsWith("HTTP")) return "HTTP";
  return q;
}
QString protocolMeaning(const QString& family) {
  static const QHash<QString, QString> m = {
      {"TLS", QObject::tr("encrypted web and app traffic")}, {"HTTP", QObject::tr("unencrypted web traffic")}, {"DNS", QObject::tr("name lookups")},
      {"TCP", QObject::tr("connection control and acknowledgements")}, {"UDP", QObject::tr("other UDP data")}, {"ARP", QObject::tr("local address discovery")},
      {"ICMP", QObject::tr("ping and network error messages")}, {"ICMPv6", QObject::tr("IPv6 control messages")}, {"MDNS", QObject::tr("local device discovery")},
      {"SSDP", QObject::tr("smart-device discovery")}, {"DHCP", QObject::tr("automatic address assignment")}, {"NTP", QObject::tr("clock synchronisation")},
      {"QUIC", QObject::tr("encrypted HTTP/3 traffic")}, {"SSH", QObject::tr("encrypted remote login")}, {"IGMP", QObject::tr("multicast group membership")}};
  return m.value(family.toUpper() == "MDNS" ? "MDNS" : family);
}
QString duration(double s) {
  if (s < 1) return QObject::tr("less than a second");
  if (s < 120) return QObject::tr("%1 seconds").arg(qRound(s));
  if (s < 7200) return QObject::tr("%1 minutes").arg(qRound(s / 60));
  return QObject::tr("%1 hours").arg(s / 3600, 0, 'f', 1);
}
}  // namespace

OverviewPanel::OverviewPanel(QWidget* parent) : QWidget(parent), generation_(std::make_shared<std::atomic<int>>(0)) {
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  view_ = new QTextBrowser;
  view_->setOpenLinks(false);
  view_->setFrameShape(QFrame::NoFrame);
  connect(view_, &QTextBrowser::anchorClicked, this, &OverviewPanel::onLink);
  layout->addWidget(view_);
  setSession(nullptr, {});
}

void OverviewPanel::setSession(std::shared_ptr<netsentry::CaptureSession> session, const QString& sourceName) {
  session_ = std::move(session);
  source_ = sourceName;
  generation_->fetch_add(1);
  const auto& c = ui::colors();
  view_->setHtml(QStringLiteral("<div style='color:%1; margin:10px'>%2</div>").arg(c.muted.name(),
      session_ ? tr("Reading the capture…") : tr("Open a capture or start capturing, and a plain-language summary of what happened will appear here.")));
}

void OverviewPanel::onLink(const QUrl& url) {
  const auto scheme = url.scheme();
  const auto value = QUrl::fromPercentEncoding(url.path().toUtf8());
  if (scheme == "filter") emit applyFilter(value);
  else if (scheme == "frame") emit goToFrame(value.toULongLong());
  else if (scheme == "tool") emit openTool(value);
}

void OverviewPanel::refresh() {
  if (!session_) return;
  const int generation = generation_->fetch_add(1) + 1;
  auto session = session_;
  auto gen = generation_;
  QPointer<OverviewPanel> self(this);
  std::thread([self, session, gen, generation] {
    auto data = std::make_shared<Data>();
    data->totals = session->totals();
    data->endpoints = session->endpoints();
    std::map<std::string, std::size_t> ruleIndex;
    for (const auto& a : session->alerts()) {
      auto [it, inserted] = ruleIndex.try_emplace(a.finding.rule, data->rules.size());
      if (inserted) data->rules.push_back({a.finding.rule, a.severity, 0, a.frame, {}, {}});
      auto& g = data->rules[it->second];
      ++g.count;
      if (a.severity > g.severity) g.severity = a.severity;
      if (g.sources.size() < 8) g.sources.insert(a.finding.src);
      if (g.targets.size() < 8 && !a.finding.dst.empty()) g.targets.insert(a.finding.dst);
    }
    const std::size_t n = session->size();
    const auto ignore = static_cast<std::uint32_t>(netsentry::TcpAnalysis::keep_alive | netsentry::TcpAnalysis::keep_alive_ack | netsentry::TcpAnalysis::window_update);
    for (std::size_t i = 0; i < n; ++i) {
      if ((i & 8191U) == 0 && gen->load() != generation) return;
      const auto& e = session->entry(i);
      ++data->protocols[protocolFamily(e.protocol).toStdString()];
      if (e.tcp.stream != UINT32_MAX) {
        ++data->tcp_packets;
        data->tcp_streams.insert(e.tcp.stream);
        if (netsentry::tcp_analysis_is_problem(e.tcp.flags & ~ignore)) {
          if (!data->problem_packets) data->first_problem = i + 1;
          ++data->problem_packets;
          data->problem_streams.insert(e.tcp.stream);
        }
      }
      if (e.expert >= netsentry::Severity::warn) {
        const auto d = session->dissect(i, false);
        for (const auto& x : d.expert) {
          if (x.group == "Security" && (x.message.find("lear text") != std::string::npos || x.message.find("Authorization") != std::string::npos)) {
            if (!data->credential_packets) data->first_credential = i + 1;
            ++data->credential_packets;
            data->credential_servers.insert(e.dst);
            break;
          }
        }
      }
    }
    for (const auto& ep : data->endpoints)
      for (const auto& name : ep.server_names) ++data->sites[name];
    QMetaObject::invokeMethod(self.data(), [self, gen, generation, data] {
      if (!self || gen->load() != generation) return;
      self->render(*data);
    }, Qt::QueuedConnection);
  }).detach();
}

void OverviewPanel::render(const Data& d) {
  const auto& c = ui::colors();
  const auto& t = d.totals;
  const QString muted = c.muted.name();
  QString h;
  h += QStringLiteral("<style>a { color:%1; text-decoration:none; } h3 { margin:14px 0 4px 0; } p { margin:3px 0; } li { margin-bottom:6px; }</style>").arg(c.accent.name());
  h += QStringLiteral("<div style='margin:4px 6px'>");

  // --- In short
  const double secs = t.last_us > t.first_us ? static_cast<double>(t.last_us - t.first_us) / 1e6 : 0;
  std::size_t devices = 0;
  for (const auto& e : d.endpoints) if (QString::fromStdString(e.address).count(':') != 5 && e.address != "Broadcast") ++devices;
  std::vector<std::pair<std::uint64_t, std::string>> protos;
  for (const auto& [p, count] : d.protocols) protos.emplace_back(count, p);
  std::sort(protos.rbegin(), protos.rend());
  h += QStringLiteral("<h3 style='margin-top:4px'>%1</h3>").arg(tr("In short"));
  QString lead = tr("%1 of traffic: %2 packets (%3) involving %4 addresses.")
                     .arg(duration(secs), ui::formatCount(t.packets), ui::formatBytes(t.bytes)).arg(devices);
  if (!protos.empty() && t.packets) {
    const auto top = QString::fromStdString(protos.front().second);
    const auto meaning = protocolMeaning(top);
    lead += QLatin1Char(' ') + tr("Most packets are %1%2.").arg(esc(top), meaning.isEmpty() ? QString() : QStringLiteral(" (%1)").arg(meaning));
  }
  h += QStringLiteral("<p>%1</p>").arg(lead);

  // --- Health
  auto row = [&](const QColor& color, const QString& label, const QString& text) {
    h += QStringLiteral("<p style='margin:6px 0'><span style='color:%1'>●</span> <b>%2</b><br><span style='color:%3'>%4</span></p>").arg(color.name(), label, muted, text);
  };
  std::uint64_t high = 0, medium = 0;
  for (const auto& r : d.rules) (r.severity >= netsentry::Severity::error ? high : medium) += r.count;
  h += QStringLiteral("<h3>%1</h3>").arg(tr("Health check"));
  if (high) row(c.danger, tr("Security: needs attention"), tr("%1 serious and %2 other findings. See \"Look at these first\" below.").arg(high).arg(medium));
  else if (medium || d.credential_packets) row(c.warn, tr("Security: worth a look"), tr("%1 findings could be suspicious.").arg(medium + (d.credential_packets ? 1 : 0)));
  else row(c.ok, tr("Security: nothing suspicious found"), tr("NetSentry's detection rules did not flag anything."));
  const double problemShare = d.tcp_packets ? 100.0 * static_cast<double>(d.problem_packets) / static_cast<double>(d.tcp_packets) : 0;
  if (!d.tcp_packets) row(c.muted, tr("Connections: no TCP traffic"), tr("Nothing to rate."));
  else if (problemShare < 1.0) row(c.ok, tr("Connections: healthy"), tr("%1% of TCP packets show trouble (loss, retransmissions, full buffers).").arg(problemShare, 0, 'f', 1));
  else if (problemShare < 5.0) row(c.warn, tr("Connections: some trouble"), tr("%1% of TCP packets show trouble, in %2 of %3 connections. Users may notice slowness.").arg(problemShare, 0, 'f', 1).arg(d.problem_streams.size()).arg(d.tcp_streams.size()));
  else row(c.danger, tr("Connections: poor"), tr("%1% of TCP packets show trouble, in %2 of %3 connections. Expect slow or failing transfers.").arg(problemShare, 0, 'f', 1).arg(d.problem_streams.size()).arg(d.tcp_streams.size()));
  if (t.malformed || t.bad_checksums) row(c.warn, tr("Data integrity: some damaged packets"), tr("%1 malformed, %2 with bad checksums.").arg(t.malformed).arg(t.bad_checksums));
  else row(c.ok, tr("Data integrity: good"), tr("No malformed packets or bad checksums."));

  // --- Look at these first
  struct Item { int weight; QString html; };
  std::vector<Item> items;
  for (const auto& r : d.rules) {
    const auto info = help::rule(QString::fromStdString(r.rule));
    QStringList who;
    for (const auto& s : r.sources) who << esc(s);
    QString targets;
    if (!r.targets.empty()) {
      QStringList tl;
      for (const auto& s : r.targets) tl << esc(s);
      targets = tr(" → %1").arg(tl.join(", "));
    }
    const QColor color = ui::severityColor(r.severity);
    QString html = QStringLiteral("<span style='color:%1'>●</span> <b>%2</b> <span style='color:%3'>(%4 · %5)</span><br>%6<br><span style='color:%3'>%7%8</span><br><span style='color:%3'>%9</span><br>%10 &nbsp; %11")
                       .arg(color.name(), esc(info.title), muted, ui::severityLabel(r.severity), r.count == 1 ? tr("1 finding") : tr("%1 findings").arg(r.count),
                            esc(info.meaning), tr("Involves "), who.join(", ") + targets, esc(info.nextStep),
                            filterLink(QStringLiteral("netsentry.alert.rule == \"%1\"").arg(QString::fromStdString(r.rule)), tr("Show these packets")),
                            frameLink(r.first_frame, tr("Go to first")));
    items.push_back({r.severity >= netsentry::Severity::error ? 100 : 60, html});
  }
  if (d.credential_packets) {
    QStringList servers;
    for (const auto& s : d.credential_servers) servers << esc(s);
    items.push_back({90, QStringLiteral("<span style='color:%1'>●</span> <b>%2</b><br>%3<br><span style='color:%4'>%5</span><br>%6 &nbsp; %7")
                             .arg(c.warn.name(), tr("Passwords sent without encryption"),
                                  tr("%1 HTTP requests carried login credentials in readable form, to %2. Anyone on the network path could copy them.").arg(d.credential_packets).arg(servers.join(", ")),
                                  muted, tr("Switch that service to HTTPS and change the exposed password."),
                                  filterLink("http.authorization", tr("Show these packets")), frameLink(d.first_credential, tr("Go to first")))});
  }
  if (d.problem_packets) {
    items.push_back({problemShare >= 5 ? 80 : 30, QStringLiteral("<span style='color:%1'>●</span> <b>%2</b><br>%3<br><span style='color:%4'>%5</span><br>%6 &nbsp; %7 &nbsp; %8")
                                                      .arg(c.warn.name(), tr("Connection problems"),
                                                           tr("%1 packets show lost data, retransmissions, duplicate acknowledgements or full receive buffers, in %2 connections.").arg(d.problem_packets).arg(d.problem_streams.size()),
                                                           muted, tr("Retransmissions and duplicate ACKs point to packet loss; zero windows point to a slow application."),
                                                           filterLink("tcp.analysis.flags && !tcp.analysis.window_update && !tcp.analysis.keep_alive && !tcp.analysis.keep_alive_ack", tr("Show these packets")),
                                                           frameLink(d.first_problem, tr("Go to first")), toolLink("iograph", tr("See when it happened")))});
  }
  std::stable_sort(items.begin(), items.end(), [](const Item& a, const Item& b) { return a.weight > b.weight; });
  h += QStringLiteral("<h3>%1</h3>").arg(tr("Look at these first"));
  if (items.empty()) {
    h += QStringLiteral("<p style='color:%1'>%2</p>").arg(muted, tr("Nothing stands out. Browse the conversations to see who talked to whom."));
  } else {
    h += QStringLiteral("<ol style='margin-left:-20px'>");
    for (const auto& item : items) h += QStringLiteral("<li>%1</li>").arg(item.html);
    h += QStringLiteral("</ol>");
  }

  // --- Who is talking
  auto eps = d.endpoints;
  eps.erase(std::remove_if(eps.begin(), eps.end(), [](const netsentry::Endpoint& e) { return QString::fromStdString(e.address).count(':') == 5 || e.address == "Broadcast"; }), eps.end());
  std::sort(eps.begin(), eps.end(), [](const auto& a, const auto& b) { return a.tx_bytes + a.rx_bytes > b.tx_bytes + b.rx_bytes; });
  if (!eps.empty()) {
    h += QStringLiteral("<h3>%1</h3>").arg(tr("Busiest devices"));
    for (std::size_t i = 0; i < std::min<std::size_t>(5, eps.size()); ++i) {
      const auto& e = eps[i];
      const auto bytes = e.tx_bytes + e.rx_bytes;
      QString label = esc(e.address);
      if (!e.name.empty()) label += QStringLiteral(" <span style='color:%1'>(%2)</span>").arg(muted, esc(e.name));
      QString vendor;
      const auto v = netsentry::mac_vendor(e.mac);
      if (!v.empty()) vendor = QStringLiteral(" · %1").arg(esc(v));
      QString risk;
      if (e.risk >= 20) risk = QStringLiteral(" · <span style='color:%1'>%2</span>").arg((e.risk >= 50 ? c.danger : c.warn).name(), tr("risk %1").arg(e.risk));
      h += QStringLiteral("<p>%1<br><span style='color:%2'>%3 sent, %4 received%5%6</span></p>")
               .arg(filterLink(addressFilterOf(e.address), label), muted, ui::formatBytes(e.tx_bytes), ui::formatBytes(e.rx_bytes), vendor, risk);
      (void)bytes;
    }
    h += QStringLiteral("<p>%1 &nbsp; %2</p>").arg(toolLink("endpoints", tr("All devices and risk scores")), toolLink("conversations", tr("Who talked to whom")));
  }

  // --- Sites
  if (!d.sites.empty()) {
    h += QStringLiteral("<h3>%1</h3>").arg(tr("Sites and services contacted"));
    h += QStringLiteral("<p style='color:%1'>%2</p><p>").arg(muted, tr("Learned from DNS lookups, TLS server names and HTTP requests. Click a name to see its packets."));
    QStringList links;
    int shown = 0;
    for (const auto& [name, hosts] : d.sites) {
      if (++shown > 30) break;
      const auto q = QString::fromStdString(name);
      links << filterLink(QStringLiteral("dns.qry.name == \"%1\" || tls.handshake.extensions_server_name == \"%1\" || http.host == \"%1\"").arg(q), esc(q));
    }
    h += links.join(QStringLiteral(" &nbsp;·&nbsp; "));
    if (d.sites.size() > 30) h += QStringLiteral(" <span style='color:%1'>%2</span>").arg(muted, tr("and %1 more").arg(d.sites.size() - 30));
    h += QStringLiteral("</p>");
  }

  // --- Traffic mix
  if (!protos.empty() && t.packets) {
    h += QStringLiteral("<h3>%1</h3><table cellspacing='0' cellpadding='2' width='100%'>").arg(tr("What the traffic is"));
    for (std::size_t i = 0; i < std::min<std::size_t>(6, protos.size()); ++i) {
      const auto name = QString::fromStdString(protos[i].second);
      const double pct = 100.0 * static_cast<double>(protos[i].first) / static_cast<double>(t.packets);
      const auto meaning = protocolMeaning(name);
      h += QStringLiteral("<tr><td width='70'>%1</td><td align='right' width='48'>%2%</td><td style='color:%3'>&nbsp;%4</td></tr>")
               .arg(filterLink(name.toLower(), esc(name)), QString::number(pct, 'f', pct < 10 ? 1 : 0), muted, esc(meaning));
    }
    h += QStringLiteral("</table>");
  }

  // --- How to explore
  h += QStringLiteral("<h3>%1</h3>").arg(tr("How to explore"));
  h += QStringLiteral("<p style='color:%1'>%2</p>").arg(muted, tr("Click any packet: the line above its details explains it in plain words. Click a field in the details to see what it means. "
                                                               "Use the quick views under the filter bar for common questions."));
  h += QStringLiteral("<p>%1 &nbsp; %2</p>").arg(toolLink("tour", tr("Take the guided tour")), toolLink("glossary", tr("Networking terms explained")));
  h += QStringLiteral("</div>");
  view_->setHtml(h);
}
