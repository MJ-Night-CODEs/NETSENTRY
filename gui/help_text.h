#pragma once
#include <QString>
#include <QVector>

// Plain-language explanations for people new to packet analysis.
namespace help {

// What a display-filter field (or protocol name) means, e.g. "ip.ttl" or "tcp".
// Empty when there is nothing useful to say.
QString field(const QString& fieldName);

// Field name at the start of a filter expression such as "ip.ttl == 64".
QString fieldOfFilter(const QString& filter);

struct Rule {
  QString title;     // short, friendly name ("Port scan")
  QString meaning;   // what it means in plain words
  QString nextStep;  // the first thing to do
};
// Explanation for a NetSentry detection rule id such as "tcp_port_sweep".
Rule rule(const QString& ruleId);

// Tooltip for a packet-list column (PacketModel::Column).
QString column(int column);

struct Term {
  QString term;
  QString definition;
};
const QVector<Term>& glossary();

}  // namespace help
