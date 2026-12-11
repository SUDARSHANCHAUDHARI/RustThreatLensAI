use colored::Colorize;
use threatlens::detector::Severity;
use threatlens::report::{RiskLevel, ThreatReport};

/// Log lines come from whoever wrote the log (e.g. an SSH username), so escape
/// control characters before they reach the terminal (no ANSI/OSC injection).
fn clean(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

pub fn print(report: &ThreatReport) {
    println!("\n{}", "ThreatLens Report".bold().underline());
    println!("{} {}", "File:".bold(), clean(&report.file));
    println!("{} {}", "Log Type:".bold(), report.log_type);
    println!("{} {}", "Total Events:".bold(), report.total_events);

    let risk_colored = match report.risk_level {
        RiskLevel::Low => report.risk_level.to_string().green(),
        RiskLevel::Medium => report.risk_level.to_string().yellow(),
        RiskLevel::High => report.risk_level.to_string().red(),
        RiskLevel::Critical => report.risk_level.to_string().red().bold(),
    };
    println!("{} {}", "Risk:".bold(), risk_colored);
    println!("{} {}", "Summary:".bold(), report.summary);

    if report.findings.is_empty() {
        println!("\n{}", "No threats found.".green());
        return;
    }

    println!("\n{}", "Findings:".bold());
    for finding in &report.findings {
        let sev = match finding.severity {
            Severity::Low => finding.rule.yellow(),
            Severity::Medium => finding.rule.yellow(),
            Severity::High => finding.rule.red(),
            Severity::Critical => finding.rule.red().bold(),
        };
        println!("  {} — {}", sev, clean(&finding.description));
        for evidence in finding.evidence.iter().take(2) {
            println!("    {}", clean(evidence).dimmed());
        }
    }
    println!();
}

#[cfg(test)]
mod tests {
    use super::clean;

    #[test]
    fn clean_escapes_terminal_control_sequences() {
        assert_eq!(
            clean("user \x1b[2J\x1b]0;pwned\x07 x"),
            "user \\u{1b}[2J\\u{1b}]0;pwned\\u{7} x"
        );
        assert_eq!(clean("a\rb\nc"), "a\\rb\\nc");
        assert_eq!(
            clean("Failed password for root — ok"),
            "Failed password for root — ok"
        );
    }
}
