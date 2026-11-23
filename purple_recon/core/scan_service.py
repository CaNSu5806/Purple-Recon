from purple_recon.recon.nmap import run_nmap
from purple_recon.parsers.nmap_parser import parse_nmap_xml
from purple_recon.generators.event_generator import generate_security_events
from purple_recon.analysis.risk_analyzer import analyze_risk
from purple_recon.analysis.attack_mapper import map_attack_context
from purple_recon.reporting.report_builder import build_report
from purple_recon.reporting.html_report import build_html_report
from purple_recon.utils.config_loader import load_config
from purple_recon.utils.output_manager import save_json, save_html


def perform_scan(target):
    """
    Execute the complete PurpleRecon reconnaissance workflow.

    Returns structured scan results for CLI and web applications.
    """

    config = load_config()

    xml_output = run_nmap(
        target,
        config["scanner"]
    )

    if not xml_output:
        return None

    scan_data = parse_nmap_xml(xml_output)

    events = generate_security_events(scan_data)
    risk_findings = analyze_risk(scan_data)
    attack_mappings = map_attack_context(scan_data)

    report = build_report(
        scan_data,
        events,
        risk_findings,
        attack_mappings
    )

    html_report = build_html_report(report)

    target_value = scan_data.get("target") or target

    scan_filepath = save_json(scan_data, target_value, "scan")
    events_filepath = save_json(events, target_value, "events")
    risk_filepath = save_json(risk_findings, target_value, "risk")
    attack_filepath = save_json(attack_mappings, target_value, "attack")
    report_filepath = save_json(report, target_value, "report")
    html_filepath = save_html(html_report, target_value)

    return {
        "scan": scan_data,
        "events": events,
        "risk_findings": risk_findings,
        "attack_mappings": attack_mappings,
        "report": report,
        "files": {
            "scan": scan_filepath,
            "events": events_filepath,
            "risk": risk_filepath,
            "attack": attack_filepath,
            "report": report_filepath,
            "html": html_filepath
        }
    }