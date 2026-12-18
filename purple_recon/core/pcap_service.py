from purple_recon.recon.tshark import analyze_pcap
from purple_recon.parsers.pcap_parser import parse_tshark_output
from purple_recon.analysis.scan_detector import detect_scan_patterns
from purple_recon.reporting.pcap_report_builder import build_pcap_report
from purple_recon.utils.output_manager import save_json


def perform_pcap_analysis(pcap_path):
    """
    Execute the complete PurpleRecon PCAP analysis workflow.

    Returns structured analysis results for CLI and web applications.
    """

    raw_output = analyze_pcap(pcap_path)

    if not raw_output:
        return None

    packets = parse_tshark_output(raw_output)

    findings = detect_scan_patterns(packets)

    pcap_report = build_pcap_report(
        pcap_path,
        packets,
        findings
    )

    # Save analysis results.
    pcap_data_filepath = save_json(
        packets,
        "pcap",
        "pcap_packets"
    )

    pcap_findings_filepath = save_json(
        findings,
        "pcap",
        "pcap_findings"
    )

    pcap_report_filepath = save_json(
        pcap_report,
        "pcap",
        "pcap_report"
    )

    return {
        "packets": packets,
        "findings": findings,
        "report": pcap_report,
        "files": {
            "packets": pcap_data_filepath,
            "findings": pcap_findings_filepath,
            "report": pcap_report_filepath
        }
    }