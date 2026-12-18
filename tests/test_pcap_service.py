from purple_recon.core import pcap_service


def test_perform_pcap_analysis(monkeypatch):

    monkeypatch.setattr(
        pcap_service,
        "analyze_pcap",
        lambda path: "fake tshark output"
    )

    monkeypatch.setattr(
        pcap_service,
        "parse_tshark_output",
        lambda output: [{"src_ip": "192.168.1.10"}]
    )

    monkeypatch.setattr(
        pcap_service,
        "detect_scan_patterns",
        lambda packets: [{"type": "SYN Scan"}]
    )

    monkeypatch.setattr(
        pcap_service,
        "build_pcap_report",
        lambda path, packets, findings: {"status": "completed"}
    )

    monkeypatch.setattr(
        pcap_service,
        "save_json",
        lambda data, target, name: f"output/{name}.json"
    )

    result = pcap_service.perform_pcap_analysis("sample.pcapng")

    assert result is not None
    assert len(result["packets"]) == 1
    assert result["findings"][0]["type"] == "SYN Scan"
    assert result["report"]["status"] == "completed"
    assert result["files"]["packets"] == "output/pcap_packets.json"


def test_perform_pcap_analysis_without_data(monkeypatch):

    monkeypatch.setattr(
        pcap_service,
        "analyze_pcap",
        lambda path: None
    )

    result = pcap_service.perform_pcap_analysis("empty.pcapng")

    assert result is None