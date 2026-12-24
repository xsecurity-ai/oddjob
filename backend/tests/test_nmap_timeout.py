from app import nmaptimeout as n


def test_limits_follow_the_technique_and_a_tasks_own_wins():
    assert n.limit({}) == n.TCP_LIMIT and n.limit({"technique": "udp"}) == n.UDP_LIMIT
    assert n.limit({"timeout_seconds": 60}) == 60


def test_a_full_sweep_is_cut_into_slices_that_cover_every_port_once():
    parts = n.narrow({"targets": ["a.acme.example"], "ports": "1-65535"}, set())
    assert len(parts) == 4
    ports = [p for x in parts for _, a, b in n._ranges(x["ports"]) for p in range(a, b + 1)]
    assert ports == list(range(1, 65536))
    assert n.narrow({"targets": "a.acme.example", "extra": "-p- -T4"}, set())[0]["extra"] == "-T4"


def test_a_small_slice_is_not_cut_again():
    assert n.narrow({"targets": ["a.acme.example"], "ports": "1-4096"}, set()) == []
    assert n.narrow({"targets": ["a.acme.example"]}, set()) == []


def test_only_unfinished_hosts_are_queued_again():
    xml = ('<?xml version="1.0"?><nmaprun><hosthint><address addr="192.0.2.2"/></hosthint>'
           '<host><address addr="192.0.2.1" addrtype="ipv4"/></host><host><addr')
    fixed, done = n.salvage(xml)
    assert done == {"192.0.2.1"} and fixed.endswith("</nmaprun>\n")
    left = n.narrow({"targets": ["192.0.2.1", "192.0.2.2", "192.0.2.3"]}, done)
    assert left == [{"targets": ["192.0.2.2", "192.0.2.3"]}]
    assert n.salvage("<nmaprun><host><addr") == ("", set())


def test_a_host_appended_inside_an_unfinished_one_is_recovered_alone():
    xml = ('<nmaprun><host><address addr="192.0.2.1"/><po'
           '<host><address addr="2001:db8::1"/></host>\n')
    fixed, done = n.salvage(xml)
    assert done == {"2001:db8::1"} and "192.0.2.1" not in fixed


def test_both_target_keys_and_networks_keep_what_is_unfinished():
    left = n.narrow({"targets": ["a.acme.example"], "target": "b.acme.example"},
                    {"a.acme.example"})
    assert left == [{"targets": ["b.acme.example"]}]
    left = n.narrow({"targets": ["192.0.2.0/30"]}, {"192.0.2.0", "192.0.2.3"})
    assert left == [{"targets": ["192.0.2.1/32", "192.0.2.2/32"]}]
    halves = n.narrow({"targets": ["198.51.100.0/24"]}, set())
    assert [h["targets"] for h in halves] == [["198.51.100.0/25"], ["198.51.100.128/25"]]


def test_protocol_prefixes_survive_slicing():
    parts = n.narrow({"targets": ["a.acme.example"], "ports": "T:1-6000,U:1-6000"}, set())
    assert [x["ports"] for x in parts] == [
        "T:1-3000", "T:3001-6000", "U:1-3000", "U:3001-6000"]


def test_addresses_match_however_they_are_spelled_and_extra_ports_are_cut():
    left = n.narrow({"targets": ["[2001:0DB8::1]", "a.acme.example"]}, {"2001:db8::1"})
    assert left == [{"targets": ["a.acme.example"]}]
    for extra in ("-p 1-65535 -T4", "-p1-65535 -T4"):
        parts = n.narrow({"targets": ["a.acme.example"], "extra": extra}, set())
        assert len(parts) == 4 and {x["extra"] for x in parts} == {"-T4"}


def test_a_report_cut_inside_a_hosthint_still_parses():
    xml = ('<?xml version="1.0"?>\n<nmaprun scanner="nmap"><hosthint><status '
           'state="up"/><host><address addr="2001:db8::1"/></host>')
    out, names = n.salvage(xml)
    assert names == {"2001:db8::1"} and "hosthint" not in out


def test_a_bare_target_in_extra_is_not_lost():
    rest = n.narrow(
        {"targets": ["192.0.2.1"], "extra": "-sV 192.0.2.2 --exclude 192.0.2.9"},
        {"192.0.2.1"})
    assert rest == [{"targets": ["192.0.2.2"], "extra": "-sV --exclude 192.0.2.9"}]


def test_flag_values_and_padded_targets_are_not_scanned():
    rest = n.narrow({"targets": [" 192.0.2.1 ", "192.0.2.2", " "],
                     "extra": "-script ssl-cert.nse --stylesheet https://x.acme.example/a.xsl"},
                    {"192.0.2.1"})
    assert rest == [{"targets": ["192.0.2.2"],
                     "extra": "-script ssl-cert.nse --stylesheet https://x.acme.example/a.xsl"}]


def test_a_report_declaring_an_entity_is_refused():
    xml = ('<nmaprun><scaninfo a="&x;"/><host><address addr="192.0.2.1"/></host>')
    assert n.salvage(xml) == ("", set())


def test_udp_in_extra_gets_the_udp_limit():
    for extra in ("-sU --top-ports 500", "-sSU"):
        assert n.limit({"extra": extra}) == n.UDP_LIMIT
    assert n.limit({"extra": "-sS --source-port 53"}) == n.TCP_LIMIT


def test_two_families_are_two_runs():
    assert n.legs({"targets": ["192.0.2.1", "2001:db8::1"]}) == 2
    assert n.legs({"targets": ["192.0.2.1", "a.acme.example"]}) == 1


def test_timing_values_are_not_targets():
    args = {"targets": ["192.0.2.1", "192.0.2.2"], "extra": "--scan-delay 0.5s -T4"}
    assert all(a["extra"] == args["extra"] for a in n.narrow(args, set()))
