from app import nmaptimeout as n


def test_limits_follow_the_technique_and_a_tasks_own_wins():
    assert n.limit({}) == n.TCP_LIMIT and n.limit({"technique": "udp"}) == n.UDP_LIMIT
    assert n.limit({"timeout_seconds": 60}) == 60


def test_a_full_sweep_is_cut_into_slices_that_cover_every_port_once():
    parts = n.narrow({"targets": ["a.acme.example"], "ports": "1-65535"}, set())
    assert len(parts) == 4
    ports = [p for x in parts for a, b in n._ranges(x["ports"]) for p in range(a, b + 1)]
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
