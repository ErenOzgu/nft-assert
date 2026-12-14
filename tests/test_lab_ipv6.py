"""The lab's IPv6 addressing. The commands are recorded, so this runs without root; the live test is in test_live."""

from __future__ import annotations

import subprocess

from nft_assert import lab
from nft_assert import spec as S

from .conftest import TWO_ZONES, make_spec

DUAL = TWO_ZONES.replace('iface = "ea"', 'iface = "ea"\nsubnet6 = "fd00:a::/64"')


def build_commands(tmp_path, zones, monkeypatch):
    spec = S.load(make_spec(tmp_path, "flush ruleset\n", zones=zones))
    seen: list[list[str]] = []

    def fake_run(argv, **kw):
        seen.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(lab, "run", fake_run)
    lb = lab.Lab(spec, prefix="nftatest-")
    lb._build()
    return seen


def test_zone_addresses_are_the_first_two_of_subnet6(tmp_path):
    spec = S.load(make_spec(tmp_path, "", zones=DUAL))
    a, b = spec.zones["a"], spec.zones["b"]
    assert (str(a.fw_ip6), str(a.host_ip6)) == ("fd00:a::1", "fd00:a::2")
    assert b.fw_ip6 is None and b.host_ip6 is None


def test_ipv6_stays_off_without_subnet6(tmp_path, monkeypatch):
    cmds = build_commands(tmp_path, TWO_ZONES, monkeypatch)
    text = "\n".join(" ".join(c) for c in cmds)
    assert "ipv6" in text  # disable_ipv6=1 is still written
    assert "echo 0 > /proc/sys/net/ipv6/conf/all/disable_ipv6" not in text
    assert "fd00" not in text and " -6 " not in text


def test_subnet6_addresses_the_veth_pair_and_routes_the_host(tmp_path, monkeypatch):
    cmds = [" ".join(c) for c in build_commands(tmp_path, DUAL, monkeypatch)]
    fw, host = "nftatest-fw", "nftatest-z-a"
    assert f"ip -n {fw} addr add fd00:a::1/64 dev ea nodad" in cmds
    assert f"ip -n {host} addr add fd00:a::2/64 dev eth0 nodad" in cmds
    assert f"ip -n {host} -6 route add default via fd00:a::1" in cmds
    assert any("echo 1 > /proc/sys/net/ipv6/conf/all/forwarding" in c and fw in c for c in cmds)
    # IPv6 has to be switched on before the veth pairs are made, or they would be born with it off
    on = max(i for i, c in enumerate(cmds) if "echo 0 > /proc/sys/net/ipv6/conf/default/disable_ipv6" in c)
    first_veth = min(i for i, c in enumerate(cmds) if "type veth" in c)
    assert on < first_veth
    # the zone without subnet6 gets no IPv6 address
    assert not any("dev eb" in c and "fd00" in c for c in cmds)
