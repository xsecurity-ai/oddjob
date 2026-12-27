"""Ghosts with IPv6 on AWS: a network of Oddjob's own, made once, and the
operator's never changed. A fake EC2; no account is called."""
import pytest

from app.cloudaws import GHOST_INBOUND_PORTS, AwsFleet, CloudError

SIX = "2001:db8:0:%x00::/56"


def tags(spec):
    return {t["Key"]: t["Value"] for t in spec[0]["Tags"]}


class Ec2:
    """Only what `prepare_ipv6` and `open_ipv6` call."""

    def __init__(self):
        self.vpcs, self.subnets, self.gws, self.tables = {}, {}, {}, {}
        self.groups = {"sg-1": []}
        self.made, self.zones = [], ["us-east-1b", "us-east-1c"]
        self.fail = None

    def make(self, what):
        if self.fail == what:
            self.fail = None
            raise RuntimeError(f"{what} refused")
        self.made.append(what)
        return f"{what}-{len(self.made)}"

    @staticmethod
    def match(rows, filters):
        want = {f["Name"]: f["Values"] for f in filters}
        return [r for r in rows if all(
            (r["tags"].get(k[4:]) if k.startswith("tag:") else r["VpcId"]) in v
            for k, v in want.items())]

    def describe_vpcs(self, Filters):
        rows = self.match(self.vpcs.values(), Filters)
        for r in rows:              # assigned between one look and the next
            r["Ipv6CidrBlockAssociationSet"] = [
                {"Ipv6CidrBlock": SIX % 1, "Ipv6CidrBlockState": {"State": "associated"}}]
        return {"Vpcs": rows}

    def create_vpc(self, CidrBlock, AmazonProvidedIpv6CidrBlock, TagSpecifications):
        i = self.make("vpc")
        self.vpcs[i] = {"VpcId": i, "tags": tags(TagSpecifications)}
        return {"Vpc": dict(self.vpcs[i])}

    def describe_internet_gateways(self, Filters):
        return {"InternetGateways": self.match(self.gws.values(), Filters)}

    def create_internet_gateway(self, TagSpecifications):
        i = self.make("gateway")
        self.gws[i] = {"InternetGatewayId": i, "tags": tags(TagSpecifications),
                       "Attachments": []}
        return {"InternetGateway": self.gws[i]}

    def attach_internet_gateway(self, InternetGatewayId, VpcId):
        self.make("attach")
        self.gws[InternetGatewayId]["Attachments"].append({"VpcId": VpcId})

    def describe_instance_type_offerings(self, LocationType, Filters):
        return {"InstanceTypeOfferings": [{"Location": z} for z in self.zones]}

    def describe_subnets(self, SubnetIds=None, Filters=None):
        if SubnetIds:
            return {"Subnets": [self.subnets[i] for i in SubnetIds]}
        return {"Subnets": self.match(self.subnets.values(), Filters)}

    def create_subnet(self, TagSpecifications, **kw):
        i = self.make("subnet")
        self.subnets[i] = {"SubnetId": i, "tags": tags(TagSpecifications), **kw}
        return {"Subnet": self.subnets[i]}

    def describe_route_tables(self, Filters):
        return {"RouteTables": self.match(self.tables.values(), Filters)}

    def create_route_table(self, VpcId, TagSpecifications):
        i = self.make("table")
        self.tables[i] = {"RouteTableId": i, "VpcId": VpcId, "Routes": [],
                          "Associations": [], "tags": tags(TagSpecifications)}
        return {"RouteTable": self.tables[i]}

    def create_route(self, RouteTableId, GatewayId, **dest):
        self.make("route")
        self.tables[RouteTableId]["Routes"].append(dest)

    def associate_route_table(self, RouteTableId, SubnetId):
        self.make("associate")
        self.tables[RouteTableId]["Associations"].append({"SubnetId": SubnetId})

    def describe_security_groups(self, Filters):
        return {"SecurityGroups": [{"IpPermissions": self.groups["sg-1"]}]}

    def authorize_security_group_ingress(self, GroupId, IpPermissions):
        self.groups[GroupId] += IpPermissions


def fleet(ec2):
    return AwsFleet(region="us-east-1", ec2=ec2, sleep=lambda s: None)


def ask(f, **kw):
    return f.prepare_ipv6(**{"subnet_id": None, "security_group_id": None,
                             "instance_type": "t3.small", **kw})


def test_own_network_is_made_once_and_routed():
    ec2 = Ec2()
    plan = ask(fleet(ec2))
    sub = ec2.subnets[plan["subnet_id"]]
    assert sub["AvailabilityZone"] == "us-east-1b"
    assert sub["Ipv6CidrBlock"] == "2001:db8:0:100::/64"
    table, = ec2.tables.values()
    assert {tuple(r.items())[0] for r in table["Routes"]} == {
        ("DestinationCidrBlock", "0.0.0.0/0"), ("DestinationIpv6CidrBlock", "::/0")}
    before = list(ec2.made)
    assert ask(fleet(ec2)) == plan
    assert ec2.made == before
    # A type offered in another zone only: one more subnet, no second network.
    ec2.zones = ["us-east-1d"]
    other = ec2.subnets[ask(fleet(ec2))["subnet_id"]]
    assert other["CidrBlock"] == "10.77.16.0/20"
    assert other["Ipv6CidrBlock"] == "2001:db8:0:101::/64"
    assert ec2.made.count("vpc") == ec2.made.count("table") == 1


@pytest.mark.parametrize("step", ["gateway", "attach", "subnet", "table", "route",
                                  "associate"])
def test_a_half_made_network_is_finished_by_the_next_launch(step):
    ec2 = Ec2()
    ec2.fail = step
    with pytest.raises(RuntimeError):
        ask(fleet(ec2))
    ask(fleet(ec2))
    assert {s: ec2.made.count(s) for s in set(ec2.made)} == {
        "vpc": 1, "gateway": 1, "attach": 1, "subnet": 1, "table": 1, "route": 2,
        "associate": 1}


def test_the_operators_network_is_used_or_refused_never_changed():
    ec2 = Ec2()
    ec2.subnets = {"subnet-4": {"SubnetId": "subnet-4"}, "subnet-6": {
        "SubnetId": "subnet-6", "Ipv6CidrBlockAssociationSet": [
            {"Ipv6CidrBlock": SIX % 2, "Ipv6CidrBlockState": {"State": "associated"}}]}}
    assert ask(fleet(ec2), subnet_id="subnet-6")["subnet_id"] == "subnet-6"
    with pytest.raises(CloudError, match="no IPv6 range"):
        ask(fleet(ec2), subnet_id="subnet-4")
    # Their group is in a VPC of theirs: not swapped for a wider one.
    with pytest.raises(CloudError, match="security group"):
        ask(fleet(ec2), security_group_id="sg-theirs")
    assert ec2.made == []


def test_inbound_opens_the_same_ports_once():
    ec2 = Ec2()
    for _ in range(2):
        fleet(ec2).open_ipv6(GHOST_INBOUND_PORTS, group="sg-1")
    rules = ec2.groups["sg-1"]
    assert sorted(r["FromPort"] for r in rules) == sorted(GHOST_INBOUND_PORTS)
    assert all(r["IpProtocol"] == "tcp" and r["FromPort"] == r["ToPort"]
               and [x["CidrIpv6"] for x in r["Ipv6Ranges"]] == ["::/0"] for r in rules)
