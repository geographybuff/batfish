package org.batfish.grammar.cisco_asa;

import static org.batfish.datamodel.ConfigurationFormat.CISCO_ASA;
import static org.batfish.datamodel.matchers.AclLineMatchers.isExprAclLineThat;
import static org.batfish.datamodel.matchers.ExprAclLineMatchers.hasMatchCondition;
import static org.batfish.datamodel.matchers.HeaderSpaceMatchers.hasDstIps;
import static org.batfish.datamodel.matchers.HeaderSpaceMatchers.hasSrcIps;
import static org.batfish.datamodel.matchers.IpSpaceMatchers.containsIp;
import static org.batfish.datamodel.matchers.MatchHeaderSpaceMatchers.hasHeaderSpace;
import static org.batfish.datamodel.matchers.MatchHeaderSpaceMatchers.isMatchHeaderSpaceThat;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasKey;
import static org.hamcrest.Matchers.hasSize;

import com.google.common.collect.ImmutableList;
import com.google.common.collect.Iterables;
import java.io.File;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.stream.IntStream;
import org.batfish.datamodel.AclLine;
import org.batfish.datamodel.Configuration;
import org.batfish.datamodel.Flow;
import org.batfish.datamodel.Ip;
import org.batfish.datamodel.IpAccessList;
import org.batfish.datamodel.IpProtocol;
import org.batfish.datamodel.LineAction;
import org.batfish.main.Batfish;
import org.batfish.main.BatfishTestUtils;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class CiscoAsaAclTest {
  private static final String TESTCONFIGS_PREFIX = "org/batfish/grammar/cisco_asa/testconfigs/";

  @TempDir public File _folder;

  private Configuration parseConfig(String hostname) throws IOException {
    String[] names = new String[] {TESTCONFIGS_PREFIX + hostname};
    Map<String, Configuration> configs = BatfishTestUtils.parseTextConfigs(_folder, names);
    assertThat(configs, hasKey(hostname.toLowerCase()));
    Configuration c = configs.get(hostname.toLowerCase());
    assertThat(c.getConfigurationFormat(), equalTo(CISCO_ASA));
    return c;
  }

  @Test
  void testAclMasks() throws IOException {
    Configuration c = parseConfig("aclAsa");
    IpAccessList acl = c.getIpAccessLists().get("acl");
    AclLine line = Iterables.getOnlyElement(acl.getLines());

    ImmutableList.of("1.2.3.0", "1.2.3.255").stream()
        .map(Ip::parse)
        .forEach(ip ->
            assertThat(
                line,
                isExprAclLineThat(
                    hasMatchCondition(
                        isMatchHeaderSpaceThat(hasHeaderSpace(hasSrcIps(containsIp(ip))))))));
    ImmutableList.of("4.3.0.0", "4.3.255.255").stream()
        .map(Ip::parse)
        .forEach(ip ->
            assertThat(
                line,
                isExprAclLineThat(
                    hasMatchCondition(
                        isMatchHeaderSpaceThat(hasHeaderSpace(hasDstIps(containsIp(ip))))))));
  }

  /**
   * Returns the hosts among 10.0.1.1 - 10.0.1.{@code numHosts} to which {@code acl} permits SSH.
   */
  private static List<String> hostsPermittingSsh(Configuration c, IpAccessList acl, int numHosts) {
    return IntStream.rangeClosed(1, numHosts)
        .mapToObj(i -> "10.0.1." + i)
        .filter(host -> {
          Flow ssh =
              Flow.builder()
                  .setIngressNode(c.getHostname())
                  .setIpProtocol(IpProtocol.TCP)
                  .setSrcIp(Ip.parse("198.51.100.7"))
                  .setDstIp(Ip.parse(host))
                  .setSrcPort(50000)
                  .setDstPort(22)
                  .build();
          return acl.filter(ssh, null, c.getIpAccessLists(), c.getIpSpaces()).getAction()
              == LineAction.PERMIT;
        })
        .toList();
  }

  /** The log option of a line must not affect whether the line is kept. */
  @Test
  void testAclLog() throws IOException {
    String hostname = "asa-acl-log";
    Batfish batfish =
        BatfishTestUtils.getBatfishForTextConfigs(_folder, TESTCONFIGS_PREFIX + hostname);
    // Recover from unrecognized lines, as in production, instead of failing the parse.
    batfish.getSettings().setDisableUnrecognized(false);
    Configuration c = batfish.loadConfigurations(batfish.getSnapshot()).get(hostname);

    // Severity keywords, and an interval without a level: 10 deny lines, then permit ip any any
    IpAccessList acl = c.getIpAccessLists().get("ACL_LOG");
    assertThat(hostsPermittingSsh(c, acl, 10), empty());
    assertThat(acl.getLines(), hasSize(11));

    // Other forms: 5 deny lines, then permit ip any any
    IpAccessList aclNumeric = c.getIpAccessLists().get("ACL_LOG_NUMERIC");
    assertThat(hostsPermittingSsh(c, aclNumeric, 5), empty());
    assertThat(aclNumeric.getLines(), hasSize(6));
  }
}
