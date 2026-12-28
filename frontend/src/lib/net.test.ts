import { describe, expect, it } from "vitest";
import {
  isValidIp,
  validateCidr,
  validateFirewallComment,
  validateFirewallPort,
  validateIpOrCidr,
  validateUnicastIp,
} from "./net";

describe("net validation helpers", () => {
  it("validates IPv4 and IPv6 addresses", () => {
    expect(isValidIp("192.168.1.1")).toBe(true);
    expect(isValidIp("10.0.0.255")).toBe(true);
    expect(isValidIp("2001:db8::1")).toBe(true);
    expect(isValidIp("::1")).toBe(true);

    expect(isValidIp("999.999.1.1")).toBe(false);
    expect(isValidIp("192.168.1")).toBe(false);
    expect(isValidIp("not-an-ip")).toBe(false);
    expect(isValidIp("2001:db8:::1")).toBe(false);
  });

  it("rejects loopback, link-local, and malformed CIDRs when requested", () => {
    expect(
      validateCidr("192.168.1.50/24", {
        forbidLoopbackAndLinkLocal: true,
        forbidUnspecified: true,
      }),
    ).toBeNull();
    expect(
      validateCidr("2001:db8::50/64", {
        forbidLoopbackAndLinkLocal: true,
        forbidUnspecified: true,
      }),
    ).toBeNull();

    expect(
      validateCidr("127.0.0.1/8", { forbidLoopbackAndLinkLocal: true }),
    ).toMatch(/Loopback/i);
    expect(
      validateCidr("::1/128", { forbidLoopbackAndLinkLocal: true }),
    ).toMatch(/Loopback/i);
    expect(
      validateCidr("fe80::1/64", { forbidLoopbackAndLinkLocal: true }),
    ).toMatch(/Link-local/i);
    expect(validateCidr("not-a-cidr")).not.toBeNull();
    expect(validateCidr("10.0.0.1/99")).not.toBeNull();
    expect(
      validateCidr("192.168.1.1/0", { forbidZeroPrefix: true }),
    ).not.toBeNull();
    expect(
      validateCidr("224.0.0.1/4", { forbidMulticast: true }),
    ).not.toBeNull();
    expect(
      validateCidr("::ffff:127.0.0.1/120", {
        forbidLoopbackAndLinkLocal: true,
      }),
    ).not.toBeNull();
    expect(validateUnicastIp("127.0.0.1")).not.toBeNull();
    expect(validateUnicastIp("0.0.0.0")).not.toBeNull();
    expect(validateUnicastIp("::ffff:127.0.0.1")).not.toBeNull();
    expect(validateUnicastIp("192.168.1.1", { family: 4 })).toBeNull();
  });

  it("validates firewall ports, ranges, and source CIDRs", () => {
    expect(validateFirewallPort("22", "tcp")).toBeNull();
    expect(validateFirewallPort("8000:8100", "tcp")).toBeNull();
    expect(validateFirewallPort("0", "tcp")).not.toBeNull();
    expect(validateFirewallPort("080", "tcp")).toMatch(/leading zeros/i);
    expect(validateFirewallPort("000000000080", "tcp")).not.toBeNull();
    expect(validateFirewallPort("99999", "tcp")).toMatch(/1 and 65535/);
    expect(validateFirewallPort("abc", "tcp")).toMatch(/numeric port/i);
    expect(validateFirewallPort("8100:8000", "tcp")).toMatch(/lower than end/i);
    expect(validateFirewallPort("8000:8100", "any")).toMatch(/TCP or UDP/i);
    expect(validateFirewallComment("-bad")).not.toBeNull();
    expect(validateFirewallComment("SSH admin")).toBeNull();

    expect(validateIpOrCidr("10.0.0.0/8")).toBeNull();
    expect(validateIpOrCidr("192.168.1.5")).toBeNull();
    expect(validateIpOrCidr("bad-cidr")).not.toBeNull();
    expect(validateIpOrCidr("10.0.0.1/99")).not.toBeNull();
  });
});
