import { describe, expect, it } from "vitest";
import {
  isValidIp,
  validateCidr,
  validateFirewallPort,
  validateIpOrCidr,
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
  });

  it("validates firewall ports, ranges, and source CIDRs", () => {
    expect(validateFirewallPort("22", "tcp")).toBeNull();
    expect(validateFirewallPort("8000:8100", "tcp")).toBeNull();
    expect(validateFirewallPort("0", "tcp")).toMatch(/1 and 65535/);
    expect(validateFirewallPort("99999", "tcp")).toMatch(/1 and 65535/);
    expect(validateFirewallPort("abc", "tcp")).toMatch(/numeric port/i);
    expect(validateFirewallPort("8100:8000", "tcp")).toMatch(/lower than end/i);
    expect(validateFirewallPort("8000:8100", "any")).toMatch(/TCP or UDP/i);

    expect(validateIpOrCidr("10.0.0.0/8")).toBeNull();
    expect(validateIpOrCidr("192.168.1.5")).toBeNull();
    expect(validateIpOrCidr("bad-cidr")).not.toBeNull();
    expect(validateIpOrCidr("10.0.0.1/99")).not.toBeNull();
  });
});
