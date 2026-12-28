/** Client-side IPv4/IPv6, CIDR, and firewall port validation helpers. */

export function parseIpv4(raw: string): number[] | null {
  const s = raw.trim();
  const parts = s.split(".");
  if (parts.length !== 4) return null;
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) return null;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    octets.push(n);
  }
  return octets;
}

export function isValidIpv4(raw: string): boolean {
  return parseIpv4(raw) !== null;
}

export function expandIpv6(raw: string): number[] | null {
  const s = raw.trim().toLowerCase();
  if (!s || s.includes("%") || !s.includes(":")) return null;
  const doubleColons = s.split("::");
  if (doubleColons.length > 2) return null;

  const parseGroups = (segment: string): number[] | null => {
    if (!segment) return [];
    const parts = segment.split(":");
    const out: number[] = [];
    for (let i = 0; i < parts.length; i += 1) {
      const p = parts[i];
      if (!p) return null;
      if (p.includes(".")) {
        if (i !== parts.length - 1) return null;
        const v4 = parseIpv4(p);
        if (!v4) return null;
        out.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(p)) return null;
        out.push(parseInt(p, 16));
      }
    }
    return out;
  };

  if (doubleColons.length === 1) {
    const groups = parseGroups(doubleColons[0]);
    return groups && groups.length === 8 ? groups : null;
  }

  const left = parseGroups(doubleColons[0]);
  const right = parseGroups(doubleColons[1]);
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

export function isValidIpv6(raw: string): boolean {
  return expandIpv6(raw) !== null;
}

export function isValidIp(raw: string): boolean {
  return isValidIpv4(raw) || isValidIpv6(raw);
}

export function ipFamily(raw: string): 4 | 6 | null {
  if (isValidIpv4(raw)) return 4;
  if (isValidIpv6(raw)) return 6;
  return null;
}

export function isIpv4MappedIpv6(groups: number[]): boolean {
  return (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff
  );
}

export function validateUnicastIp(
  raw: string,
  opts: { family?: 4 | 6; label?: string } = {},
): string | null {
  const label = opts.label ?? "IP address";
  const s = raw.trim();
  const v4 = parseIpv4(s);
  if (v4) {
    if (opts.family === 6) {
      return `${label} must be an IPv6 address.`;
    }
    if (v4[0] === 127) {
      return `${label} cannot be a loopback address (127.0.0.0/8).`;
    }
    if (v4[0] === 0 && v4[1] === 0 && v4[2] === 0 && v4[3] === 0) {
      return `${label} cannot be the unspecified address 0.0.0.0.`;
    }
    if (v4[0] >= 224 && v4[0] <= 239) {
      return `${label} cannot be a multicast address (224.0.0.0/4).`;
    }
    return null;
  }
  const v6 = expandIpv6(s);
  if (v6) {
    if (opts.family === 4) {
      return `${label} must be an IPv4 address.`;
    }
    if (isIpv4MappedIpv6(v6)) {
      return `${label} cannot be an IPv4-mapped IPv6 address (::ffff:0:0/96).`;
    }
    const isLoopback = v6.slice(0, 7).every((g) => g === 0) && v6[7] === 1;
    const isUnspecified = v6.every((g) => g === 0);
    const isMulticast = (v6[0] & 0xff00) === 0xff00;
    if (isLoopback) {
      return `${label} cannot be the loopback address ::1.`;
    }
    if (isUnspecified) {
      return `${label} cannot be the unspecified address ::.`;
    }
    if (isMulticast) {
      return `${label} cannot be a multicast address (ff00::/8).`;
    }
    return null;
  }
  return `Enter a valid ${opts.family ? `IPv${opts.family}` : "IPv4 or IPv6"} ${label.toLowerCase()}.`;
}

export function validateCidr(
  raw: string,
  opts: {
    forbidLoopbackAndLinkLocal?: boolean;
    forbidUnspecified?: boolean;
    forbidZeroPrefix?: boolean;
    forbidMulticast?: boolean;
  } = {},
): string | null {
  const s = raw.trim();
  const slash = s.indexOf("/");
  if (!s || slash <= 0 || slash !== s.lastIndexOf("/")) {
    return "Enter an IPv4 or IPv6 address with prefix length (e.g. 192.168.1.50/24 or 2001:db8::50/64).";
  }
  const ipPart = s.slice(0, slash);
  const prefixPart = s.slice(slash + 1);
  if (!/^(0|[1-9]\d{0,2})$/.test(prefixPart)) {
    return "Prefix length must be a valid integer (0–32 for IPv4, 0–128 for IPv6).";
  }
  const prefix = Number(prefixPart);

  const v4 = parseIpv4(ipPart);
  if (v4) {
    if (prefix < 0 || prefix > 32) {
      return "IPv4 CIDR prefix length must be between 0 and 32.";
    }
    if (opts.forbidZeroPrefix && prefix === 0) {
      return "CIDR prefix length must be at least 1.";
    }
    if (opts.forbidLoopbackAndLinkLocal && v4[0] === 127) {
      return "Loopback addresses (127.0.0.0/8) are not permitted.";
    }
    if (
      (opts.forbidMulticast || opts.forbidLoopbackAndLinkLocal) &&
      v4[0] >= 224 &&
      v4[0] <= 239
    ) {
      return "Multicast addresses (224.0.0.0/4) are not permitted.";
    }
    if (
      opts.forbidUnspecified &&
      v4[0] === 0 &&
      v4[1] === 0 &&
      v4[2] === 0 &&
      v4[3] === 0
    ) {
      return "Unspecified address 0.0.0.0 is not permitted here.";
    }
    return null;
  }

  const v6 = expandIpv6(ipPart);
  if (v6) {
    if (prefix < 0 || prefix > 128) {
      return "IPv6 CIDR prefix length must be between 0 and 128.";
    }
    if (opts.forbidZeroPrefix && prefix === 0) {
      return "CIDR prefix length must be at least 1.";
    }
    if (opts.forbidLoopbackAndLinkLocal && isIpv4MappedIpv6(v6)) {
      return "IPv4-mapped IPv6 addresses (::ffff:0:0/96) are not permitted.";
    }
    const isLoopback = v6.slice(0, 7).every((g) => g === 0) && v6[7] === 1;
    const isLinkLocal = (v6[0] & 0xffc0) === 0xfe80;
    const isUnspecified = v6.every((g) => g === 0);
    const isMulticast = (v6[0] & 0xff00) === 0xff00;
    if (opts.forbidLoopbackAndLinkLocal && isLoopback) {
      return "Loopback address ::1 is not permitted.";
    }
    if (opts.forbidLoopbackAndLinkLocal && isLinkLocal) {
      return "Link-local IPv6 addresses (fe80::/10) are managed by the kernel and not permitted.";
    }
    if (
      (opts.forbidMulticast || opts.forbidLoopbackAndLinkLocal) &&
      isMulticast
    ) {
      return "Multicast addresses (ff00::/8) are not permitted.";
    }
    if (opts.forbidUnspecified && isUnspecified) {
      return "Unspecified address :: is not permitted here.";
    }
    return null;
  }

  return "Enter a valid IPv4 or IPv6 CIDR (e.g. 192.168.1.50/24 or 2001:db8::50/64).";
}

export function validateIpOrCidr(raw: string): string | null {
  const s = raw.trim();
  if (!s) return null;
  if (s.includes("/")) {
    return validateCidr(s);
  }
  if (!isValidIp(s)) {
    return "Enter a valid IPv4/IPv6 address or CIDR (e.g. 10.0.0.0/8 or 192.168.1.50).";
  }
  return null;
}

export function validateFirewallPort(
  raw: string,
  protocol: string,
): string | null {
  const s = raw.trim();
  if (!s) {
    return "Enter a port number (1–65535) or range (e.g. 8000:8100).";
  }
  if (s.length > 11) {
    return "Enter a numeric port (1–65535) or range (e.g. 8000:8100).";
  }
  if (s.includes(":")) {
    if (protocol === "any") {
      return "Port ranges require selecting TCP or UDP.";
    }
    const match = /^([1-9]\d*):([1-9]\d*)$/.exec(s);
    if (!match) {
      return "Enter a valid port range using start:end without leading zeros (e.g. 8000:8100).";
    }
    const start = Number(match[1]);
    const end = Number(match[2]);
    if (start < 1 || start > 65535 || end < 1 || end > 65535) {
      return "Port numbers must be between 1 and 65535.";
    }
    if (start >= end) {
      return "Port range start must be lower than end (e.g. 8000:8100).";
    }
    return null;
  }
  if (!/^[1-9]\d*$/.test(s)) {
    return "Enter a numeric port (1–65535) without leading zeros or a range (e.g. 8000:8100).";
  }
  const port = Number(s);
  if (port < 1 || port > 65535) {
    return "Port number must be between 1 and 65535.";
  }
  return null;
}

export function validateFirewallComment(raw: string): string | null {
  const s = raw.trim();
  if (!s) return null;
  if (s.length > 64) {
    return "Rule comment must be at most 64 characters.";
  }
  if (s.startsWith("-")) {
    return "Rule comment cannot start with '-'.";
  }
  if (!/^[A-Za-z0-9 ._\-:/()]+$/.test(s)) {
    return "Rule comment may only contain ASCII letters, digits, spaces, and . _ - : / ( ).";
  }
  return null;
}
