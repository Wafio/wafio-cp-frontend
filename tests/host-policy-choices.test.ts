import { describe, expect, test } from 'bun:test';
import { icmpTypeText } from '../src/lib/components/firewall/rules';

describe('ICMP type of firewall events', () => {
  test('reads by name per family, echo reply (0) included', () => {
    expect(icmpTypeText('ICMP', 0)).toBe('echo reply (type 0)');
    expect(icmpTypeText('ICMP', 8)).toBe('echo request (type 8)');
    expect(icmpTypeText('ICMPv6', 128)).toBe('echo request (type 128)');
    expect(icmpTypeText('ICMP', 200)).toBe('type 200');
  });
});
