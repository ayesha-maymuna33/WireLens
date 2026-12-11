import { ParsedPacket } from '../types/packet';

export interface FilterCompileResult {
  valid: boolean;
  error?: string;
  predicate: (pkt: ParsedPacket) => boolean;
}

type TokenType =
  | 'IDENT'
  | 'STRING'
  | 'NUMBER'
  | 'OP'
  | 'AND'
  | 'OR'
  | 'NOT'
  | 'LPAREN'
  | 'RPAREN';

interface Token {
  type: TokenType;
  value: string;
}

export const KNOWN_DISPLAY_FILTERS = [
  { expr: 'http', desc: 'All HTTP traffic' },
  { expr: 'http.request', desc: 'HTTP requests only' },
  { expr: 'http.request.method == "POST"', desc: 'HTTP POST requests' },
  { expr: 'http.response.code == 200', desc: 'HTTP 200 OK responses' },
  { expr: 'dns', desc: 'All DNS queries and responses' },
  { expr: 'dns.flags.response == 0', desc: 'DNS queries only' },
  { expr: 'dns.qry.name contains "auth"', desc: 'DNS query substring match' },
  { expr: 'tcp.flags.syn == 1 && tcp.flags.ack == 0', desc: 'TCP SYN connection attempts' },
  { expr: 'tcp.flags.rst == 1', desc: 'TCP Reset packets' },
  { expr: 'tcp.analysis.flags', desc: 'Retransmissions, Dup ACKs, ZeroWindow' },
  { expr: 'tcp.stream == 0', desc: 'Isolate first TCP stream' },
  { expr: 'tls.handshake.type == 1', desc: 'TLS ClientHello handshakes' },
  { expr: 'arp', desc: 'ARP requests and replies' },
  { expr: 'arp.opcode == 2', desc: 'ARP replies only' },
  { expr: 'icmp', desc: 'ICMP ping / unreachable traffic' },
  { expr: 'ip.addr == 192.168.10.42', desc: 'Traffic to or from host IP' },
  { expr: 'tcp.port == 443', desc: 'HTTPS port 443 traffic' },
  { expr: 'frame.len > 150', desc: 'Frames larger than 150 bytes' },
];

function tokenize(input: string): Token[] {
  const tokens: Token[] = [];
  let i = 0;

  while (i < input.length) {
    const ch = input[i];
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if (ch === '(') {
      tokens.push({ type: 'LPAREN', value: '(' });
      i++;
      continue;
    }
    if (ch === ')') {
      tokens.push({ type: 'RPAREN', value: ')' });
      i++;
      continue;
    }
    if (ch === '&' && input[i + 1] === '&') {
      tokens.push({ type: 'AND', value: '&&' });
      i += 2;
      continue;
    }
    if (ch === '|' && input[i + 1] === '|') {
      tokens.push({ type: 'OR', value: '||' });
      i += 2;
      continue;
    }
    if (ch === '!' && input[i + 1] === '=') {
      tokens.push({ type: 'OP', value: '!=' });
      i += 2;
      continue;
    }
    if (ch === '!') {
      tokens.push({ type: 'NOT', value: '!' });
      i++;
      continue;
    }
    if (
      (ch === '=' && input[i + 1] === '=') ||
      (ch === '>' && input[i + 1] === '=') ||
      (ch === '<' && input[i + 1] === '=')
    ) {
      tokens.push({ type: 'OP', value: input.slice(i, i + 2) });
      i += 2;
      continue;
    }
    if (ch === '>' || ch === '<' || ch === '=') {
      if (ch === '=') {
        throw new Error('Use "==" for equality comparisons (Wireshark display syntax).');
      }
      tokens.push({ type: 'OP', value: ch });
      i++;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const quote = ch;
      i++;
      let str = '';
      while (i < input.length && input[i] !== quote) {
        str += input[i++];
      }
      if (i >= input.length) {
        throw new Error(`Unterminated string literal starting with ${quote}`);
      }
      i++;
      tokens.push({ type: 'STRING', value: str });
      continue;
    }

    // Identifier, IP address, hex, or number
    let word = '';
    while (i < input.length && !/[\s()!&|=<>]/.test(input[i])) {
      word += input[i++];
    }
    const lower = word.toLowerCase();
    if (lower === 'and') tokens.push({ type: 'AND', value: 'and' });
    else if (lower === 'or') tokens.push({ type: 'OR', value: 'or' });
    else if (lower === 'not') tokens.push({ type: 'NOT', value: 'not' });
    else if (['eq', 'ne', 'gt', 'lt', 'ge', 'le', 'contains', 'matches'].includes(lower)) {
      const map: Record<string, string> = {
        eq: '==',
        ne: '!=',
        gt: '>',
        lt: '<',
        ge: '>=',
        le: '<=',
      };
      tokens.push({ type: 'OP', value: map[lower] || lower });
    } else if (/^(0x[0-9a-f]+|\d+(\.\d+)?)$/i.test(word)) {
      tokens.push({ type: 'NUMBER', value: word });
    } else {
      tokens.push({ type: 'IDENT', value: word });
    }
  }

  return tokens;
}

function compareValue(
  fieldValues: (string | number | boolean)[],
  op: string,
  targetRaw: string
): boolean {
  const targetLower = targetRaw.toLowerCase();
  const targetNum =
    targetRaw.startsWith('0x') ? parseInt(targetRaw, 16) : Number(targetRaw);
  const isTargetNum = !Number.isNaN(targetNum) && targetRaw.trim() !== '';

  for (const val of fieldValues) {
    const valStr = String(val);
    const valLower = valStr.toLowerCase();
    const valNum = typeof val === 'boolean' ? (val ? 1 : 0) : Number(val);

    if (op === '==') {
      if (isTargetNum && !Number.isNaN(valNum) && valNum === targetNum) return true;
      if (valLower === targetLower) return true;
    } else if (op === '!=') {
      // For !=, any matching value invalidates; check across whole array below
    } else if (op === 'contains') {
      if (valLower.includes(targetLower)) return true;
    } else if (op === 'matches') {
      try {
        if (new RegExp(targetRaw, 'i').test(valStr)) return true;
      } catch {
        return false;
      }
    } else if (op === '>' && isTargetNum && !Number.isNaN(valNum) && valNum > targetNum) {
      return true;
    } else if (op === '<' && isTargetNum && !Number.isNaN(valNum) && valNum < targetNum) {
      return true;
    } else if (op === '>=' && isTargetNum && !Number.isNaN(valNum) && valNum >= targetNum) {
      return true;
    } else if (op === '<=' && isTargetNum && !Number.isNaN(valNum) && valNum <= targetNum) {
      return true;
    }
  }

  if (op === '!=') {
    return fieldValues.length > 0 && !compareValue(fieldValues, '==', targetRaw);
  }
  return false;
}

export function compileDisplayFilter(expression: string): FilterCompileResult {
  const trimmed = expression.trim();
  if (!trimmed) {
    return { valid: true, predicate: () => true };
  }

  let tokens: Token[];
  try {
    tokens = tokenize(trimmed);
  } catch (err) {
    return {
      valid: false,
      error: err instanceof Error ? err.message : 'Invalid filter syntax',
      predicate: () => true,
    };
  }

  let pos = 0;
  const peek = () => tokens[pos];
  const consume = () => tokens[pos++];

  function parseOr(): (pkt: ParsedPacket) => boolean {
    let left = parseAnd();
    while (peek()?.type === 'OR') {
      consume();
      const right = parseAnd();
      const prev = left;
      left = (pkt) => prev(pkt) || right(pkt);
    }
    return left;
  }

  function parseAnd(): (pkt: ParsedPacket) => boolean {
    let left = parseUnary();
    while (peek()?.type === 'AND') {
      consume();
      const right = parseUnary();
      const prev = left;
      left = (pkt) => prev(pkt) && right(pkt);
    }
    return left;
  }

  function parseUnary(): (pkt: ParsedPacket) => boolean {
    if (peek()?.type === 'NOT') {
      consume();
      const inner = parseUnary();
      return (pkt) => !inner(pkt);
    }
    return parsePrimary();
  }

  function parsePrimary(): (pkt: ParsedPacket) => boolean {
    const tok = peek();
    if (!tok) {
      throw new Error('Unexpected end of display filter expression.');
    }

    if (tok.type === 'LPAREN') {
      consume();
      const expr = parseOr();
      if (peek()?.type !== 'RPAREN') {
        throw new Error('Missing closing parenthesis ")".');
      }
      consume();
      return expr;
    }

    if (tok.type === 'IDENT') {
      const field = consume().value.toLowerCase();
      const next = peek();

      if (next?.type === 'OP') {
        const op = consume().value;
        const rhs = consume();
        if (!rhs || (rhs.type !== 'IDENT' && rhs.type !== 'STRING' && rhs.type !== 'NUMBER')) {
          throw new Error(`Expected value after "${op}" operator.`);
        }
        return (pkt: ParsedPacket) => {
          const vals = pkt.fieldsMap[field];
          if (!vals || vals.length === 0) return false;
          return compareValue(vals, op, rhs.value);
        };
      }

      // Bare protocol or field existence check (e.g. "http", "tcp.analysis.flags", "dns")
      return (pkt: ParsedPacket) => {
        if (pkt.protocols.includes(field)) return true;
        const vals = pkt.fieldsMap[field];
        if (!vals || vals.length === 0) return false;
        return vals.some((v) => v !== false && v !== 0);
      };
    }

    throw new Error(`Unexpected token "${tok.value}" in display filter.`);
  }

  try {
    const predicate = parseOr();
    if (pos < tokens.length) {
      throw new Error(`Unexpected trailing token "${tokens[pos].value}".`);
    }
    return { valid: true, predicate };
  } catch (err) {
    return {
      valid: false,
      error: err instanceof Error ? err.message : 'Invalid filter expression',
      predicate: () => true,
    };
  }
}
